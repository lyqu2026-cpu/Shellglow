// SPDX-License-Identifier: GPL-3.0-only
//! File references remain references. Recheck them on each connection, including after a repair.

use super::{Core, Host, Key, KeyMaterial, Secret, expand_home, lock};
use crate::{Error, Result, import, words};
use std::io;
use std::path::{Component, Path, PathBuf};

// Additional literal paths are already retained by the OpenSSH reader. Never interpret
// arbitrary preserved options, expand environment variables here or reach a network share.
fn other_files(host: &Host) -> impl Iterator<Item = String> + '_ {
    host.extra
        .get(import::PRESERVED)
        .into_iter()
        .flat_map(|s| s.lines())
        .filter_map(|s| {
            let line = crate::openssh::lexer::split(s).ok()??;
            if line.key != "identityfile" || line.args.len() != 1 {
                return None;
            }
            let path = line.args.into_iter().next()?;
            (!path.eq_ignore_ascii_case("none")
                && !path.is_empty()
                && !path.contains(['%', '$'])
                && !import::is_elsewhere(&path))
            .then_some(path)
        })
        .take(99)
}

fn problem(file: &str, e: &io::Error) -> String {
    let why = if e.kind() == io::ErrorKind::NotFound {
        "File not found. Check the path or choose another key."
    } else {
        "Cannot read this file. Check its permissions and contents."
    };
    format!("{file} · {}", words::say(why))
}

fn inline(value: &str) -> bool {
    value.split_whitespace().next().is_some_and(|s| s.ends_with("-cert-v01@openssh.com"))
}

/// Fork: a relative key/certificate path resolves against the profile folder
/// first (Shellglow-Data\keys\<name> travels with the portable folder), then
/// falls back to the process working directory as upstream. Absolute paths
/// and ~/ are unchanged.
fn resolve(file: &str, profile: &Path) -> PathBuf {
    let path = expand_home(file);
    let rooted = path.is_absolute()
        || matches!(path.components().next(), Some(Component::Prefix(_)))
        || file.starts_with("~/")
        || file.starts_with("~\\");
    if rooted {
        return path;
    }
    let in_profile = profile.join(&path);
    if in_profile.is_file() { in_profile } else { path }
}

fn check(file: &str, profile: &Path) -> io::Result<()> {
    let path = resolve(file, profile);
    if !path.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    std::fs::File::open(path).map(drop)
}

pub(super) fn warn(found: &mut import::Imported, profile: &Path) {
    let mut paths = std::collections::BTreeSet::new();
    for k in &found.keys {
        paths.extend(k.path.iter().cloned());
        paths.extend(k.certificate.iter().filter(|s| !inline(s)).cloned());
    }
    for h in &found.hosts {
        if h.options.key.is_some() {
            paths.extend(other_files(h));
        }
    }
    for file in paths {
        if !import::is_elsewhere(&file)
            && let Err(e) = check(&file, profile)
        {
            found.warnings.push(problem(&file, &e));
        }
    }
}

async fn read(file: &str, profile: &Path) -> io::Result<zeroize::Zeroizing<String>> {
    let path = resolve(file, profile);
    let meta = tokio::fs::metadata(&path).await?;
    if !meta.is_file() || meta.len() > 4 * 1024 * 1024 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    tokio::fs::read_to_string(path).await.map(zeroize::Zeroizing::new)
}

async fn certificate(value: &str, profile: &Path) -> Result<String> {
    let (text, name) = if inline(value) {
        (zeroize::Zeroizing::new(value.to_owned()), "CertificateFile")
    } else {
        (read(value, profile).await.map_err(|e| Error::Invalid(problem(value, &e)))?, value)
    };
    let cert = russh::keys::Certificate::from_openssh(text.trim()).map_err(|_| {
        Error::Invalid(format!("{name} · {}", words::say("Choose a valid OpenSSH user certificate.")))
    })?;
    if !cert.cert_type().is_user() {
        return Err(Error::Invalid(format!(
            "{name} · {}",
            words::say("Choose a valid OpenSSH user certificate.")
        )));
    }
    Ok(text.trim().to_owned())
}

impl Core {
    pub(super) async fn sign_in_keys(&self, h: &Host, id: &str) -> Result<(Vec<KeyMaterial>, Vec<String>)> {
        let loose = lock(&self.loose_keys).iter().find(|k| k.id == id).cloned();
        let k = self
            .store
            .get::<Key>(id)?
            .or(loose)
            .ok_or_else(|| Error::NotFound("the key this host uses".into()))?;
        let cert = match k.certificate.as_deref() {
            Some(s) => Some(certificate(s, &self.profile).await?),
            None => None,
        };
        let mut keys = Vec::new();
        let mut warnings = Vec::new();
        if let Some(r) = &k.private {
            let private = self
                .secret(r)
                .await?
                .ok_or_else(|| Error::NotFound(format!("the private half of {}", k.label)))?;
            keys.push(KeyMaterial {
                label: k.label,
                private,
                passphrase: self.secret_opt(k.passphrase.as_ref()).await?,
                certificate: cert,
            });
        } else if let Some(primary) = k.path.as_deref() {
            let mut seen = std::collections::HashSet::new();
            for path in std::iter::once(primary.to_owned())
                .chain(other_files(h).filter(|_| h.options.key.as_deref() == Some(id)))
            {
                if !seen.insert(path.clone()) {
                    continue;
                }
                let text = match read(&path, &self.profile).await {
                    Ok(t) => t,
                    Err(e) => {
                        warnings.push(problem(&path, &e));
                        continue;
                    }
                };
                let (label, passphrase) = if path == primary {
                    (k.label.clone(), self.secret_opt(k.passphrase.as_ref()).await?)
                } else {
                    (
                        std::path::Path::new(&path)
                            .file_name()
                            .unwrap_or_default()
                            .to_string_lossy()
                            .into_owned(),
                        None,
                    )
                };
                keys.push(KeyMaterial {
                    label,
                    private: Secret::new(text.as_str()),
                    passphrase,
                    certificate: cert.clone(),
                });
            }
            if keys.is_empty() && cert.is_some() {
                return Err(Error::Invalid(warnings.join("\n")));
            }
        } else {
            return Err(Error::NotFound(format!("the private half of {}", k.label)));
        }
        Ok((keys, warnings))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // Tests: a failure is the finding.
mod tests {
    use super::*;

    #[test]
    fn relative_key_paths_resolve_against_the_profile_first() {
        let profile = std::env::temp_dir().join(format!("shellglow-keys-{}", crate::model::new_id()));
        std::fs::create_dir_all(profile.join("keys")).unwrap();
        std::fs::write(profile.join("keys/id"), "x").unwrap();
        assert_eq!(resolve("keys/id", &profile), profile.join("keys/id"));
        // Not under the profile: unchanged, so the working directory applies.
        assert_eq!(resolve("keys/missing", &profile), PathBuf::from("keys/missing"));
        // Absolute and ~/ paths are never rewritten.
        let absolute = profile.join("keys/id");
        assert_eq!(resolve(absolute.to_str().unwrap(), &profile), absolute);
        assert_eq!(resolve("~/keys/id", &profile), expand_home("~/keys/id"));
        let _ = std::fs::remove_dir_all(&profile);
    }
}
