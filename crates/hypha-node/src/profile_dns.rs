use std::net::SocketAddr;

use anyhow::Result;

/// Owns a resolver entry for an additional tunnel.
/// The default tunnel's resolver is managed by the service activation transaction.
pub(crate) struct ProfileDns {
    binding: Binding,
}

impl ProfileDns {
    pub(crate) async fn install(
        domain: String,
        address: SocketAddr,
        interface: String,
    ) -> Result<Self> {
        let binding =
            tokio::task::spawn_blocking(move || Binding::install(domain, address, interface))
                .await??;
        Ok(Self { binding })
    }

    pub(crate) async fn remove(&self) -> Result<()> {
        let binding = self.binding.clone();
        tokio::task::spawn_blocking(move || binding.remove()).await?
    }
}

#[cfg(target_os = "macos")]
const MARKER: &str = "# Managed by Hypha Profile";

#[cfg(target_os = "macos")]
#[derive(Clone)]
struct Binding {
    path: std::path::PathBuf,
    contents: String,
    identity: (u64, u64),
}

#[cfg(target_os = "macos")]
impl Binding {
    fn install(domain: String, address: SocketAddr, _: String) -> Result<Self> {
        Self::install_at(std::path::Path::new("/etc/resolver"), domain, address)
    }

    fn install_at(
        directory: &std::path::Path,
        domain: String,
        address: SocketAddr,
    ) -> Result<Self> {
        use std::io::Write;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let domain = hypha_config::normalize_dns_domain(&domain)?;
        let contents = format!(
            "{MARKER}\nnameserver {}\nport {}\n",
            address.ip(),
            address.port()
        );
        std::fs::create_dir_all(directory)?;
        let path = directory.join(domain);
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o644))?;
        file.write_all(contents.as_bytes())?;
        file.as_file().sync_all()?;
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) => {
                anyhow::ensure!(
                    metadata.is_file()
                        && std::fs::read(&path)?.split(|&byte| byte == b'\n').next()
                            == Some(MARKER.as_bytes()),
                    "resolver {} already exists",
                    path.display()
                );
                if std::fs::read(&path)? != contents.as_bytes() {
                    file.persist(&path)?;
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                file.persist_noclobber(&path)?;
            }
            Err(error) => return Err(error.into()),
        }
        let metadata = std::fs::symlink_metadata(&path)?;
        Ok(Self {
            path,
            contents,
            identity: (metadata.dev(), metadata.ino()),
        })
    }

    fn remove(&self) -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        match std::fs::symlink_metadata(&self.path) {
            Ok(metadata)
                if metadata.is_file()
                    && (metadata.dev(), metadata.ino()) == self.identity
                    && std::fs::read(&self.path)? == self.contents.as_bytes() =>
            {
                std::fs::remove_file(&self.path)?;
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
#[derive(Clone)]
struct Binding {
    interface: String,
}

#[cfg(target_os = "linux")]
impl Binding {
    fn install(domain: String, address: SocketAddr, interface: String) -> Result<Self> {
        let binding = Self { interface };
        let ip = address.ip().to_string();
        let route_domain = format!("~{}", hypha_config::normalize_dns_domain(&domain)?);
        let result = (|| {
            binding.resolvectl("default-route", "no")?;
            binding.resolvectl("dns", &ip)?;
            binding.resolvectl("domain", &route_domain)
        })();
        if result.is_err() {
            let _ = binding.remove();
        }
        result.map(|()| binding)
    }

    fn resolvectl(&self, operation: &str, value: &str) -> Result<()> {
        let mut command = std::process::Command::new("/usr/bin/resolvectl");
        command.args([operation, &self.interface]);
        if !value.is_empty() {
            command.arg(value);
        }
        let output = command.output()?;
        anyhow::ensure!(
            output.status.success(),
            "resolvectl {operation} {}: {}",
            self.interface,
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(())
    }

    fn remove(&self) -> Result<()> {
        self.resolvectl("revert", "")
    }
}

#[cfg(windows)]
#[derive(Clone)]
struct Binding {
    domain: String,
    address: SocketAddr,
}

#[cfg(windows)]
impl Binding {
    fn install(domain: String, address: SocketAddr, _: String) -> Result<Self> {
        anyhow::ensure!(address.port() == 53, "Windows NRPT requires port 53");
        let binding = Self {
            domain: hypha_config::normalize_dns_domain(&domain)?,
            address,
        };
        let domain = &binding.domain;
        let ip = address.ip();
        Self::powershell(&format!(
            "$existing = @(Get-DnsClientNrptRule | Where-Object {{ $_.Namespace -contains '.{domain}' }}); \
             if ($existing | Where-Object {{ $_.Comment -ne 'Hypha Profile MagicDNS' }}) {{ throw 'Another NRPT rule owns .{domain}' }}; \
             $existing | Remove-DnsClientNrptRule -Force; \
             Add-DnsClientNrptRule -Namespace '.{domain}' -NameServers '{ip}' -Comment 'Hypha Profile MagicDNS'"
        ))?;
        Ok(binding)
    }

    fn remove(&self) -> Result<()> {
        let domain = &self.domain;
        let ip = self.address.ip();
        Self::powershell(&format!(
            "Get-DnsClientNrptRule | Where-Object {{ $_.Comment -eq 'Hypha Profile MagicDNS' -and $_.Namespace -contains '.{domain}' -and $_.NameServers -contains '{ip}' }} | Remove-DnsClientNrptRule -Force"
        ))
    }

    fn powershell(script: &str) -> Result<()> {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| r"C:\Windows".into());
        let path =
            std::path::Path::new(&root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let output = std::process::Command::new(path)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!("$ErrorActionPreference = 'Stop'; {script}"),
            ])
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "could not update NRPT: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(())
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
#[derive(Clone)]
struct Binding;

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
impl Binding {
    fn install(_: String, _: SocketAddr, _: String) -> Result<Self> {
        anyhow::bail!("system MagicDNS is unavailable on this platform")
    }

    fn remove(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn macos_suffixes_have_independent_owned_files() {
        let dir = tempfile::tempdir().unwrap();
        let home = Binding::install_at(
            dir.path(),
            "home.test".into(),
            "127.0.0.1:15353".parse().unwrap(),
        )
        .unwrap();
        let work = Binding::install_at(
            dir.path(),
            "work.test".into(),
            "127.0.0.1:15482".parse().unwrap(),
        )
        .unwrap();
        assert!(std::fs::read_to_string(&work.path)
            .unwrap()
            .contains("port 15482"));
        home.remove().unwrap();
        assert!(!home.path.exists() && work.path.exists());
        std::fs::remove_file(&work.path).unwrap();
        std::fs::write(&work.path, b"nameserver 10.0.0.1\n").unwrap();
        work.remove().unwrap();
        assert!(Binding::install_at(
            dir.path(),
            "work.test".into(),
            "127.0.0.1:15353".parse().unwrap()
        )
        .is_err());
        assert_eq!(std::fs::read(&work.path).unwrap(), b"nameserver 10.0.0.1\n");
    }
}
