use super::*;
use sha2::{Digest, Sha256};

const LABEL: &str = "io.hypha.daemon";
const SERVICE: &str = "system/io.hypha.daemon";
const PLIST: &str = "/Library/LaunchDaemons/io.hypha.daemon.plist";

fn launchd_instance(pid: u32) -> Option<String> {
    // launchd reports a PID, which can be reused across restarts.
    let mut info = std::mem::MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    let read = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTBSDINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if read != size {
        return None;
    }
    let info = unsafe { info.assume_init() };
    (info.pbi_pid == pid && info.pbi_start_tvsec != 0)
        .then(|| format!("{pid}:{}:{}", info.pbi_start_tvsec, info.pbi_start_tvusec))
}

pub(super) fn state_dir() -> Result<PathBuf> {
    Ok("/private/var/db/io.hypha.daemon".into())
}

pub(super) struct Manager<'a> {
    path: &'a Path,
    launchctl: &'a Path,
    plutil: &'a Path,
    instance: fn(u32) -> Option<String>,
}

pub(super) fn manager() -> Manager<'static> {
    Manager {
        path: Path::new(PLIST),
        launchctl: Path::new("/bin/launchctl"),
        plutil: Path::new("/usr/bin/plutil"),
        instance: launchd_instance,
    }
}

pub(super) fn candidate(
    root: &Path,
    params: &ServiceInstallParams,
    marker: String,
) -> Result<Candidate> {
    // A new binary gets a new path. The executable referenced by the old plist
    // remains available even when it was installed by an older release.
    let bytes = fs::read(&params.hyphad_bin).context("could not read replacement hyphad")?;
    let digest = Sha256::digest(&bytes);
    let binary = root.join(format!("hyphad-{digest:x}"));
    if read_definition(&binary)?.as_deref() != Some(bytes.as_slice()) {
        write_definition(&binary, &bytes, 0o755)?;
    }
    let command = std::iter::once(binary.to_str().context("invalid daemon path")?.to_owned())
        .chain(build_daemon_args(params))
        .collect::<Vec<_>>();
    let escape = |value: &str| {
        value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    let args = command
        .iter()
        .map(|arg| format!("<string>{}</string>", escape(arg)))
        .collect::<Vec<_>>()
        .join("\n");
    let raw = format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- {marker} -->
<plist version="1.0"><dict>
<key>Label</key><string>{LABEL}</string>
<key>ProgramArguments</key><array>
{args}
</array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>StandardOutPath</key><string>/var/log/hypha.log</string>
<key>StandardErrorPath</key><string>/var/log/hypha.log</string>
</dict></plist>
"#).into_bytes();
    Ok(Candidate {
        marker,
        command,
        raw,
    })
}

impl Manager<'_> {
    fn launch(&self, args: &[&str]) -> Result<Output> {
        require_success(Command::new(self.launchctl).args(args))
    }

    fn bootout(&self) -> Result<()> {
        self.launch(&["bootout", SERVICE])?;
        Ok(())
    }

    fn bootstrap(&self) -> Result<()> {
        require_success(
            Command::new(self.launchctl)
                .args(["bootstrap", "system"])
                .arg(self.path),
        )?;
        Ok(())
    }

    fn set_enabled(&self, enabled: bool) -> Result<()> {
        self.launch(&[if enabled { "enable" } else { "disable" }, SERVICE])?;
        Ok(())
    }

    fn definition(&self) -> Result<Option<Definition>> {
        let Some(raw) = read_definition(self.path)? else {
            return Ok(None);
        };
        let output = require_success(
            Command::new(self.plutil)
                .args(["-convert", "json", "-o", "-", "--"])
                .arg(self.path),
        )?;
        #[derive(Deserialize)]
        #[serde(rename_all = "PascalCase")]
        struct Plist {
            label: String,
            program_arguments: Vec<String>,
            program: Option<String>,
        }
        let plist: Plist = serde_json::from_slice(&output.stdout)?;
        ensure!(plist.label == LABEL, "unexpected launchd service label");
        let mut command = plist.program_arguments;
        ensure!(!command.is_empty(), "empty launchd ProgramArguments");
        if let Some(executable) = plist.program {
            // launchd can set a custom argv[0] independently of the executable.
            command[0] = executable;
        }
        Ok(Some(Definition {
            raw,
            command,
            security: String::new(),
        }))
    }
}

impl ServiceManager for Manager<'_> {
    fn observe(&self) -> Result<Registration> {
        let definition = self.definition()?;
        let output = run_command(Command::new(self.launchctl).args(["print", SERVICE]))?;
        let loaded = output.status.success();
        let mut instances = vec![];
        let mut unique_instances = true;
        if loaded {
            let text = std::str::from_utf8(&output.stdout)?;
            let actual_path = text
                .lines()
                .find_map(|line| line.strip_prefix("\tpath = "))
                .map(Path::new);
            ensure!(
                actual_path.is_some_and(|path| same_path(path, self.path)),
                "launchd job is registered from an unexpected path"
            );
            let old = definition
                .as_ref()
                .context("loaded launchd job has no definition on disk")?;
            // launchctl reports the loaded arguments separately from the file
            // currently on disk. Refuse to replace if they have diverged.
            let (_, args) = text
                .split_once("\n\targuments = {\n")
                .context("could not inspect loaded launchd arguments")?;
            let (args, _) = args
                .split_once("\n\t}")
                .context("could not inspect loaded launchd arguments")?;
            let actual: Vec<_> = args
                .lines()
                .map(|line| line.strip_prefix("\t\t").unwrap_or(line))
                .collect();
            let program = text
                .lines()
                .find_map(|line| line.strip_prefix("\tprogram = "));
            ensure!(
                actual.get(1..)
                    == Some(
                        old.command[1..]
                            .iter()
                            .map(String::as_str)
                            .collect::<Vec<_>>()
                            .as_slice()
                    )
                    && program.or(actual.first().copied()) == Some(old.command[0].as_str()),
                "loaded launchd command differs from the definition on disk"
            );
            instances = text
                .lines()
                .filter_map(|line| line.strip_prefix("\tpid = "))
                .filter_map(|pid| pid.parse::<u32>().ok().filter(|&pid| pid != 0))
                .map(|pid| {
                    (self.instance)(pid).unwrap_or_else(|| {
                        unique_instances = false;
                        pid.to_string()
                    })
                })
                .collect();
        } else {
            let error = String::from_utf8_lossy(&output.stderr);
            ensure!(
                error.contains("Could not find service") && error.contains(LABEL),
                "could not inspect launchd service: {error}"
            );
        }
        let disabled = self.launch(&["print-disabled", "system"])?;
        let enabled = !String::from_utf8_lossy(&disabled.stdout)
            .lines()
            .any(|line| {
                line.split_once("=>").is_some_and(|(label, state)| {
                    label.trim().trim_matches('"') == LABEL
                        && matches!(state.trim(), "true" | "disabled")
                })
            });
        Ok(Registration {
            definition,
            loaded,
            enabled,
            instances,
            reload_pending: false,
            unique_instances,
        })
    }

    fn replace(&self, before: &Registration, candidate: &Candidate) -> Result<()> {
        if before.loaded {
            self.bootout()?;
        }
        write_definition(self.path, &candidate.raw, 0o644)?;
        if !before.enabled {
            self.set_enabled(true)?;
        }
        self.bootstrap()
    }

    fn restore(&self, current: &Registration, before: &Registration) -> Result<()> {
        ensure!(
            self.observe()? == *current,
            "launchd service changed before recovery"
        );
        if current.loaded {
            self.bootout()?;
        }
        if current.definition != before.definition {
            if let Some(old) = &before.definition {
                write_definition(self.path, &old.raw, 0o644)?;
            } else if current.definition.is_some() {
                fs::remove_file(self.path)?;
            }
        }
        if current.enabled != before.enabled {
            self.set_enabled(before.enabled)?;
        }
        if before.loaded {
            self.bootstrap()?;
            if !before.instances.is_empty() && self.observe()?.instances.is_empty() {
                self.launch(&["kickstart", SERVICE])?;
            }
        }
        Ok(())
    }
}

pub(super) fn lifecycle(operation: &str) -> Result<()> {
    let manager = manager();
    let before = manager.observe()?;
    ensure!(
        before.definition.is_some(),
        "Hypha service is not installed"
    );
    match operation {
        "stop" if before.loaded => manager.bootout(),
        "stop" => Ok(()),
        "start" | "restart" if !before.loaded => {
            ensure!(before.enabled, "Hypha launchd service is disabled");
            manager.bootstrap()
        }
        "start" if !before.instances.is_empty() => Ok(()),
        "start" => manager.launch(&["kickstart", SERVICE]).map(|_| ()),
        "restart" => manager.launch(&["kickstart", "-k", SERVICE]).map(|_| ()),
        _ => anyhow::bail!("unknown service operation '{operation}'"),
    }
}

pub(super) fn remove_stale_daemons(root: &Path, keep: &[&String]) -> Result<()> {
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let file_name = entry.file_name();
        let Some(hash) = file_name
            .to_str()
            .and_then(|name| name.strip_prefix("hyphad-"))
        else {
            continue;
        };
        if hash.len() == 64
            && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            && entry.file_type()?.is_file()
            && !keep.iter().any(|path| Path::new(path) == entry.path())
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAUNCHCTL: &str = r#"#!/bin/sh
set -eu
root=${0%/*}
plist="$root/service.plist"
printf '%s\n' "$1" >> "$root/calls"
case "$1" in
  print)
    if [ -f "$root/fail-observe" ]; then echo 'operation not available' >&2; exit 1; fi
    if [ ! -f "$root/loaded" ]; then echo 'Could not find service "io.hypha.daemon"' >&2; exit 113; fi
    printf 'system/io.hypha.daemon = {\n\tpath = %s\n\targuments = {\n' "$plist"
    i=0
    while arg=$(/usr/bin/plutil -extract "ProgramArguments.$i" raw -o - -- "$root/loaded" 2>/dev/null); do
      printf '\t\t%s\n' "$arg"
      i=$((i + 1))
    done
    printf '\t}\n\tpid = %s\n}\n' "$(cat "$root/pid")"
    ;;
  print-disabled) printf 'disabled services = {\n}\n';;
  bootout)
    if [ -f "$root/fail-before" ]; then rm "$root/fail-before"; exit 1; fi
    rm "$root/loaded" "$root/pid"
    ;;
  bootstrap)
    if [ -f "$root/fail-after" ]; then rm "$root/fail-after"; exit 1; fi
    cp "$3" "$root/loaded"
    printf '%s\n' "$$" > "$root/pid"
    ;;
  *) exit 2;;
esac
"#;

    #[test]
    fn launchd_stub_restores_exact_definition_and_refuses_another_instance() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        let stub = root.join("launchctl");
        let plist = root.join("service.plist");
        write_definition(&stub, LAUNCHCTL.as_bytes(), 0o755).unwrap();
        let manager = Manager {
            path: &plist,
            launchctl: &stub,
            plutil: Path::new("/usr/bin/plutil"),
            instance: |pid| Some(pid.to_string()),
        };
        let old_binary = root.join("old daemon");
        let new_binary = root.join("new daemon");
        fs::write(&old_binary, b"original binary").unwrap();
        fs::write(&new_binary, b"replacement binary").unwrap();
        let mut params = ServiceInstallParams {
            hyphad_bin: old_binary,
            config_path: root.join("node config.toml"),
            socket_path: root.join("old.sock"),
            api_listen: Some("127.0.0.1:8201".parse().unwrap()),
            dns_listen: Some("127.0.0.1:15400".parse().unwrap()),
            dns_domain: "old.test".into(),
        };
        let prior = candidate(root, &params, "original".into()).unwrap();
        write_definition(&plist, &prior.raw, 0o644).unwrap();
        manager.bootstrap().unwrap();
        let before = manager.observe().unwrap();
        before.ensure_owner(&params.config_path).unwrap();
        assert!(before
            .ensure_owner(&root.join("another.toml"))
            .unwrap_err()
            .to_string()
            .contains("different configuration"));
        params.hyphad_bin = new_binary;
        params.api_listen = None;
        params.dns_listen = Some("127.0.0.1:15353".parse().unwrap());
        params.socket_path = root.join("new.sock");
        let change = ServiceChange {
            before,
            candidate: candidate(root, &params, "replacement".into()).unwrap(),
        };
        assert_eq!(change.previous_socket().unwrap(), root.join("old.sock"));

        fs::write(root.join("fail-before"), b"").unwrap();
        assert!(apply(&manager, &change).is_err());
        restore(&manager, &change, false, || Ok(()), || false).unwrap();
        assert_eq!(manager.observe().unwrap(), change.before);

        fs::write(root.join("fail-after"), b"").unwrap();
        assert!(apply(&manager, &change).is_err());
        assert_eq!(fs::read(&plist).unwrap(), change.candidate.raw);
        fs::write(root.join("fail-observe"), b"").unwrap();
        assert!(restore(&manager, &change, false, || Ok(()), || false)
            .unwrap_err()
            .to_string()
            .contains("outcome is uncertain"));
        fs::remove_file(root.join("fail-observe")).unwrap();
        restore(&manager, &change, false, || Ok(()), || false).unwrap();
        assert_eq!(fs::read(&plist).unwrap(), prior.raw);
        assert_eq!(fs::read(&prior.command[0]).unwrap(), b"original binary");
        let restored = manager.observe().unwrap();
        assert!(!restored.instances.is_empty());
        assert_eq!(restored.definition, change.before.definition);
        let mark = fs::read_to_string(root.join("calls")).unwrap();
        assert_eq!(
            mark.lines()
                .filter(|command| *command == "bootstrap")
                .count(),
            3
        );
    }

    #[test]
    fn launchd_restarts_old_definition_after_keepalive_loaded_candidate() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        let stub = root.join("launchctl");
        let plist = root.join("service.plist");
        // Capture the identity read at startup, independently of node.toml.
        let script = LAUNCHCTL.replace(
            "cp \"$3\" \"$root/loaded\"",
            "cp \"$3\" \"$root/loaded\"; cp \"$root/node.toml\" \"$root/running-identity\"",
        );
        write_definition(&stub, script.as_bytes(), 0o755).unwrap();
        let manager = Manager {
            path: &plist,
            launchctl: &stub,
            plutil: Path::new("/usr/bin/plutil"),
            instance: |pid| Some(pid.to_string()),
        };
        let params = ServiceInstallParams {
            hyphad_bin: root.join("old-daemon"),
            config_path: root.join("node.toml"),
            socket_path: root.join("old.sock"),
            api_listen: None,
            dns_listen: None,
            dns_domain: "old.test".into(),
        };
        fs::write(&params.hyphad_bin, b"daemon").unwrap();
        fs::write(&params.config_path, b"old identity").unwrap();
        let prior = candidate(root, &params, "original".into()).unwrap();
        write_definition(&plist, &prior.raw, 0o644).unwrap();
        manager.bootstrap().unwrap();
        let change = ServiceChange {
            before: manager.observe().unwrap(),
            candidate: candidate(root, &params, "replacement".into()).unwrap(),
        };
        fs::write(&params.config_path, b"candidate identity").unwrap();
        // Model a monitored restart under the existing definition during publication.
        manager.bootstrap().unwrap();
        let restarted = manager.observe().unwrap();
        assert!(restarted.matches_restored(&change.before));
        assert_ne!(restarted.instances, change.before.instances);
        assert!(apply(&manager, &change).is_err());
        assert_eq!(
            fs::read(root.join("running-identity")).unwrap(),
            b"candidate identity"
        );
        fs::write(&params.config_path, b"old identity").unwrap();
        let restored = restore(&manager, &change, true, || Ok(()), || false).unwrap();
        verify_restored_instance(&manager, &change, &restored).unwrap();
        assert_ne!(restored.instances, restarted.instances);
        assert_eq!(
            fs::read(root.join("running-identity")).unwrap(),
            b"old identity"
        );
        assert_eq!(fs::read(&plist).unwrap(), prior.raw);
    }
}

pub fn configure_dns(params: &ServiceInstallParams) -> Result<()> {
    let domain = hypha_config::normalize_dns_domain(&params.dns_domain)?;
    reconcile_resolvers(
        Path::new("/etc/resolver"),
        params.dns_listen.map(|address| (domain.as_str(), address)),
    )
}

pub(super) fn reconcile_resolvers(
    dir: &std::path::Path,
    target: Option<(&str, SocketAddr)>,
) -> Result<()> {
    if let Some((domain, address)) = target {
        let contents = format!(
            "{RESOLVER_MARKER}\nnameserver {}\nport {}\n",
            address.ip(),
            address.port()
        );
        write_resolver(dir, domain, contents.as_bytes())?;
    }
    for (domain, _) in managed_resolvers(dir)? {
        if Some(domain.as_str()) != target.map(|(domain, _)| domain) {
            fs::remove_file(dir.join(domain))?;
        }
    }
    Ok(())
}

const RESOLVER_MARKER: &str = "# Managed by Hypha Mesh VPN";

fn is_managed_resolver(contents: &[u8]) -> bool {
    contents.split(|byte| *byte == b'\n').next() == Some(RESOLVER_MARKER.as_bytes())
}

pub(super) fn managed_resolvers(dir: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(error) => return Err(error.into()),
    };
    let mut managed = vec![];
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_file() {
            let bytes = fs::read(entry.path())?;
            if is_managed_resolver(&bytes) {
                managed.push((
                    entry
                        .file_name()
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("invalid managed resolver name"))?,
                    bytes,
                ));
            }
        }
    }
    managed.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(managed)
}

fn write_resolver(dir: &Path, name: &str, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    ensure!(
        Path::new(name)
            .file_name()
            .is_some_and(|value| value == name),
        "invalid resolver file name"
    );
    fs::create_dir_all(dir)?;
    let destination = dir.join(name);
    match fs::symlink_metadata(&destination) {
        Ok(metadata) => {
            ensure!(
                metadata.is_file() && is_managed_resolver(&fs::read(&destination)?),
                "user resolver already exists at {}",
                destination.display()
            );
            if fs::read(&destination)? == bytes {
                return Ok(());
            }
            return write_definition(&destination, bytes, 0o644);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    let mut temporary = tempfile::NamedTempFile::new_in(dir)?;
    temporary.write_all(bytes)?;
    temporary
        .as_file()
        .set_permissions(fs::Permissions::from_mode(0o644))?;
    temporary.as_file().sync_all()?;
    temporary.persist_noclobber(&destination).with_context(|| {
        format!(
            "could not create managed resolver at {}",
            destination.display()
        )
    })?;
    Ok(())
}

pub(super) fn restore_resolvers(dir: &Path, snapshot: &[(String, Vec<u8>)]) -> Result<()> {
    for (name, contents) in snapshot {
        write_resolver(dir, name, contents)?;
    }
    for (name, _) in managed_resolvers(dir)? {
        if !snapshot.iter().any(|(old, _)| *old == name) {
            fs::remove_file(dir.join(name))?;
        }
    }
    Ok(())
}

pub(super) fn clear_profile_dns() -> Result<()> {
    let entries = match fs::read_dir("/etc/resolver") {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_file()
            && fs::read(entry.path())?.starts_with(b"# Managed by Hypha Profile\n")
        {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}
