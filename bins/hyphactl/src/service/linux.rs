use super::*;

const NAME: &str = "hypha.service";
const UNIT: &str = "/etc/systemd/system/hypha.service";

pub(super) fn state_dir() -> Result<PathBuf> {
    Ok("/var/lib/hypha-service".into())
}

pub(super) struct Manager<'a> {
    path: &'a Path,
    systemctl: &'a Path,
}

pub(super) fn manager() -> Manager<'static> {
    Manager {
        path: Path::new(UNIT),
        systemctl: Path::new("/usr/bin/systemctl"),
    }
}

pub(super) fn candidate(
    _: &Path,
    params: &ServiceInstallParams,
    marker: String,
) -> Result<Candidate> {
    let binary = params
        .hyphad_bin
        .canonicalize()
        .context("could not resolve replacement hyphad")?;
    let command = std::iter::once(binary.to_str().context("invalid daemon path")?.to_owned())
        .chain(build_daemon_args(params))
        .collect::<Vec<_>>();
    let exec = command
        .iter()
        .map(|arg| {
            format!(
                "\"{}\"",
                arg.replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('%', "%%")
                    .replace('\n', "\\n")
                    .replace('\r', "\\r")
                    .replace('\t', "\\t")
            )
        })
        .collect::<Vec<_>>()
        .join(" ");
    let raw = format!(
        r#"# {marker}
[Unit]
Description=Hypha Decentralized Mesh VPN Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=:{exec}
Restart=always
RestartSec=3
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
"#
    )
    .into_bytes();
    Ok(Candidate {
        marker,
        command,
        raw,
    })
}

// Parse the single ExecStart supported by the installer. Unknown expansions,
// multiple commands and drop-ins make service ownership ambiguous.
fn unit_command(raw: &[u8]) -> Result<Vec<String>> {
    let mut service = false;
    let mut exec = None;
    for line in std::str::from_utf8(raw)?.lines().map(str::trim) {
        if line.starts_with('[') {
            service = line == "[Service]";
        } else if service {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim() == "ExecStart" {
                    ensure!(
                        exec.replace(value.trim()).is_none(),
                        "multiple systemd ExecStart assignments"
                    );
                }
            }
        }
    }
    let exec = exec.context("systemd unit has no ExecStart")?;
    let literal = exec.starts_with(':');
    let mut chars = exec.trim_start_matches(':').chars().peekable();
    let mut command = Vec::new();
    while let Some(ch) = chars.next() {
        if ch.is_ascii_whitespace() {
            continue;
        }
        let quote = matches!(ch, '\'' | '"').then_some(ch);
        let mut arg = String::new();
        let mut current = if quote.is_some() {
            chars.next()
        } else {
            Some(ch)
        };
        loop {
            match current {
                None if quote.is_some() => anyhow::bail!("unterminated systemd argument"),
                None => break,
                Some(ch) if Some(ch) == quote => {
                    ensure!(
                        chars.peek().is_none_or(|ch| ch.is_ascii_whitespace()),
                        "invalid systemd argument quoting"
                    );
                    break;
                }
                Some(ch) if quote.is_none() && ch.is_ascii_whitespace() => break,
                Some('\\') => arg.push(match chars.next() {
                    Some('\\') => '\\',
                    Some('"') => '"',
                    Some('\'') => '\'',
                    Some('n') => '\n',
                    Some('r') => '\r',
                    Some('t') => '\t',
                    Some('s') => ' ',
                    _ => anyhow::bail!("unsupported systemd argument escape"),
                }),
                Some('%') if chars.next() == Some('%') => arg.push('%'),
                Some('%') => anyhow::bail!("ambiguous systemd command"),
                Some('$') if !literal => {
                    anyhow::bail!("systemd argument uses environment expansion")
                }
                Some(ch) => arg.push(ch),
            }
            current = chars.next();
        }
        ensure!(quote.is_some() || arg != ";", "multiple systemd commands");
        command.push(arg);
    }
    ensure!(
        command
            .first()
            .is_some_and(|exe| Path::new(exe).is_absolute()),
        "systemd executable is not an absolute path"
    );
    Ok(command)
}

impl Manager<'_> {
    fn systemctl(&self, args: &[&str]) -> Result<Output> {
        require_success(Command::new(self.systemctl).args(args).env("LC_ALL", "C"))
    }
}

impl Manager<'_> {
    pub(super) fn observe_status(&self) -> Result<(Registration, Option<String>)> {
        let output = self.systemctl(&["show", NAME, "--all", "--property=LoadState,FragmentPath,DropInPaths,UnitFileState,ActiveState,MainPID,InvocationID,NeedDaemonReload"])?;
        let report = std::str::from_utf8(&output.stdout)?;
        let field = |key| {
            report
                .lines()
                .filter_map(|line| line.split_once('='))
                .find_map(|(k, v)| (k == key).then_some(v))
                .with_context(|| format!("missing systemd {key} property"))
        };
        let raw = read_definition(self.path)?;
        let reload_pending = match field("NeedDaemonReload")? {
            "yes" => true,
            "no" => false,
            _ => anyhow::bail!("unknown systemd reload state"),
        };
        let (loaded, enabled) = match field("LoadState")? {
            "not-found" if raw.is_none() || reload_pending => (false, false),
            "loaded" => {
                ensure!(
                    same_path(Path::new(field("FragmentPath")?), self.path)
                        && (raw.is_some() || reload_pending)
                        && field("DropInPaths")?.is_empty(),
                    "systemd unit differs from the managed definition on disk"
                );
                let enabled = match field("UnitFileState")? {
                    "enabled" => true,
                    "disabled" => false,
                    other => anyhow::bail!("unsupported Hypha systemd unit file state: {other}"),
                };
                (true, enabled)
            }
            state => anyhow::bail!("systemd registration is uncertain (LoadState={state})"),
        };
        let pid = field("MainPID")?.parse::<u32>()?;
        let active = field("ActiveState")?;
        let transition = matches!(active, "activating" | "deactivating" | "reloading")
            .then(|| active.to_owned());
        ensure!(
            transition.is_some()
                || match active {
                    "active" => pid > 0,
                    "inactive" | "failed" => pid == 0,
                    _ => false,
                },
            "systemd service is transitioning; retry when it has settled"
        );
        let definition = raw
            .map(|raw| -> Result<_> {
                Ok(Definition {
                    command: unit_command(&raw)?,
                    raw,
                    security: String::new(),
                })
            })
            .transpose()?;
        let invocation = field("InvocationID").unwrap_or_default();
        let unique_instances = invocation.len() == 32
            && invocation.bytes().all(|byte| byte.is_ascii_hexdigit())
            && invocation.bytes().any(|byte| byte != b'0');
        Ok((
            Registration {
                definition,
                loaded,
                enabled,
                reload_pending,
                instances: (pid != 0)
                    .then(|| {
                        if unique_instances {
                            format!("{pid}:{invocation}")
                        } else {
                            pid.to_string()
                        }
                    })
                    .into_iter()
                    .collect(),
                unique_instances,
            },
            transition,
        ))
    }
}

impl ServiceManager for Manager<'_> {
    fn observe(&self) -> Result<Registration> {
        let (registration, transition) = self.observe_status()?;
        ensure!(
            transition.is_none(),
            "systemd service is transitioning; retry when it has settled"
        );
        Ok(registration)
    }

    fn replace(&self, _: &Registration, candidate: &Candidate) -> Result<()> {
        write_definition(self.path, &candidate.raw, 0o644)?;
        self.systemctl(&["daemon-reload"])?;
        self.systemctl(&["enable", NAME, "--no-reload"])?;
        self.systemctl(&["restart", NAME])?;
        Ok(())
    }

    fn restore(&self, current: &Registration, before: &Registration) -> Result<()> {
        ensure!(
            self.observe()? == *current,
            "systemd service changed before recovery"
        );
        if !current.instances.is_empty() {
            self.systemctl(&["stop", NAME])?;
        }
        if current.enabled && !before.enabled {
            self.systemctl(&["disable", NAME, "--no-reload"])?;
        }
        if current.definition != before.definition {
            if let Some(old) = &before.definition {
                write_definition(self.path, &old.raw, 0o644)?;
            } else if current.definition.is_some() {
                fs::remove_file(self.path)?;
            }
        }
        if current.definition != before.definition || current.reload_pending {
            self.systemctl(&["daemon-reload"])?;
        }
        if !current.enabled && before.enabled {
            self.systemctl(&["enable", NAME, "--no-reload"])?;
        }
        if !before.instances.is_empty() {
            self.systemctl(&["start", NAME])?;
        }
        Ok(())
    }
}

pub(super) fn lifecycle(operation: &str) -> Result<()> {
    let manager = manager();
    let status = manager.observe()?;
    ensure!(
        status.loaded && status.definition.is_some() && !status.reload_pending,
        "Hypha service is not installed or requires daemon-reload"
    );
    manager.systemctl(&[operation, NAME])?;
    Ok(())
}

/// Query the effective command, including any drop-in, without changing the unit.
pub(super) fn update_registration() -> Result<Option<UpdateRegistration>> {
    let manager = manager();
    let output = manager.systemctl(&[
        "show",
        NAME,
        "-p",
        "LoadState",
        "-p",
        "NeedDaemonReload",
        "-p",
        "MainPID",
        "-p",
        "ExecStart",
    ])?;
    parse_update_registration(&output.stdout)
}

fn parse_update_registration(raw: &[u8]) -> Result<Option<UpdateRegistration>> {
    let text = std::str::from_utf8(raw)?;
    let field = |key| {
        text.lines()
            .filter_map(|line| line.split_once('='))
            .find_map(|(k, v)| (k == key).then_some(v))
            .with_context(|| format!("missing systemd {key} property"))
    };
    if field("LoadState")? == "not-found" {
        return Ok(None);
    }
    ensure!(
        field("LoadState")? == "loaded" && field("NeedDaemonReload")? == "no",
        "Hypha service is unavailable or requires daemon-reload"
    );
    let exec = field("ExecStart")?
        .strip_prefix("{ path=")
        .context("unsupported systemd ExecStart")?;
    let (program, argv) = exec
        .split_once(" ; argv[]=")
        .context("missing systemd argv")?;
    let (argv, properties) = argv
        .split_once(" ; ignore_errors=")
        .context("unsupported systemd ExecStart properties")?;
    ensure!(
        !properties.contains("{ path=") && Path::new(program).is_absolute(),
        "expected one absolute systemd executable"
    );
    let args = unit_command(format!("[Service]\nExecStart=:{argv}\n").as_bytes())?;
    ensure!(
        args.first()
            .is_some_and(|exe| same_path(Path::new(exe), Path::new(program))),
        "ambiguous systemd service command"
    );
    Ok(Some(UpdateRegistration {
        daemon: PathBuf::from(program),
        config: argument(&args, "--config").map(PathBuf::from),
        socket: argument(&args, "--socket").map(PathBuf::from),
        running: field("MainPID")?.parse::<u32>()? != 0,
    }))
}

pub(super) fn update_lifecycle(operation: &str) -> Result<()> {
    manager().systemctl(&[operation, NAME])?;
    Ok(())
}

#[cfg(test)]
#[test]
fn update_reads_effective_service_without_rewriting_drop_ins() {
    let properties = b"LoadState=loaded\nNeedDaemonReload=no\nMainPID=42\nExecStart={ path=/usr/local/bin/hyphad ; argv[]=/usr/local/bin/hyphad --config /etc/hypha/node.toml --socket /run/hypha/hypha.sock --api-listen 127.0.0.1:8081 ; ignore_errors=no ; pid=42 }\n";
    let reg = parse_update_registration(properties).unwrap().unwrap();
    assert_eq!(reg.daemon, Path::new("/usr/local/bin/hyphad"));
    assert_eq!(
        reg.config.as_deref(),
        Some(Path::new("/etc/hypha/node.toml"))
    );
    assert_eq!(
        reg.socket.as_deref(),
        Some(Path::new("/run/hypha/hypha.sock"))
    );
    assert!(reg.running);
}

const RESOLVED_DROP_IN: &str = "/etc/systemd/resolved.conf.d/99-hypha.conf";
const RESOLVED_MARKER: &str = "# Managed by Hypha Mesh VPN\n";

fn set_resolved(
    path: &Path,
    contents: Option<&[u8]>,
    mut reload: impl FnMut() -> Result<()>,
) -> Result<()> {
    let old = read_definition(path)?;
    if old
        .as_ref()
        .is_some_and(|bytes| !bytes.starts_with(RESOLVED_MARKER.as_bytes()))
    {
        if contents.is_none() {
            return Ok(());
        }
        anyhow::bail!(
            "resolver configuration {} belongs to another application",
            path.display()
        );
    }
    if old.as_deref() == contents {
        return Ok(());
    }
    let write = |contents: Option<&[u8]>| -> Result<()> {
        if let Some(contents) = contents {
            fs::create_dir_all(path.parent().context("invalid resolved drop-in path")?)?;
            write_definition(path, contents, 0o644)
        } else {
            fs::remove_file(path)?;
            Ok(())
        }
    };
    write(contents)?;
    if let Err(error) = reload() {
        write(old.as_deref()).context("failed restoring the previous systemd-resolved drop-in")?;
        if let Err(recovery) = reload() {
            return Err(error.context(format!(
                "could not reload the restored resolver configuration: {recovery:#}"
            )));
        }
        return Err(error);
    }
    Ok(())
}

fn resolved_active() -> Result<bool> {
    let output = run_command(
        Command::new("/usr/bin/systemctl").args(["is-active", "systemd-resolved.service"]),
    )?;
    match String::from_utf8_lossy(&output.stdout).trim() {
        "active" => Ok(true),
        "inactive" | "failed" | "unknown" | "deactivating" => Ok(false),
        other => anyhow::bail!(
            "could not inspect systemd-resolved ({other}): {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ),
    }
}

fn reload_resolved() -> Result<()> {
    if resolved_active()? {
        manager().systemctl(&["restart", "systemd-resolved.service"])?;
    }
    Ok(())
}

fn resolved_contents(address: SocketAddr, domain: &str) -> Result<String> {
    let domain = hypha_config::normalize_dns_domain(domain)?;
    let address = if address.port() == 53 {
        address.ip().to_string()
    } else {
        address.to_string()
    };
    Ok(format!(
        "{RESOLVED_MARKER}[Resolve]\nDNS={address}\nDomains=~{domain}\n"
    ))
}

pub fn configure_dns(params: &ServiceInstallParams) -> Result<()> {
    let Some(address) = params.dns_listen else {
        return clear_resolved();
    };
    let domain = hypha_config::normalize_dns_domain(&params.dns_domain)?;
    if resolved_active()? {
        let contents = resolved_contents(address, &domain)?;
        set_resolved(
            Path::new(RESOLVED_DROP_IN),
            Some(contents.as_bytes()),
            reload_resolved,
        )?;
        eprintln!("MagicDNS: *.{domain} via {address} (systemd-resolved)");
    } else {
        eprintln!("MagicDNS listens on {address}. systemd-resolved is inactive. To use dnsmasq for split DNS, add `server=/{domain}/{}#{}` to /etc/dnsmasq.d/99-hypha.conf, then run `sudo systemctl restart dnsmasq` and point the host resolver at dnsmasq.", address.ip(), address.port());
    }
    Ok(())
}

pub(super) fn resolved_snapshot() -> Result<Option<Vec<u8>>> {
    Ok(read_definition(Path::new(RESOLVED_DROP_IN))?
        .filter(|bytes| bytes.starts_with(RESOLVED_MARKER.as_bytes())))
}

pub(super) fn restore_resolved(contents: Option<&[u8]>) -> Result<()> {
    set_resolved(Path::new(RESOLVED_DROP_IN), contents, reload_resolved)
}

pub(super) fn clear_resolved() -> Result<()> {
    restore_resolved(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_drop_in_reconciles_and_rolls_back_without_touching_host_dns() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("resolved.conf.d/99-hypha.conf");
        let previous = resolved_contents("100.64.0.1:53".parse().unwrap(), "hypha").unwrap();
        assert_eq!(
            previous,
            "# Managed by Hypha Mesh VPN\n[Resolve]\nDNS=100.64.0.1\nDomains=~hypha\n"
        );
        set_resolved(&path, Some(previous.as_bytes()), || Ok(())).unwrap();
        let next = resolved_contents("127.0.0.1:15353".parse().unwrap(), "mesh.lan").unwrap();
        let mut attempts = 0;
        assert!(set_resolved(&path, Some(next.as_bytes()), || {
            attempts += 1;
            if attempts == 1 {
                anyhow::bail!("stub restart failed");
            }
            Ok(())
        })
        .is_err());
        assert_eq!(attempts, 2);
        assert_eq!(fs::read_to_string(&path).unwrap(), previous);
        set_resolved(&path, None, || Ok(())).unwrap();
        assert!(!path.exists());
        fs::write(&path, b"user config").unwrap();
        set_resolved(&path, None, || unreachable!()).unwrap();
        assert!(set_resolved(&path, Some(next.as_bytes()), || unreachable!()).is_err());
        assert_eq!(fs::read(&path).unwrap(), b"user config");
    }

    const SYSTEMCTL: &str = r#"#!/bin/sh
set -eu
root=${0%/*}
unit="$root/hypha.service"
printf '%s\n' "$1" >> "$root/calls"
case "$1" in
  show)
    if [ -f "$root/loaded" ]; then printf 'LoadState=loaded\nFragmentPath=%s\n' "$unit"; else printf 'LoadState=not-found\nFragmentPath=\n'; fi
    if [ -f "$root/enabled" ]; then echo UnitFileState=enabled; else echo UnitFileState=disabled; fi
    if [ -f "$root/pid" ]; then
      printf 'ActiveState=active\nMainPID=%s\nInvocationID=%032x\n' "$(cat "$root/pid")" "$(cat "$root/invocation")"
    else
      printf 'ActiveState=inactive\nMainPID=0\nInvocationID=\n'
    fi
    if cmp -s "$unit" "$root/loaded" || { [ ! -f "$unit" ] && [ ! -f "$root/loaded" ]; }; then echo NeedDaemonReload=no; else echo NeedDaemonReload=yes; fi
    echo DropInPaths=
    ;;
  daemon-reload)
    if [ -f "$root/fail-reload" ]; then rm "$root/fail-reload"; exit 1; fi
    if [ -f "$unit" ]; then cp "$unit" "$root/loaded"; else rm -f "$root/loaded"; fi
    ;;
  enable) touch "$root/enabled";;
  disable) rm -f "$root/enabled";;
  start|restart)
    printf '%s\n' "$$" > "$root/pid"
    printf '%s\n' "$$" > "$root/invocation"
    if [ -f "$root/node.toml" ]; then cp "$root/node.toml" "$root/running-identity"; fi
    ;;
  stop) rm -f "$root/pid";;
  *) exit 2;;
esac
"#;

    #[test]
    fn systemd_stub_recovers_failed_reload_and_preserves_disabled_state() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        let unit = root.join("hypha.service");
        let stub = root.join("systemctl");
        write_definition(&stub, SYSTEMCTL.as_bytes(), 0o755).unwrap();
        let manager = Manager {
            path: &unit,
            systemctl: &stub,
        };
        let binary = root.join("hyphad");
        fs::write(&binary, b"executable").unwrap();
        let mut params = ServiceInstallParams {
            hyphad_bin: binary,
            config_path: root.join("node $ \' 测试%.toml"),
            socket_path: root.join("original socket"),
            api_listen: Some("127.0.0.1:8234".parse().unwrap()),
            dns_listen: Some("127.0.0.1:15354".parse().unwrap()),
            dns_domain: "old.test".into(),
        };
        let old = candidate(root, &params, "original".into()).unwrap();
        assert_eq!(unit_command(&old.raw).unwrap(), old.command);
        write_definition(&unit, &old.raw, 0o644).unwrap();
        manager.systemctl(&["daemon-reload"]).unwrap();
        let before = manager.observe().unwrap();
        before.ensure_owner(&params.config_path).unwrap();
        assert!(before.ensure_owner(&root.join("other.toml")).is_err());
        params.api_listen = None;
        params.socket_path = root.join("candidate.sock");
        let change = ServiceChange {
            before,
            candidate: candidate(root, &params, "replacement".into()).unwrap(),
        };

        fs::write(root.join("fail-reload"), b"").unwrap();
        assert!(apply(&manager, &change).is_err());
        assert!(manager.observe().unwrap().reload_pending);
        restore(&manager, &change, false, || Ok(()), || false).unwrap();
        assert_eq!(manager.observe().unwrap(), change.before);
        apply(&manager, &change).unwrap();
        assert!(!manager.observe().unwrap().instances.is_empty());
        restore(&manager, &change, false, || Ok(()), || false).unwrap();
        assert_eq!(manager.observe().unwrap(), change.before);
        assert_eq!(fs::read(&unit).unwrap(), old.raw);
    }

    #[test]
    fn systemd_restarts_old_definition_when_pid_is_reused() {
        let scratch = tempfile::tempdir().unwrap();
        let root = scratch.path();
        let unit = root.join("hypha.service");
        let stub = root.join("systemctl");
        write_definition(&stub, SYSTEMCTL.as_bytes(), 0o755).unwrap();
        let manager = Manager {
            path: &unit,
            systemctl: &stub,
        };
        let params = ServiceInstallParams {
            hyphad_bin: root.join("hyphad"),
            config_path: root.join("node.toml"),
            socket_path: root.join("old.sock"),
            api_listen: None,
            dns_listen: None,
            dns_domain: "old.test".into(),
        };
        fs::write(&params.hyphad_bin, b"daemon").unwrap();
        fs::write(&params.config_path, b"old identity").unwrap();
        let old = candidate(root, &params, "original".into()).unwrap();
        write_definition(&unit, &old.raw, 0o644).unwrap();
        manager.systemctl(&["daemon-reload"]).unwrap();
        manager.systemctl(&["start", NAME]).unwrap();
        let change = ServiceChange {
            before: manager.observe().unwrap(),
            candidate: candidate(root, &params, "replacement".into()).unwrap(),
        };
        let pid = fs::read(root.join("pid")).unwrap();
        fs::write(&params.config_path, b"candidate identity").unwrap();
        manager.systemctl(&["restart", NAME]).unwrap();
        fs::write(root.join("pid"), pid).unwrap();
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
        assert_eq!(
            fs::read(root.join("running-identity")).unwrap(),
            b"old identity"
        );
        assert_eq!(fs::read(&unit).unwrap(), old.raw);
    }
}
