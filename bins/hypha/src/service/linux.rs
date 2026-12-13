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

impl ServiceManager for Manager<'_> {
    fn observe(&self) -> Result<Registration> {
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
        ensure!(
            match field("ActiveState")? {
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
        Ok(Registration {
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
        })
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

pub fn service_status() -> Result<()> {
    let state = manager().observe()?;
    println!(
        "Hypha systemd unit: registered={}, enabled={}, running={}",
        state.definition.is_some(),
        state.enabled,
        !state.instances.is_empty()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
