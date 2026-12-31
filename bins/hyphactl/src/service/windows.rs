#[cfg(windows)]
use super::*;

const TASK_NAME: &str = "HyphaDaemon";
const TASK_SCRIPT: &str = include_str!("windows-task.ps1");
#[cfg(windows)]
const NRPT_SNAPSHOT_SCRIPT: &str = include_str!("windows-nrpt-snapshot.ps1");

fn quote_argument(arg: &str) -> String {
    let mut quoted = String::from("\"");
    let mut backslashes = 0;
    for ch in arg.chars() {
        if ch == '\\' {
            backslashes += 1;
            continue;
        }
        quoted.extend(std::iter::repeat_n(
            '\\',
            if ch == '"' {
                backslashes * 2 + 1
            } else {
                backslashes
            },
        ));
        backslashes = 0;
        quoted.push(ch);
    }
    quoted.extend(std::iter::repeat_n('\\', backslashes * 2));
    quoted.push('"');
    quoted
}

#[cfg(windows)]
fn system_directory() -> Result<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buffer = vec![0; 32768];
    let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    ensure!(
        length > 0 && length < buffer.len(),
        "cannot resolve the Windows system directory"
    );
    Ok(std::ffi::OsString::from_wide(&buffer[..length]).into())
}

#[cfg(windows)]
fn powershell() -> Result<Command> {
    Ok(Command::new(
        system_directory()?.join(r"WindowsPowerShell\v1.0\powershell.exe"),
    ))
}

#[cfg(windows)]
fn powershell_script(script: &str) -> Result<Command> {
    use base64::{engine::general_purpose::STANDARD, Engine};

    // Windows PowerShell expects UTF-16LE for -EncodedCommand. This preserves
    // multiline scripts and embedded quotes through Windows argument parsing.
    let bytes: Vec<_> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut command = powershell()?;
    command
        .args(["-NoProfile", "-NonInteractive", "-EncodedCommand"])
        .arg(STANDARD.encode(bytes));
    Ok(command)
}

#[cfg(windows)]
pub(super) fn state_dir() -> Result<PathBuf> {
    // Use the protected system directory for the privileged recovery record.
    Ok(system_directory()?.join("HyphaService"))
}

#[cfg(windows)]
pub(super) fn candidate(
    _: &Path,
    params: &ServiceInstallParams,
    marker: String,
) -> Result<Candidate> {
    let binary = std::path::absolute(&params.hyphad_bin)?;
    ensure!(
        binary.is_file(),
        "could not find replacement hyphad at {}",
        binary.display()
    );
    let command = std::iter::once(binary.to_str().context("invalid daemon path")?.to_owned())
        .chain(build_daemon_args(params))
        .chain([
            "--log-file".to_owned(),
            params
                .config_path
                .with_file_name("hyphad.log")
                .display()
                .to_string(),
        ])
        .collect();
    Ok(Candidate {
        marker,
        command,
        raw: vec![],
    })
}

#[cfg(windows)]
fn split_arguments(arguments: &str) -> Result<Vec<String>> {
    use windows_sys::Win32::{Foundation::LocalFree, UI::Shell::CommandLineToArgvW};
    // CommandLineToArgvW interprets argv[0] differently from later fields.
    let command: Vec<u16> = format!("hyphad {arguments}\0").encode_utf16().collect();
    let mut count = 0;
    let argv = unsafe { CommandLineToArgvW(command.as_ptr(), &mut count) };
    ensure!(
        !argv.is_null() && count > 0,
        "could not parse Windows task arguments"
    );
    let args = unsafe { std::slice::from_raw_parts(argv, count as usize) };
    let result = args[1..]
        .iter()
        .map(|&arg| {
            let length = (0..)
                .take_while(|&index| unsafe { *arg.add(index) != 0 })
                .count();
            String::from_utf16(unsafe { std::slice::from_raw_parts(arg, length) })
        })
        .collect::<std::result::Result<Vec<_>, _>>();
    unsafe {
        LocalFree(argv.cast());
    }
    Ok(result?)
}

#[cfg(windows)]
pub(super) struct Manager;

#[cfg(windows)]
pub(super) fn manager() -> Manager {
    Manager
}

#[cfg(windows)]
fn task_request(request: &serde_json::Value) -> Result<Vec<u8>> {
    use std::io::Write;
    use std::process::Stdio;
    let mut request = request.clone();
    request["taskName"] = serde_json::json!(TASK_NAME);
    let mut process = powershell_script(TASK_SCRIPT)?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // ASCII JSON avoids dependence on the console code page with redirected stdin.
    let mut input = String::new();
    for ch in serde_json::to_string(&request)?.encode_utf16() {
        if ch <= 0x7f {
            input.push(char::from_u32(ch as u32).unwrap());
        } else {
            use std::fmt::Write;
            write!(input, "\\u{ch:04x}")?;
        }
    }
    let written = process
        .stdin
        .take()
        .context("missing Task Scheduler script input")?
        .write_all(input.as_bytes());
    let output = process.wait_with_output()?;
    ensure!(
        output.status.success(),
        "Windows Task Scheduler: {} {}",
        String::from_utf8_lossy(&output.stdout).trim(),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    written?;
    Ok(output.stdout)
}

#[cfg(windows)]
fn task_snapshot(state: &Registration) -> Option<serde_json::Value> {
    let definition = state.definition.as_ref()?;
    Some(
        serde_json::json!({"xml": String::from_utf8_lossy(&definition.raw), "security": definition.security, "enabled": state.enabled, "instances": state.instances}),
    )
}

#[cfg(windows)]
impl ServiceManager for Manager {
    fn observe(&self) -> Result<Registration> {
        #[derive(Deserialize)]
        struct Task {
            xml: String,
            security: String,
            enabled: bool,
            instances: Vec<String>,
            executable: String,
            arguments: Option<String>,
        }
        let output = task_request(&serde_json::json!({"operation": "observe"}))
            .context("could not query the HyphaDaemon scheduled task")?;
        let task: Option<Task> = serde_json::from_slice(&output)
            .context("Windows Task Scheduler returned no valid JSON for HyphaDaemon")?;
        let (definition, enabled, mut instances) = if let Some(task) = task {
            let mut command = vec![task.executable];
            command.extend(split_arguments(
                task.arguments.as_deref().unwrap_or_default(),
            )?);
            (
                Some(Definition {
                    raw: task.xml.into_bytes(),
                    command,
                    security: task.security,
                }),
                task.enabled,
                task.instances,
            )
        } else {
            (None, false, vec![])
        };
        instances.sort();
        Ok(Registration {
            loaded: definition.is_some(),
            definition,
            enabled,
            instances,
            reload_pending: false,
            unique_instances: true,
        })
    }

    fn replace(&self, before: &Registration, candidate: &Candidate) -> Result<()> {
        let args = candidate.command[1..]
            .iter()
            .map(|arg| quote_argument(arg))
            .collect::<Vec<_>>()
            .join(" ");
        task_request(
            &serde_json::json!({"operation": "replace", "expected": task_snapshot(before), "marker": candidate.marker, "executable": candidate.command[0], "arguments": args}),
        )?;
        Ok(())
    }

    fn restore(&self, current: &Registration, before: &Registration) -> Result<()> {
        task_request(
            &serde_json::json!({"operation": "restore", "expected": task_snapshot(current), "old": task_snapshot(before)}),
        )?;
        Ok(())
    }
}

#[cfg(windows)]
pub(super) fn stop_task_for_update() -> Result<()> {
    task_request(&serde_json::json!({"operation": "stop_for_update"}))?;
    Ok(())
}

#[cfg(windows)]
pub(super) fn lifecycle(operation: &str) -> Result<()> {
    let registration = manager().observe()?;
    ensure!(
        registration.definition.is_some(),
        "Hypha service is not installed"
    );
    task_request(
        &serde_json::json!({"operation": operation, "expected": task_snapshot(&registration)}),
    )?;
    // Task Scheduler may terminate the process without letting it remove its rules.
    if matches!(operation, "stop" | "restart") {
        clear_profile_dns().context("could not clear stopped profile MagicDNS rules")?;
    }
    Ok(())
}

#[cfg(windows)]
pub fn configure_dns(params: &ServiceInstallParams) -> Result<()> {
    clear_dns()?;
    if let Some(addr) = params.dns_listen.filter(|addr| addr.port() == 53) {
        let domain = hypha_config::normalize_dns_domain(&params.dns_domain)?;
        let script = format!("Add-DnsClientNrptRule -Namespace '.{domain}' -NameServers '{}' -Comment 'Hypha MagicDNS' -ErrorAction Stop", addr.ip());
        require_success(powershell()?.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &script,
        ]))?;
    }
    Ok(())
}

#[cfg(windows)]
#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct NrptRule {
    namespaces: Vec<String>,
    servers: Vec<String>,
}

#[cfg(windows)]
pub(super) fn nrpt_rules() -> Result<Vec<NrptRule>> {
    let result = require_success(&mut powershell_script(NRPT_SNAPSHOT_SCRIPT)?)
        .context("could not query Windows MagicDNS rules")?;
    serde_json::from_slice(&result.stdout)
        .context("Windows returned no valid JSON for the MagicDNS rules")
}

#[cfg(windows)]
pub(super) fn restore_nrpt_rules(previous: &[NrptRule]) -> Result<()> {
    if nrpt_rules()? == previous {
        return Ok(());
    }
    let literal = |value: &str| format!("'{}'", value.replace('\'', "''"));
    clear_dns()?;
    for rule in previous {
        let namespaces = rule
            .namespaces
            .iter()
            .map(|value| literal(value))
            .collect::<Vec<_>>()
            .join(",");
        let servers = rule
            .servers
            .iter()
            .map(|value| literal(value))
            .collect::<Vec<_>>()
            .join(",");
        let script = format!("Add-DnsClientNrptRule -Namespace @({namespaces}) -NameServers @({servers}) -Comment 'Hypha MagicDNS' -ErrorAction Stop");
        require_success(powershell()?.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &script,
        ]))?;
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn clear_dns() -> Result<()> {
    let script = "$ErrorActionPreference = 'Stop'; Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'Hypha MagicDNS' } | Remove-DnsClientNrptRule -Force";
    require_success(powershell()?.args(["-NoProfile", "-NonInteractive", "-Command", script]))?;
    Ok(())
}

#[cfg(windows)]
pub(super) fn clear_profile_dns() -> Result<()> {
    let script = "$ErrorActionPreference = 'Stop'; Get-DnsClientNrptRule | Where-Object { $_.Comment -eq 'Hypha Profile MagicDNS' } | Remove-DnsClientNrptRule -Force";
    require_success(powershell()?.args(["-NoProfile", "-NonInteractive", "-Command", script]))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn powershell_script_returns_json_after_multiple_lines() {
        let mut command =
            powershell_script("$ErrorActionPreference = 'Stop'\n[Console]::Out.WriteLine('null')")
                .unwrap();
        let output = require_success(&mut command).unwrap();
        assert!(
            serde_json::from_slice::<Option<serde_json::Value>>(&output.stdout)
                .unwrap()
                .is_none()
        );
    }

    #[cfg(windows)]
    #[test]
    fn nrpt_snapshot_serializes_windows_values_as_strings() {
        let fixture = r#"
function Get-DnsClientNrptRule {
    $namespace = [pscustomobject]@{ Value = '.hypha' }
    $namespace | Add-Member ScriptMethod ToString { return $this.Value } -Force
    [pscustomobject]@{
        Comment = 'Hypha MagicDNS'
        Namespace = @($namespace, '.lab.hypha')
        NameServers = @([ipaddress]'10.66.0.3', [ipaddress]'fd00::3')
    }
    [pscustomobject]@{
        Comment = 'Other policy'
        Namespace = @('.example.org')
        NameServers = @('192.0.2.53')
    }
}
"#;
        let script = format!("{fixture}\n{NRPT_SNAPSHOT_SCRIPT}");
        let output = require_success(&mut powershell_script(&script).unwrap()).unwrap();
        let rules: Vec<NrptRule> = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].namespaces, [".hypha", ".lab.hypha"]);
        assert_eq!(rules[0].servers, ["10.66.0.3", "fd00::3"]);
    }

    #[test]
    fn windows_task_registration_keeps_action_fields_and_reports_inner_recovery() {
        assert_eq!(
            quote_argument(r"C:\目录 with spaces\"),
            r#""C:\目录 with spaces\\""#
        );
        assert_eq!(quote_argument(r#"x\"y"#), r#""x\\\"y""#);
        assert_eq!(TASK_NAME, "HyphaDaemon");
        assert!(TASK_SCRIPT.contains("$task.Settings.RestartCount = 999"));
        assert!(TASK_SCRIPT.contains("$task.Settings.RestartInterval = 'PT1M'"));
        assert!(TASK_SCRIPT.contains("$name = $request.taskName"));
        assert!(TASK_SCRIPT.contains("$folder.GetTask($name)"));
        assert!(TASK_SCRIPT.contains("Stop-Task $previous"));
        assert!(TASK_SCRIPT.contains("$exec.Path = $request.executable"));
        assert!(TASK_SCRIPT.contains("$exec.Arguments = $request.arguments"));
        assert!(TASK_SCRIPT.contains("[Console]::Out.WriteLine('null')"));
        assert!(
            TASK_SCRIPT.find("$folder.RegisterTaskDefinition").unwrap()
                < TASK_SCRIPT.find("Stop-Task $replacement").unwrap()
        );
        assert!(TASK_SCRIPT.contains("$old.xml, 54, 'SYSTEM', $null, 5, $old.security"));
        assert!(TASK_SCRIPT.contains("COM restored the original task and running state"));
        assert!(TASK_SCRIPT.contains("COM verified that registration was unchanged"));
    }
}

#[cfg(windows)]
pub(super) fn elevated_update_command(
    exe: &Path,
    args: &[std::ffi::OsString],
    json: bool,
) -> Result<Command> {
    if hypha_updater::is_windows_administrator() {
        // The parent reports installation in JSON mode on Windows.
        let mut command = Command::new(exe);
        command.args(args);
        if json {
            command.stdout(std::process::Stdio::null());
        }
        return Ok(command);
    }
    let quote = |text: &str| format!("'{}'", text.replace('\'', "''"));
    let arguments = args
        .iter()
        .map(|arg| quote_argument(&arg.to_string_lossy()))
        .collect::<Vec<_>>()
        .join(" ");
    powershell_script(&format!("$ErrorActionPreference='Stop'; $p=Start-Process -FilePath {} -ArgumentList {} -Verb RunAs -Wait -PassThru; exit $p.ExitCode", quote(&exe.to_string_lossy()), quote(&arguments)))
}

#[cfg(windows)]
pub(super) fn desktop_running() -> bool {
    powershell_script(
        "if (Get-Process -Name Hypha -ErrorAction SilentlyContinue) { exit 0 }; exit 1",
    )
    .and_then(|mut cmd| Ok(cmd.status()?.success()))
    .unwrap_or(false)
}

#[cfg(windows)]
pub(super) fn update_display_version(version: &str) -> Result<()> {
    // Update the standard key and the GUID-based key used by packaging/windows/hypha.iss.
    ensure!(
        version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+".contains(&b)),
        "invalid Windows display version"
    );
    let script = format!(
        r"$ErrorActionPreference='Stop'; foreach ($id in @('Hypha_is1','{{59D7BD9B-7CAE-436B-92AF-235C90172034}}_is1')) {{ $key='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\'+$id; if (Test-Path -LiteralPath $key) {{ Set-ItemProperty -LiteralPath $key -Name DisplayVersion -Value '{version}' }} }}"
    );
    require_success(&mut powershell_script(&script)?)?;
    Ok(())
}
