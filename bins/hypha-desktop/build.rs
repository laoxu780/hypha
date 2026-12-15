use std::{env, path::PathBuf, process::Command};

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    println!("cargo:rerun-if-changed=../../packaging/windows/gen_ico.py");
    println!("cargo:rerun-if-changed=../../packaging/macos/gen_icon.py");
    println!("cargo:rerun-if-env-changed=HYPHA_PYTHON");

    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let icon = out.join("Hypha.ico");
    let python = env::var_os("HYPHA_PYTHON")
        .unwrap_or_else(|| if cfg!(windows) { "python" } else { "python3" }.into());
    let status = Command::new(python)
        .arg("../../packaging/windows/gen_ico.py")
        .arg(&icon)
        .status()
        .expect("could not run Python to generate Hypha.ico");
    assert!(status.success(), "could not generate Hypha.ico");

    let version = env!("CARGO_PKG_VERSION");
    let dotted = format!("{}.0", version.split('-').next().unwrap());
    let numeric = dotted.replace('.', ",");
    let resource = out.join("hypha.rc");
    let icon = icon
        .to_string_lossy()
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    std::fs::write(
        &resource,
        format!(
            r#"
1 ICON "{icon}"
1 VERSIONINFO
 FILEVERSION {numeric}
 PRODUCTVERSION {numeric}
 FILEOS 0x40004L
 FILETYPE 1
BEGIN
 BLOCK "StringFileInfo"
 BEGIN
  BLOCK "040904b0"
  BEGIN
   VALUE "CompanyName", "Hypha Project"
   VALUE "FileDescription", "Hypha Mesh VPN"
   VALUE "FileVersion", "{version}"
   VALUE "OriginalFilename", "Hypha.exe"
   VALUE "ProductName", "Hypha"
   VALUE "ProductVersion", "{version}"
  END
 END
 BLOCK "VarFileInfo"
 BEGIN
  VALUE "Translation", 0x0409, 1200
 END
END
"#
        ),
    )
    .expect("could not write the Hypha executable metadata");
    embed_resource::compile(resource, embed_resource::NONE)
        .manifest_required()
        .expect("could not embed the Hypha executable icon and metadata");
}
