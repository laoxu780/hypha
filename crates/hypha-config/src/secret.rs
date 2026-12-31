const PREFIX: &str = "dpapi-lm-v1:";

use anyhow::Result;

pub(super) fn require_windows() -> Result<()> {
    anyhow::ensure!(cfg!(windows), "DPAPI machine protection is available only on Windows; use private file permissions (0600) and offline CA storage (hypha-ca extract) on this platform");
    Ok(())
}

pub(super) fn decode(value: &str) -> Result<String> {
    let Some(blob) = value.strip_prefix(PREFIX) else {
        return Ok(value.to_owned());
    };
    require_windows()?;
    #[cfg(windows)]
    {
        use base64::{engine::general_purpose::STANDARD, Engine};
        let bytes = STANDARD
            .decode(blob)
            .map_err(|_| anyhow::anyhow!("invalid DPAPI secret encoding"))?;
        String::from_utf8(windows::transform(&bytes, false)?)
            .map_err(|_| anyhow::anyhow!("invalid DPAPI secret text"))
    }
    #[cfg(not(windows))]
    {
        let _ = blob;
        unreachable!("require_windows rejected this platform")
    }
}

pub(super) fn encode(value: &str) -> Result<String> {
    require_windows()?;
    if value.starts_with(PREFIX) {
        decode(value)?;
        return Ok(value.to_owned());
    }
    #[cfg(windows)]
    {
        use base64::{engine::general_purpose::STANDARD, Engine};
        Ok(format!(
            "{PREFIX}{}",
            STANDARD.encode(windows::transform(value.as_bytes(), true)?)
        ))
    }
    #[cfg(not(windows))]
    unreachable!("require_windows rejected this platform")
}

#[cfg(windows)]
mod windows {
    use anyhow::{Context, Result};
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE,
        CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    const ENTROPY: &[u8] = b"Hypha node config machine secret v1";

    pub(super) fn transform(bytes: &[u8], seal: bool) -> Result<Vec<u8>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: bytes.len().try_into().context("DPAPI secret too large")?,
            pbData: bytes.as_ptr().cast_mut(),
        };
        let entropy = CRYPT_INTEGER_BLOB {
            cbData: ENTROPY.len() as u32,
            pbData: ENTROPY.as_ptr().cast_mut(),
        };
        let mut output = CRYPT_INTEGER_BLOB::default();
        // SAFETY: the two input blobs borrow stable slices; output is allocated by DPAPI.
        unsafe {
            let ok = if seal {
                CryptProtectData(
                    &input,
                    null(),
                    &entropy,
                    null(),
                    null(),
                    CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
            } else {
                CryptUnprotectData(
                    &input,
                    null_mut(),
                    &entropy,
                    null(),
                    null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut output,
                )
            };
            if ok == 0 {
                return Err(std::io::Error::last_os_error()).context(if seal {
                    "could not seal DPAPI secret"
                } else {
                    "could not unseal DPAPI secret on this machine"
                });
            }
            let data = if output.cbData == 0 {
                Vec::new()
            } else {
                std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
            };
            if !output.pbData.is_null() {
                LocalFree(output.pbData.cast());
            }
            Ok(data)
        }
    }
}
