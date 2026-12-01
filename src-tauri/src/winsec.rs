//! Защита ключа средствами Windows: DPAPI и Windows Hello.
//!
//! DPAPI шифрует данные так, что расшифровать их может только та же
//! учётная запись Windows на этом же компьютере. Windows Hello используется
//! как подтверждение присутствия пользователя (отпечаток, лицо, PIN) перед тем,
//! как приложение достанет ключ хранилища из DPAPI.
//!
//! На других системах (сборка для разработки) DPAPI нет: ключ хранится как есть,
//! а Windows Hello недоступен. Официальные сборки выходят только для Windows.

#[cfg(windows)]
mod imp {
    use windows::core::{factory, w, HSTRING};
    use windows_future::IAsyncOperation;
    use windows::Security::Credentials::UI::{
        UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
    };
    use windows::Win32::Foundation::{LocalFree, HLOCAL, HWND};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    use windows::Win32::System::WinRT::IUserConsentVerifierInterop;

    const ENTROPY: &[u8] = b"RemnaTerm vault key v1";

    fn blob(b: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB { cbData: b.len() as u32, pbData: b.as_ptr() as *mut u8 }
    }

    unsafe fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(out.pbData as _)));
        v
    }

    pub fn protect(data: &[u8]) -> Result<Vec<u8>, String> {
        unsafe {
            let input = blob(data);
            let entropy = blob(ENTROPY);
            let mut out = CRYPT_INTEGER_BLOB::default();
            CryptProtectData(
                &input,
                w!("RemnaTerm"),
                Some(&entropy as *const CRYPT_INTEGER_BLOB),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
            .map_err(|e| format!("DPAPI: {e}"))?;
            Ok(take(out))
        }
    }

    pub fn unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
        unsafe {
            let input = blob(data);
            let entropy = blob(ENTROPY);
            let mut out = CRYPT_INTEGER_BLOB::default();
            CryptUnprotectData(
                &input,
                None,
                Some(&entropy as *const CRYPT_INTEGER_BLOB),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
            .map_err(|_| "Не удалось открыть хранилище этой учётной записью Windows".to_string())?;
            Ok(take(out))
        }
    }

    pub fn hello_available() -> bool {
        UserConsentVerifier::CheckAvailabilityAsync()
            .and_then(|op| op.get())
            .map(|a| a == UserConsentVerifierAvailability::Available)
            .unwrap_or(false)
    }

    pub fn hello_verify(hwnd: isize, message: &str) -> Result<bool, String> {
        let msg = HSTRING::from(message);
        let op: IAsyncOperation<UserConsentVerificationResult> = match factory::<
            UserConsentVerifier,
            IUserConsentVerifierInterop,
        >() {
            Ok(interop) if hwnd != 0 => unsafe {
                interop
                    .RequestVerificationForWindowAsync(HWND(hwnd as _), &msg)
                    .map_err(|e| e.to_string())?
            },
            _ => UserConsentVerifier::RequestVerificationAsync(&msg).map_err(|e| e.to_string())?,
        };
        let r = op.get().map_err(|e| e.to_string())?;
        Ok(r == UserConsentVerificationResult::Verified)
    }
}

#[cfg(not(windows))]
mod imp {
    pub fn protect(data: &[u8]) -> Result<Vec<u8>, String> {
        Ok(data.to_vec())
    }
    pub fn unprotect(data: &[u8]) -> Result<Vec<u8>, String> {
        Ok(data.to_vec())
    }
    pub fn hello_available() -> bool {
        false
    }
    pub fn hello_verify(_hwnd: isize, _message: &str) -> Result<bool, String> {
        Err("Windows Hello доступен только в Windows".into())
    }
}

pub use imp::*;
