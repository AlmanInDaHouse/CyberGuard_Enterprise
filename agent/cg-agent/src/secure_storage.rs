//! At-rest secure storage for the agent private key.
//! See SPEC-002 §Security considerations.
//!
//! The Windows implementation uses DPAPI at `CRYPTPROTECT_LOCAL_MACHINE`
//! scope (machine-bound, survives a service-account change). On Linux the
//! key is a file that only the agent reads, not encrypted, which its first
//! line says: what guards it, and from whom, is ADR-0025 §6. Any other
//! implementation is **test-only** and provides NO confidentiality. A
//! release build for such a target fails to compile (see the guard below).

// Hard stop: no production secure storage but on Windows and Linux.
// debug_assertions is on for `cargo test` / dev / CI (all of which run in
// debug), and off for `cargo build --release`. So this only fires on a
// RELEASE build for another system, which must not exist until a real
// backend lands.
#[cfg(all(not(any(windows, target_os = "linux")), not(debug_assertions)))]
compile_error!(
    "cg-agent has no production secure-storage backend on this target. \
     Build for Windows (DPAPI) or Linux (a file of the agent's alone), or \
     implement a real SecureStore before producing a release build for it."
);

use crate::errors::SecureStoreError;

/// Seals and unseals secret bytes at rest. One concrete impl is selected
/// at compile time per platform; callers use `default_store()`.
pub trait SecureStore {
    /// Encrypt `plaintext` into an at-rest blob (written to `key.dat`).
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SecureStoreError>;

    /// Decrypt a blob previously produced by `seal` on this machine.
    fn unseal(&self, blob: &[u8]) -> Result<Vec<u8>, SecureStoreError>;

    /// Backend identifier for structured logs. Never includes secrets.
    fn backend_name(&self) -> &'static str;

    /// Whether this backend encrypts what it seals. `false` for Linux's and
    /// for the test-only one; the console logs a warning.
    fn is_secure(&self) -> bool;
}

/// Returns the platform default SecureStore.
pub fn default_store() -> Box<dyn SecureStore> {
    #[cfg(windows)]
    {
        Box::new(DpapiSecureStore)
    }
    #[cfg(target_os = "linux")]
    {
        Box::new(KeyFileStore)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Box::new(InsecureDevStore)
    }
}

// ---------------------------------------------------------------------
// Windows: DPAPI at CRYPTPROTECT_LOCAL_MACHINE scope.
// ---------------------------------------------------------------------

#[cfg(windows)]
pub struct DpapiSecureStore;

#[cfg(windows)]
impl SecureStore for DpapiSecureStore {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SecureStoreError> {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{
            CryptProtectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPT_INTEGER_BLOB,
        };

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: plaintext.len() as u32,
            pbData: plaintext.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        // SAFETY: `in_blob` borrows `plaintext` for the duration of the
        // call; DPAPI writes the ciphertext into `out_blob`, which we own
        // and free below. All optional pointer args are null.
        let ok = unsafe {
            CryptProtectData(
                &in_blob as *const CRYPT_INTEGER_BLOB,
                std::ptr::null(), // szDataDescr
                std::ptr::null(), // pOptionalEntropy
                std::ptr::null(), // pvReserved
                std::ptr::null(), // pPromptStruct
                CRYPTPROTECT_LOCAL_MACHINE,
                &mut out_blob as *mut CRYPT_INTEGER_BLOB,
            )
        };
        if ok == 0 {
            let gle = unsafe { GetLastError() };
            return Err(SecureStoreError::Seal(format!(
                "CryptProtectData failed (GetLastError={gle})"
            )));
        }

        // SAFETY: on success `out_blob.pbData` is a LocalAlloc'd buffer of
        // `cbData` bytes. Copy it out, then release it with LocalFree.
        let sealed = unsafe {
            std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize).to_vec()
        };
        unsafe {
            LocalFree(out_blob.pbData as *mut core::ffi::c_void);
        }
        Ok(sealed)
    }

    fn unseal(&self, blob: &[u8]) -> Result<Vec<u8>, SecureStoreError> {
        use windows_sys::Win32::Foundation::GetLastError;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{
            CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        let in_blob = CRYPT_INTEGER_BLOB {
            cbData: blob.len() as u32,
            pbData: blob.as_ptr() as *mut u8,
        };
        let mut out_blob = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };

        // SAFETY: as `seal`, but in reverse. `CRYPTPROTECT_UI_FORBIDDEN`
        // guarantees no interactive prompt in a service context. The
        // machine scope is recorded in the blob at protect time, so it
        // need not be repeated here.
        let ok = unsafe {
            CryptUnprotectData(
                &in_blob as *const CRYPT_INTEGER_BLOB,
                std::ptr::null_mut(), // ppszDataDescr
                std::ptr::null(),     // pOptionalEntropy
                std::ptr::null(),     // pvReserved
                std::ptr::null(),     // pPromptStruct
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out_blob as *mut CRYPT_INTEGER_BLOB,
            )
        };
        if ok == 0 {
            let gle = unsafe { GetLastError() };
            return Err(SecureStoreError::Unseal(format!(
                "CryptUnprotectData failed (GetLastError={gle}); key.dat may originate from another machine"
            )));
        }

        // The decrypted bytes are zeroed before DPAPI's buffer is freed
        // (SPEC-024 Amendment 2026-11-04, item 7); the copy returned is the
        // caller's to zeroize.
        let plain = if out_blob.pbData.is_null() || out_blob.cbData == 0 {
            Vec::new()
        } else {
            unsafe {
                let bytes =
                    std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
                let plain = bytes.to_vec();
                zeroize::Zeroize::zeroize(bytes);
                plain
            }
        };
        unsafe {
            LocalFree(out_blob.pbData as *mut core::ffi::c_void);
        }
        Ok(plain)
    }

    fn backend_name(&self) -> &'static str {
        "dpapi-local-machine"
    }

    fn is_secure(&self) -> bool {
        true
    }
}

// ---------------------------------------------------------------------
// Linux: the key's bytes after a line that says that they are not
// encrypted (SPEC-043 §Data contracts §1). Who can read the file is its
// writer's to see to (`linux::custody`).
// ---------------------------------------------------------------------

#[cfg(target_os = "linux")]
const KEY_FILE_LINE: &[u8] = b"CyberGuard agent key, not encrypted\n";

#[cfg(target_os = "linux")]
pub struct KeyFileStore;

#[cfg(target_os = "linux")]
impl SecureStore for KeyFileStore {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SecureStoreError> {
        Ok([KEY_FILE_LINE, plaintext].concat())
    }

    fn unseal(&self, blob: &[u8]) -> Result<Vec<u8>, SecureStoreError> {
        blob.strip_prefix(KEY_FILE_LINE)
            .map(<[u8]>::to_vec)
            .ok_or_else(|| SecureStoreError::Unseal("its first line is another".to_string()))
    }

    fn backend_name(&self) -> &'static str {
        "file-not-encrypted"
    }

    fn is_secure(&self) -> bool {
        false
    }
}

// ---------------------------------------------------------------------
// Elsewhere: TEST-ONLY plaintext store. NOT secure. Never reachable in a
// release build (the compile_error guard above prevents one).
// ---------------------------------------------------------------------

#[cfg(not(any(windows, target_os = "linux")))]
pub struct InsecureDevStore;

#[cfg(not(any(windows, target_os = "linux")))]
impl SecureStore for InsecureDevStore {
    fn seal(&self, plaintext: &[u8]) -> Result<Vec<u8>, SecureStoreError> {
        // No encryption. The blob is the plaintext verbatim, framed with
        // a loud marker so an accidental production artifact is obvious.
        tracing::warn!(
            backend = "insecure-dev-plaintext",
            "SecureStore is the TEST-ONLY non-Windows backend; key material is NOT encrypted at rest"
        );
        let mut framed = b"INSECURE-DEV-PLAINTEXT\n".to_vec();
        framed.extend_from_slice(plaintext);
        Ok(framed)
    }

    fn unseal(&self, blob: &[u8]) -> Result<Vec<u8>, SecureStoreError> {
        tracing::warn!(
            backend = "insecure-dev-plaintext",
            "SecureStore is the TEST-ONLY non-Windows backend; key material was NOT encrypted at rest"
        );
        let marker = b"INSECURE-DEV-PLAINTEXT\n";
        blob.strip_prefix(marker.as_slice())
            .map(|rest| rest.to_vec())
            .ok_or_else(|| SecureStoreError::Unseal("missing dev-store marker".to_string()))
    }

    fn backend_name(&self) -> &'static str {
        "insecure-dev-plaintext"
    }

    fn is_secure(&self) -> bool {
        false
    }
}
