//! Seals secrets kept on disk to this machine, so a copied data folder gives them away no
//! more than a copied password hash does.
//!
//! On Windows a value is sealed with DPAPI (`CryptProtectData`) at machine scope, with an
//! entropy string naming Silvermere and what the value is: any account on this computer that
//! runs Silvermere can open it, nobody can on another computer, and a value sealed as one thing
//! cannot be opened as another. A sealed value is stored as text, `dpapi:` and hex.
//!
//! Elsewhere there is nothing to seal with: [`available`] is false, [`seal_text`] returns the
//! value unchanged, and the caller relies on file permissions as before. A `dpapi:` value met
//! there (a database moved from Windows) cannot be opened, the same as on another Windows
//! computer.
//!
//! Depends on no other silvermere crate.

use thiserror::Error;

/// The prefix of a sealed value.
pub const PREFIX: &str = "dpapi:";

/// Why a value could not be sealed or opened.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SealError {
    /// Not Windows: nothing to seal with.
    #[error("sealing is not available on this system")]
    Unsupported,
    /// The value is not `dpapi:` followed by hex.
    #[error("the sealed value is malformed")]
    Malformed,
    /// DPAPI refused: sealed on another computer, for another purpose, or damaged.
    #[error("the sealed value cannot be opened here (Windows error {0})")]
    Refused(u32),
}

/// Whether values are sealed on this system (Windows).
pub fn available() -> bool {
    cfg!(windows)
}

/// The entropy for `purpose`: a value sealed for one purpose does not open for another.
fn entropy(purpose: &str) -> Vec<u8> {
    format!("Silvermere/{purpose}").into_bytes()
}

/// Seals `plain` for `purpose`.
pub fn seal(plain: &[u8], purpose: &str) -> Result<Vec<u8>, SealError> {
    imp::protect(plain, &entropy(purpose))
}

/// Opens bytes [`seal`] made for `purpose`.
pub fn open(sealed: &[u8], purpose: &str) -> Result<Vec<u8>, SealError> {
    imp::unprotect(sealed, &entropy(purpose))
}

/// Whether `stored` is a sealed value (starts with [`PREFIX`]).
pub fn is_sealed(stored: &str) -> bool {
    stored.starts_with(PREFIX)
}

/// `plain` sealed for `purpose` as `dpapi:<hex>`; where sealing is not available, `plain`
/// itself.
pub fn seal_text(plain: &str, purpose: &str) -> Result<String, SealError> {
    match seal(plain.as_bytes(), purpose) {
        Ok(bytes) => Ok(format!("{PREFIX}{}", hex(&bytes))),
        Err(SealError::Unsupported) => Ok(plain.to_string()),
        Err(e) => Err(e),
    }
}

/// What a stored text value holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stored {
    /// Not sealed: kept as written (from before sealing, or where it is not available).
    Plain(String),
    /// Sealed, and opened here.
    Opened(String),
    /// Sealed, and it cannot be opened here.
    Unreadable(SealError),
}

impl Stored {
    /// The value, if it could be read.
    pub fn value(self) -> Option<String> {
        match self {
            Stored::Plain(s) | Stored::Opened(s) => Some(s),
            Stored::Unreadable(_) => None,
        }
    }
}

/// Reads a stored text value written by [`seal_text`] for `purpose`, or a plain one.
pub fn open_text(stored: &str, purpose: &str) -> Stored {
    let Some(rest) = stored.strip_prefix(PREFIX) else {
        return Stored::Plain(stored.to_string());
    };
    let Some(bytes) = unhex(rest) else {
        return Stored::Unreadable(SealError::Malformed);
    };
    match open(&bytes, purpose) {
        Ok(plain) => match String::from_utf8(plain) {
            Ok(s) => Stored::Opened(s),
            Err(_) => Stored::Unreadable(SealError::Malformed),
        },
        Err(e) => Stored::Unreadable(e),
    }
}

/// Lower-case hex.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[usize::from(b >> 4)] as char);
        s.push(DIGITS[usize::from(b & 15)] as char);
    }
    s
}

/// Hex (either case) to bytes; `None` for an odd length or a non-hex digit.
pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let text = text.trim().as_bytes();
    if !text.len().is_multiple_of(2) {
        return None;
    }
    text.chunks(2)
        .map(|pair| {
            let digit = |c: u8| (c as char).to_digit(16);
            Some((digit(pair[0])? * 16 + digit(pair[1])?) as u8)
        })
        .collect()
}

#[cfg(not(windows))]
mod imp {
    use super::SealError;

    pub(super) fn protect(_plain: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, SealError> {
        Err(SealError::Unsupported)
    }

    pub(super) fn unprotect(_sealed: &[u8], _entropy: &[u8]) -> Result<Vec<u8>, SealError> {
        Err(SealError::Unsupported)
    }
}

// The workspace forbids `unsafe`; DPAPI is reached only through foreign functions, so this
// module alone allows it. Each call passes blobs that borrow live slices for the length of
// the call, and the output blob DPAPI allocates is copied out and freed with `LocalFree`, as
// its documentation requires.
#[cfg(windows)]
#[allow(unsafe_code)]
mod imp {
    use super::SealError;
    use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
    use windows_sys::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
        CryptProtectData, CryptUnprotectData,
    };

    // Machine scope: the door may run as a service account or as the sysop, and either must
    // open what the other sealed. No UI: Silvermere runs headless.
    const FLAGS: u32 = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;

    fn blob(bytes: &[u8]) -> Result<CRYPT_INTEGER_BLOB, SealError> {
        Ok(CRYPT_INTEGER_BLOB {
            cbData: u32::try_from(bytes.len()).map_err(|_| SealError::Malformed)?,
            // DPAPI only reads its input blobs.
            pbData: bytes.as_ptr().cast_mut(),
        })
    }

    fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        if out.pbData.is_null() {
            return Vec::new();
        }
        // SAFETY: on success DPAPI set `pbData` to a LocalAlloc'd buffer of `cbData` bytes,
        // which is ours to read and then free exactly once.
        unsafe {
            let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            LocalFree(out.pbData.cast());
            v
        }
    }

    pub(super) fn protect(plain: &[u8], entropy: &[u8]) -> Result<Vec<u8>, SealError> {
        let input = blob(plain)?;
        let entropy = blob(entropy)?;
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: `input` and `entropy` borrow slices that outlive the call; the description,
        // reserved and prompt arguments may be null; `out` is a valid place for the result.
        let ok = unsafe {
            CryptProtectData(
                &input,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                FLAGS,
                &mut out,
            )
        };
        if ok == 0 {
            // SAFETY: reads this thread's last-error value; no preconditions.
            return Err(SealError::Refused(unsafe { GetLastError() }));
        }
        Ok(take(out))
    }

    pub(super) fn unprotect(sealed: &[u8], entropy: &[u8]) -> Result<Vec<u8>, SealError> {
        let input = blob(sealed)?;
        let entropy = blob(entropy)?;
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: as in `protect`; the description out-pointer may be null.
        let ok = unsafe {
            CryptUnprotectData(
                &input,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                // The scope is recorded in the sealed value; opening takes only the UI flag.
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        };
        if ok == 0 {
            // SAFETY: as in `protect`.
            return Err(SealError::Refused(unsafe { GetLastError() }));
        }
        Ok(take(out))
    }
}
