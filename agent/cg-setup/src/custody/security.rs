//! An object's owner and DACL as stored, read through its handle
//! (`cg_agent::custody::security_of`), into the model's terms, and SIDs and
//! DACLs as the verb prints them (SPEC-024 Amendment 2026-11-19, point 10:
//! an owner as its full SID; a DACL as its SDDL, escaped by the caller).

use std::os::windows::io::AsRawHandle;

use cg_agent::custody;
use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{LocalFree, HANDLE};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetAce, GetKernelObjectSecurity, GetLengthSid, GetSecurityDescriptorControl,
    GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, IsValidSid, ACE_HEADER, ACL,
    DACL_SECURITY_INFORMATION, INHERIT_ONLY_ACE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    PSID, SE_DACL_PROTECTED,
};

use super::model::{Ace, Dacl, Owner, Sid};
use super::nt::Object;

/// `ACCESS_ALLOWED_ACE_TYPE` and `ACCESS_DENIED_ACE_TYPE` (winnt.h).
const ALLOWED: u8 = 0;
const DENIED: u8 = 1;

/// A whole SID at `sid`, or `None` for one that is not valid.
///
/// # Safety
///
/// `sid` is null or points into a live security descriptor.
unsafe fn sid_bytes(sid: PSID) -> Option<Sid> {
    // SAFETY: the caller's pointer; IsValidSid guards the length's read.
    unsafe {
        if sid.is_null() || IsValidSid(sid) == 0 {
            return None;
        }
        Some(std::slice::from_raw_parts(sid as *const u8, GetLengthSid(sid) as usize).to_vec())
    }
}

/// A wide, NUL-terminated string LocalAlloc'd by a call, read and freed.
///
/// # Safety
///
/// `text` is such a string.
unsafe fn take_wide(text: PWSTR) -> Vec<u16> {
    // SAFETY: the caller's string, read to its NUL, then freed once.
    unsafe {
        let length = (0..).take_while(|&i| *text.add(i) != 0).count();
        let units = std::slice::from_raw_parts(text, length).to_vec();
        LocalFree(text.cast());
        units
    }
}

/// The owner and DACL of `descriptor`.
///
/// # Safety
///
/// `descriptor` is a live security descriptor.
pub unsafe fn parse(descriptor: PSECURITY_DESCRIPTOR) -> Result<(Owner, Dacl), String> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut defaulted = 0;
    let mut present = 0;
    let mut acl: *mut ACL = std::ptr::null_mut();
    let mut control = 0u16;
    let mut revision = 0u32;
    // SAFETY: the caller's descriptor; the out-values point into it.
    let read = unsafe {
        GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted) != 0
            && GetSecurityDescriptorDacl(descriptor, &mut present, &mut acl, &mut defaulted) != 0
            && GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) != 0
    };
    if !read {
        return Err(format!(
            "read a security descriptor: Win32 error {}",
            custody::last_error()
        ));
    }
    // SAFETY: a pointer into the descriptor, or null.
    let owner = match unsafe { sid_bytes(owner) } {
        Some(sid) => Owner::Sid(sid),
        None => return Err("a security descriptor names no owner".to_string()),
    };
    let null = present == 0 || acl.is_null();
    let mut aces = Vec::new();
    if !null {
        // SAFETY: a DACL inside the descriptor.
        let count = unsafe { (*acl).AceCount };
        for index in 0..u32::from(count) {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            // SAFETY: an index below the DACL's count.
            if unsafe { GetAce(acl, index, &mut ace) } == 0 {
                return Err(format!(
                    "read an entry of a DACL: Win32 error {}",
                    custody::last_error()
                ));
            }
            // SAFETY: every ACE starts with an ACE_HEADER.
            let header = unsafe { *(ace as *const ACE_HEADER) };
            let plain = matches!(header.AceType, ALLOWED | DENIED);
            let (mask, sid) = if plain {
                // ACCESS_ALLOWED_ACE and ACCESS_DENIED_ACE share a layout: the
                // header, the mask, then the SID.
                // SAFETY: the mask follows the 4-byte header; the SID the mask.
                unsafe {
                    let base = ace as *const u8;
                    let mask = std::ptr::read_unaligned(base.add(4) as *const u32);
                    (mask, sid_bytes(base.add(8) as PSID).unwrap_or_default())
                }
            } else {
                (0, Vec::new())
            };
            aces.push(Ace {
                allow: header.AceType == ALLOWED,
                plain,
                inherit_only: u32::from(header.AceFlags) & INHERIT_ONLY_ACE != 0,
                mask,
                sid,
            });
        }
    }
    let mut text: PWSTR = std::ptr::null_mut();
    // SAFETY: the caller's descriptor; the text is LocalAlloc'd and freed in
    // take_wide.
    let text = if unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut text,
            std::ptr::null_mut(),
        )
    } != 0
    {
        // SAFETY: the string the call allocated.
        unsafe { take_wide(text) }
    } else {
        return Err(format!(
            "render a DACL: Win32 error {}",
            custody::last_error()
        ));
    };
    Ok((
        owner,
        Dacl {
            null,
            protected: control & SE_DACL_PROTECTED != 0,
            aces,
            text,
        },
    ))
}

/// The owner and DACL of the object, as stored, through its handle, which
/// holds `READ_CONTROL`. A failure is its Win32 number alone: no text of
/// Windows', and no name another account chose.
pub fn of(object: &Object) -> Result<(Owner, Dacl), u32> {
    let handle = object.handle().as_raw_handle() as HANDLE;
    let information = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut needed = 0u32;
    // SAFETY: a size query on an open handle.
    unsafe { GetKernelObjectSecurity(handle, information, std::ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(custody::last_error());
    }
    let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
    // SAFETY: a buffer of at least `needed` bytes, 8-aligned.
    if unsafe {
        GetKernelObjectSecurity(
            handle,
            information,
            buffer.as_mut_ptr().cast(),
            (buffer.len() * 8) as u32,
            &mut needed,
        )
    } == 0
    {
        return Err(custody::last_error());
    }
    // SAFETY: the descriptor the call wrote, live while `buffer` is.
    unsafe { parse(buffer.as_mut_ptr().cast()) }.map_err(|_| custody::last_error())
}

/// A SID's text, `S-1-...`.
pub fn sid_text(sid: &[u8]) -> String {
    let mut text: PWSTR = std::ptr::null_mut();
    // SAFETY: a whole SID, checked valid first; the text is LocalAlloc'd and
    // freed in take_wide.
    unsafe {
        if sid.len() < 8 || IsValidSid(sid.as_ptr() as PSID) == 0 {
            return "not-a-sid".to_string();
        }
        if ConvertSidToStringSidW(sid.as_ptr() as PSID, &mut text) == 0 {
            return "not-a-sid".to_string();
        }
        String::from_utf16_lossy(&take_wide(text))
    }
}
