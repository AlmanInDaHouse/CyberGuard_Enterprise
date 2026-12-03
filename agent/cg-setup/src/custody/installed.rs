//! The installed agent `in-place` reads (SPEC-024 Amendment 2026-11-19,
//! points 2 and 3, as its Amendment 2026-12-03, B and C, leave them): the
//! service's `Agent\cg-agent.exe` below `%ProgramFiles%\CyberGuard`, opened
//! from the drive's root one name at a time, through `Agent`, each without
//! following a reparse point, for its presence and version alone. A
//! `Program Files`, `CyberGuard` or `Agent` that is a reparse point is
//! refused (48), the version behind it being unreadable; one that does not
//! exist, or is a file, holds no installed agent. The version is the numeric
//! file version of the image's own version resource, read through the
//! handle, which preflight's downgrade check (29) compares.

use cg_agent::service::names::{EXECUTABLE, PRODUCT_ROOT, SERVICE_DIRECTORY};
use windows_sys::Wdk::Storage::FileSystem::FILE_NON_DIRECTORY_FILE;
use windows_sys::Win32::Foundation::{STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_TRAVERSE, SYNCHRONIZE,
};

use super::nt::{self, Failure, Object, SHARE_ALL};
use super::read::{child_units, path_units, refuse, Host};
use crate::codes::Refusal;

/// `IMAGE_DOS_SIGNATURE`, `IMAGE_NT_SIGNATURE` and the optional header's
/// magic numbers.
const MZ: u16 = 0x5a4d;
const PE: u32 = 0x0000_4550;
const PE32: u16 = 0x10b;
const PE32_PLUS: u16 = 0x20b;
/// `RT_VERSION`, `VS_VERSION_INFO` and `VS_FIXEDFILEINFO`'s signature.
const RT_VERSION: u32 = 16;
const VS_VERSION_INFO: u32 = 1;
const FIXED_SIGNATURE: u32 = 0xFEEF_04BD;
/// The most a version block is read of, and the most sections a header may
/// name (as Windows' loader admits).
const BLOCK_LIMIT: u32 = 0x1_0000;
const SECTIONS: usize = 96;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

/// A section of the image: its virtual range and where its data lies.
struct Section {
    address: u32,
    size: u32,
    raw_offset: u32,
    raw_size: u32,
}

/// What `read` gives of an image, by its relative virtual addresses.
struct Image<'a> {
    read: &'a mut dyn FnMut(u64, usize) -> Option<Vec<u8>>,
    sections: Vec<Section>,
}

impl Image<'_> {
    /// `length` bytes at the virtual address `rva`, within one section's data.
    fn at(&mut self, rva: u32, length: u32) -> Option<Vec<u8>> {
        let end = rva.checked_add(length)?;
        let section = self.sections.iter().find(|section| {
            rva >= section.address && end <= section.address.saturating_add(section.size)
        })?;
        let within = rva - section.address;
        if within.checked_add(length)? > section.raw_size {
            return None;
        }
        let offset = u64::from(section.raw_offset) + u64::from(within);
        let bytes = (self.read)(offset, length as usize)?;
        (bytes.len() == length as usize).then_some(bytes)
    }

    /// The resource directory at `offset` of the resources at `base`: the
    /// entry with the numeric `id`, or the first one when `id` is `None`;
    /// its offset and whether it names a subdirectory.
    fn entry(&mut self, base: u32, offset: u32, id: Option<u32>) -> Option<(u32, bool)> {
        let header = self.at(base.checked_add(offset)?, 16)?;
        let named = u32::from(u16_at(&header, 12)?);
        let numbered = u32::from(u16_at(&header, 14)?);
        let total = named.checked_add(numbered)?;
        if total == 0 || total > 4096 {
            return None;
        }
        let entries = self.at(base.checked_add(offset)?.checked_add(16)?, total * 8)?;
        let index = match id {
            // Named entries come first; a numeric ID is never a name.
            Some(id) => (named..total).find(|&i| u32_at(&entries, (i * 8) as usize) == Some(id))?,
            None => 0,
        };
        let target = u32_at(&entries, (index * 8 + 4) as usize)?;
        Some((target & 0x7fff_ffff, target & 0x8000_0000 != 0))
    }
}

/// The numeric file version of the image `read` gives, `[a, b, c, d]`, from
/// the first language of its `VS_VERSION_INFO` resource, as Windows reads
/// it; `None` when it is no image or holds no such resource. `read(offset,
/// length)` gives the bytes at `offset` of the file, fewer at its end.
pub fn file_version(read: &mut dyn FnMut(u64, usize) -> Option<Vec<u8>>) -> Option<[u16; 4]> {
    let dos = read(0, 64)?;
    if u16_at(&dos, 0)? != MZ {
        return None;
    }
    let nt = u64::from(u32_at(&dos, 0x3c)?);
    let headers = read(nt, 24)?;
    if u32_at(&headers, 0)? != PE {
        return None;
    }
    let count = usize::from(u16_at(&headers, 6)?);
    let optional_size = usize::from(u16_at(&headers, 20)?);
    if count == 0 || count > SECTIONS {
        return None;
    }
    let optional = read(nt + 24, optional_size)?;
    let directories = match u16_at(&optional, 0)? {
        PE32 => 96,
        PE32_PLUS => 112,
        _ => return None,
    };
    if u32_at(&optional, directories - 4)? < 3 {
        return None;
    }
    // The resource directory, the third data directory.
    let resources = u32_at(&optional, directories + 16)?;
    if resources == 0 || u32_at(&optional, directories + 20)? == 0 {
        return None;
    }
    let table = read(nt + 24 + optional_size as u64, count * 40)?;
    let sections = (0..count)
        .map(|i| {
            let at = i * 40;
            Some(Section {
                // A virtual size of 0 is the data's, as the loader reads it.
                size: match u32_at(&table, at + 8)? {
                    0 => u32_at(&table, at + 16)?,
                    size => size,
                },
                address: u32_at(&table, at + 12)?,
                raw_size: u32_at(&table, at + 16)?,
                raw_offset: u32_at(&table, at + 20)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let mut image = Image { read, sections };
    let (types, true) = image.entry(resources, 0, Some(RT_VERSION))? else {
        return None;
    };
    let (names, true) = image.entry(resources, types, Some(VS_VERSION_INFO))? else {
        return None;
    };
    let (data, false) = image.entry(resources, names, None)? else {
        return None;
    };
    let data = image.at(resources.checked_add(data)?, 16)?;
    let (block_rva, block_size) = (u32_at(&data, 0)?, u32_at(&data, 4)?);
    let block = image.at(block_rva, block_size.min(BLOCK_LIMIT))?;
    // VS_VERSIONINFO: its length, its value's length and type, the key
    // `VS_VERSION_INFO` with its NUL, padded to 32 bits, then the value.
    let key: Vec<u16> = "VS_VERSION_INFO\0".encode_utf16().collect();
    let found: Option<Vec<u16>> = (0..key.len()).map(|i| u16_at(&block, 6 + 2 * i)).collect();
    if found? != key || usize::from(u16_at(&block, 2)?) < 52 {
        return None;
    }
    let fixed = 40;
    if u32_at(&block, fixed)? != FIXED_SIGNATURE {
        return None;
    }
    let (high, low) = (u32_at(&block, fixed + 8)?, u32_at(&block, fixed + 12)?);
    Some([
        (high >> 16) as u16,
        high as u16,
        (low >> 16) as u16,
        low as u16,
    ])
}

fn not_found(failure: &Failure) -> bool {
    matches!(
        failure,
        Failure::Status(STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND)
    )
}

fn failed(path: &[u16], failure: Failure) -> Refusal {
    if failure.in_use() {
        refuse(path, format!("is in use: {failure}"))
    } else {
        refuse(path, format!("cannot be read: {failure}"))
    }
}

/// The directory `name` of `parent`, opened to pass through it: `None` when
/// it does not exist or is a file; 48 when it is a reparse point.
fn directory(parent: &Object, name: &str, path: &[u16]) -> Result<Option<Object>, Refusal> {
    let units: Vec<u16> = name.encode_utf16().collect();
    let object = match nt::open_child(
        parent,
        &units,
        FILE_TRAVERSE | FILE_READ_ATTRIBUTES,
        SHARE_ALL,
        0,
    ) {
        Ok(object) => object,
        Err(failure) if not_found(&failure) => return Ok(None),
        Err(failure) => return Err(failed(path, failure)),
    };
    let info = nt::info(&object).map_err(|failure| failed(path, failure))?;
    if info.attributes & 0x400 != 0 {
        return Err(refuse(
            path,
            "is a reparse point, through which the installed agent's version cannot be read",
        ));
    }
    Ok(info.directory.then_some(object))
}

/// The installed agent's numeric file version, `None` when none is
/// installed, opened from `drive`, the held drive's root.
pub fn read(host: &Host, drive: &Object) -> Result<Option<[u16; 4]>, Refusal> {
    let mut path = path_units(&host.drive_root);
    if path.last() == Some(&u16::from(b'\\')) {
        path.pop();
    }
    let mut parent = drive.clone();
    for name in [super::read::PROGRAM_FILES, PRODUCT_ROOT, SERVICE_DIRECTORY] {
        path = child_units(&path, &name.encode_utf16().collect::<Vec<u16>>());
        match directory(&parent, name, &path)? {
            Some(object) => parent = object,
            None => return Ok(None),
        }
    }
    let name: Vec<u16> = EXECUTABLE.encode_utf16().collect();
    let path = child_units(&path, &name);
    let binary = match nt::open_child(
        &parent,
        &name,
        FILE_READ_DATA | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
        SHARE_ALL,
        FILE_NON_DIRECTORY_FILE,
    ) {
        Ok(object) => object,
        Err(failure) if not_found(&failure) => return Ok(None),
        Err(failure) => return Err(failed(&path, failure)),
    };
    let info = nt::info(&binary).map_err(|failure| failed(&path, failure))?;
    if info.attributes & 0x400 != 0 {
        return Err(refuse(
            &path,
            "is a reparse point, whose version cannot be read",
        ));
    }
    let mut failure = None;
    let version = file_version(
        &mut |offset, length| match nt::read_at(&binary, offset, length) {
            Ok(bytes) => Some(bytes),
            Err(error) => {
                failure.get_or_insert(error);
                None
            }
        },
    );
    match (version, failure) {
        (Some(version), _) => Ok(Some(version)),
        (None, Some(failure)) => Err(failed(&path, failure)),
        (None, None) => Err(refuse(&path, "holds no version that can be read")),
    }
}
