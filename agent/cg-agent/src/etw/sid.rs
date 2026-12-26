//! The user's SID of a kernel record (SPEC-021 §Data contracts §2), from the
//! bytes of its `UserSID` property to the string form.

/// What a classic event has before the SID: a `TOKEN_USER` as the 64-bit
/// kernel writes it, a pointer and the attributes with their padding. A
/// record with no user has a null in place of all of it.
const TOKEN_USER_BYTES: usize = 16;

/// The first byte of every SID, `SID_REVISION`. No aligned pointer begins
/// with it, so it tells a SID that stands alone from a `TOKEN_USER`.
const REVISION: u8 = 1;

/// The most sub-authorities a SID has (`SID_MAX_SUB_AUTHORITIES`).
const MAX_SUB_AUTHORITIES: usize = 15;

/// The SID in `property`, in string form (`S-1-…`); `None` when it holds
/// none whole.
pub fn sid_of_token_user(property: &[u8]) -> Option<String> {
    let sid = match *property.first()? {
        REVISION => property,
        _ => property.get(TOKEN_USER_BYTES..)?,
    };
    let (&[revision, count, authority @ ..], rest) = sid.split_first_chunk::<8>()?;
    let count = usize::from(count);
    if revision != REVISION || count > MAX_SUB_AUTHORITIES {
        return None;
    }
    let sub_authorities = rest.get(..count * 4)?;
    let authority = authority
        .iter()
        .fold(0u64, |value, &byte| (value << 8) | u64::from(byte));
    let mut text = format!("S-1-{authority}");
    for bytes in sub_authorities.chunks_exact(4) {
        let value = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        text.push('-');
        text.push_str(&value.to_string());
    }
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::{sid_of_token_user, TOKEN_USER_BYTES};

    /// A `TOKEN_USER` before the SID of `sub_authorities`.
    fn property(sub_authorities: &[u32]) -> Vec<u8> {
        let mut bytes = vec![0xC0, 0x4E, 0x91, 0x0A, 0x8F, 0xD7, 0xFF, 0xFF];
        bytes.extend([0; 8]);
        bytes.extend([1, sub_authorities.len() as u8, 0, 0, 0, 0, 0, 5]);
        for value in sub_authorities {
            bytes.extend(value.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn a_sid_in_its_string_form() {
        assert_eq!(
            sid_of_token_user(&property(&[18])).as_deref(),
            Some("S-1-5-18")
        );
        assert_eq!(
            sid_of_token_user(&property(&[21, 4_000_000_001, 2, 3, 1001])).as_deref(),
            Some("S-1-5-21-4000000001-2-3-1001")
        );
        let alone = &property(&[32, 544])[TOKEN_USER_BYTES..];
        assert_eq!(sid_of_token_user(alone).as_deref(), Some("S-1-5-32-544"));
    }

    /// What the machine gives and holds no whole SID gives none, whatever its
    /// length.
    #[test]
    fn no_sid_from_bytes_that_hold_none() {
        let whole = property(&[21, 1, 2, 3, 1001]);
        for length in 0..whole.len() {
            assert_eq!(sid_of_token_user(&whole[..length]), None, "{length}");
        }
        let mut other_revision = whole.clone();
        other_revision[16] = 2;
        assert_eq!(sid_of_token_user(&other_revision), None);
        let mut too_many = whole;
        too_many[17] = 16;
        too_many.extend([0; 64]);
        assert_eq!(sid_of_token_user(&too_many), None);
    }
}
