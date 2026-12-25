//! The adapters this host reaches its server through (SPEC-037 §Operational
//! §5): an isolation permits their frames, which it would block when the
//! server, or the gateway to it, is a virtual machine beside this one.

use std::net::{IpAddr, SocketAddr};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, FreeMibTable, GetBestInterfaceEx, GetIfTable2, MIB_IF_ROW2,
    MIB_IF_TABLE2,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
};

use super::filters::{OwnAddresses, VIRTUAL_MACHINES};

/// `HardwareInterface`, the first bit of a row's `InterfaceAndOperStatusFlags`:
/// a network card's, a Hyper-V machine's own among them, and not that of an
/// adapter Windows makes for the host toward its virtual machines.
const HARDWARE_INTERFACE: u8 = 1;

/// Whether one of the host's own network cards has a hardware address of the
/// range Hyper-V gives. A host whose cards cannot be read counts as one that
/// has: its isolation then cuts less, and never its own way to the server.
pub fn own_addresses() -> OwnAddresses {
    let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: an out-pointer that lives for the call.
    let code = unsafe { GetIfTable2(&mut table) };
    if code != ERROR_SUCCESS || table.is_null() {
        tracing::warn!(code, "the host's network cards could not be read");
        return OwnAddresses::InRange;
    }
    // SAFETY: the table the call allocated, whose rows follow its count, and
    // which nothing else holds until it is freed below.
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    let own = own_of(rows.iter().map(card));
    // SAFETY: the table of the call above, once, and `rows` is not used again.
    unsafe { FreeMibTable(table.cast()) };
    own
}

/// A row's hardware address, when it is a network card's.
fn card(row: &MIB_IF_ROW2) -> Option<[u8; 6]> {
    let hardware = row.InterfaceAndOperStatusFlags._bitfield & HARDWARE_INTERFACE != 0;
    let address = row.PhysicalAddress.first_chunk::<6>().copied();
    address.filter(|_| hardware && row.PhysicalAddressLength == 6)
}

fn own_of(cards: impl Iterator<Item = Option<[u8; 6]>>) -> OwnAddresses {
    let (first, last) = VIRTUAL_MACHINES;
    if cards.flatten().any(|card| (first..=last).contains(&card)) {
        OwnAddresses::InRange
    } else {
        OwnAddresses::Outside
    }
}

/// The LUIDs of the adapters Windows would send to each of `server` through,
/// each once. An address with no route has none, and that alone stops no
/// isolation: the first answer decides whether the agent still reaches its
/// server (§Operational §6).
pub fn to(server: &[SocketAddr]) -> Vec<u64> {
    let mut adapters = Vec::new();
    for address in server {
        match one(address.ip().to_canonical()) {
            Ok(luid) if !adapters.contains(&luid) => adapters.push(luid),
            Ok(_) => {}
            Err(code) => tracing::warn!(code, "the adapter to the server could not be read"),
        }
    }
    adapters
}

fn one(address: IpAddr) -> Result<u64, u32> {
    let mut index = 0;
    let code = match address {
        IpAddr::V4(v4) => {
            let to = SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                // In the network's order, as the octets are.
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            };
            // SAFETY: an address of its family's structure, and an index,
            // that live for the call.
            unsafe { GetBestInterfaceEx((&raw const to).cast(), &mut index) }
        }
        IpAddr::V6(v6) => {
            // SAFETY: an all-zero SOCKADDR_IN6 is a valid one, with no scope.
            let mut to: SOCKADDR_IN6 = unsafe { std::mem::zeroed() };
            to.sin6_family = AF_INET6;
            to.sin6_addr = IN6_ADDR {
                u: IN6_ADDR_0 { Byte: v6.octets() },
            };
            // SAFETY: as above.
            unsafe { GetBestInterfaceEx((&raw const to).cast(), &mut index) }
        }
    };
    if code != ERROR_SUCCESS {
        return Err(code);
    }
    let mut luid = NET_LUID_LH { Value: 0 };
    // SAFETY: an out-value that lives for the call.
    match unsafe { ConvertInterfaceIndexToLuid(index, &mut luid) } {
        // SAFETY: the union's plain form, which the call set.
        ERROR_SUCCESS => Ok(unsafe { luid.Value }),
        code => Err(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_ac_005_a_host_with_a_card_of_the_range_is_a_machine_itself() {
        let physical = Some([0x9c, 0x6b, 0x00, 0x15, 0x5d, 0x01]);
        let first = Some([0x00, 0x15, 0x5d, 0x00, 0x00, 0x00]);
        let last = Some([0x00, 0x15, 0x5d, 0xff, 0xff, 0xff]);
        let beside = Some([0x00, 0x15, 0x5e, 0x00, 0x00, 0x00]);
        for (cards, own) in [
            (vec![], OwnAddresses::Outside),
            // An adapter that is no card's says nothing.
            (vec![None, physical, beside], OwnAddresses::Outside),
            (vec![physical, first], OwnAddresses::InRange),
            (vec![last, None], OwnAddresses::InRange),
        ] {
            assert_eq!(own_of(cards.clone().into_iter()), own, "{cards:02x?}");
        }
    }

    /// Windows answers, whatever this host is.
    #[test]
    fn response_ac_005_the_hosts_cards_can_be_read() {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        // SAFETY: an out-pointer that lives for the call.
        assert_eq!(unsafe { GetIfTable2(&mut table) }, ERROR_SUCCESS);
        // SAFETY: the table the call allocated.
        assert!(unsafe { (*table).NumEntries } > 0);
        // SAFETY: the same table, once.
        unsafe { FreeMibTable(table.cast()) };
        let _ = own_addresses();
    }
}
