//! The adapters this host reaches its server through (SPEC-037 §Operational
//! §5): an isolation permits their frames, which it would block when the
//! server, or the gateway to it, is a virtual machine beside this one. And
//! whether the server is on this host, or on a machine behind it, where an
//! isolation leaves WSL alone (Amendment 2026-12-26, point 6).

use std::net::{IpAddr, SocketAddr};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, FreeMibTable, GetBestInterfaceEx, GetIfTable2, GetIpForwardTable2,
    GetUnicastIpAddressTable, MIB_IF_TABLE2, MIB_IPFORWARD_TABLE2, MIB_UNICASTIPADDRESS_TABLE,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, AF_UNSPEC, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN,
    SOCKADDR_IN6,
};

use super::filters::{OwnAddresses, VIRTUAL_MACHINES};

/// `HardwareInterface`, the first bit of a row's `InterfaceAndOperStatusFlags`:
/// a network card's, a Hyper-V machine's own among them, and not that of an
/// adapter Windows makes for the host on a virtual switch.
const HARDWARE_INTERFACE: u8 = 1;

/// What [`own_addresses`] and [`is_behind`] ask of each of the host's
/// adapters.
#[derive(Debug, Clone, Copy)]
struct Adapter {
    luid: u64,
    address: [u8; 6],
    /// It is a network card.
    card: bool,
    /// A default route goes through it. The host's adapter toward machines
    /// behind it has none, since the host is their way out; one it uses for
    /// itself on a virtual switch does.
    way_out: bool,
}

/// Whether an adapter the host uses for itself, a network card or one with a
/// way out, has a hardware address of the range Hyper-V gives. A host whose
/// adapters cannot be read counts as one that has: its isolation then cuts
/// less, and never its own way to the server.
pub fn own_addresses() -> OwnAddresses {
    own_of(read_adapters())
}

fn own_of(adapters: Result<Vec<Adapter>, u32>) -> OwnAddresses {
    let adapters = match adapters {
        Ok(adapters) => adapters,
        Err(code) => {
            tracing::warn!(code, "the host's adapters could not be read");
            return OwnAddresses::InRange;
        }
    };
    let (first, last) = VIRTUAL_MACHINES;
    let of_the_range = |adapter: &Adapter| (first..=last).contains(&adapter.address);
    if adapters
        .iter()
        .any(|adapter| (adapter.card || adapter.way_out) && of_the_range(adapter))
    {
        OwnAddresses::InRange
    } else {
        OwnAddresses::Outside
    }
}

fn read_adapters() -> Result<Vec<Adapter>, u32> {
    let mut routes: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: an out-pointer that lives for the call.
    let code = unsafe { GetIpForwardTable2(AF_UNSPEC, &mut routes) };
    if code != ERROR_SUCCESS {
        return Err(code);
    }
    // SAFETY: the table the call allocated, whose rows follow its count, and
    // which nothing else holds until it is freed below; a LUID's plain form.
    let ways_out: Vec<u64> = unsafe {
        std::slice::from_raw_parts((*routes).Table.as_ptr(), (*routes).NumEntries as usize)
            .iter()
            .filter(|route| route.DestinationPrefix.PrefixLength == 0)
            .map(|route| route.InterfaceLuid.Value)
            .collect()
    };
    // SAFETY: the table of the call above, once; what was read of it is a copy.
    unsafe { FreeMibTable(routes.cast()) };

    let mut rows: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
    // SAFETY: an out-pointer that lives for the call.
    let code = unsafe { GetIfTable2(&mut rows) };
    if code != ERROR_SUCCESS {
        return Err(code);
    }
    // SAFETY: as for the routes.
    let adapters = unsafe {
        std::slice::from_raw_parts((*rows).Table.as_ptr(), (*rows).NumEntries as usize)
            .iter()
            .filter(|row| row.PhysicalAddressLength == 6)
            .filter_map(|row| {
                Some(Adapter {
                    luid: row.InterfaceLuid.Value,
                    address: *row.PhysicalAddress.first_chunk()?,
                    card: row.InterfaceAndOperStatusFlags._bitfield & HARDWARE_INTERFACE != 0,
                    way_out: ways_out.contains(&row.InterfaceLuid.Value),
                })
            })
            .collect()
    };
    // SAFETY: the table of the call above, once; what was read of it is a copy.
    unsafe { FreeMibTable(rows.cast()) };
    Ok(adapters)
}

/// Whether `address` is one of this host's own, loopback among them, or is
/// reached through an adapter it has toward its own machines.
pub fn is_behind(address: SocketAddr) -> Result<bool, u32> {
    let ip = address.ip().to_canonical();
    if ip.is_loopback() || own_ips()?.contains(&ip) {
        return Ok(true);
    }
    let scope = match address {
        SocketAddr::V6(v6) => v6.scope_id(),
        SocketAddr::V4(_) => 0,
    };
    Ok(leads_to_machines(one(ip, scope)?, &read_adapters()?))
}

/// Whether the adapter `luid` is one toward the host's own machines: neither
/// a network card nor a way out, nor one that has a card's address and so is
/// on the card's network, as a team's or a VLAN's. One that is not in the
/// table has no hardware address, and so no machine behind it: a tunnel's,
/// say.
fn leads_to_machines(luid: u64, adapters: &[Adapter]) -> bool {
    let of_a_card = |address| {
        adapters
            .iter()
            .any(|adapter| adapter.card && adapter.address == address)
    };
    adapters.iter().any(|adapter| {
        adapter.luid == luid && !adapter.card && !adapter.way_out && !of_a_card(adapter.address)
    })
}

/// The addresses of this host's own.
fn own_ips() -> Result<Vec<IpAddr>, u32> {
    let mut rows: *mut MIB_UNICASTIPADDRESS_TABLE = std::ptr::null_mut();
    // SAFETY: an out-pointer that lives for the call.
    let code = unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut rows) };
    if code != ERROR_SUCCESS {
        return Err(code);
    }
    // SAFETY: the table the call allocated, whose rows follow its count, and
    // which nothing else holds until it is freed below; each row's address is
    // of the family it says.
    let ips = unsafe {
        std::slice::from_raw_parts((*rows).Table.as_ptr(), (*rows).NumEntries as usize)
            .iter()
            .filter_map(|row| match row.Address.si_family {
                AF_INET => Some(IpAddr::from(
                    row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                )),
                AF_INET6 => Some(IpAddr::from(row.Address.Ipv6.sin6_addr.u.Byte)),
                _ => None,
            })
            .collect()
    };
    // SAFETY: the table of the call above, once; what was read of it is a copy.
    unsafe { FreeMibTable(rows.cast()) };
    Ok(ips)
}

/// The LUIDs of the adapters Windows would send to each of `server` through,
/// each once. An address with no route has none, and that alone stops no
/// isolation: the first answer decides whether the agent still reaches its
/// server (§Operational §6).
pub fn to(server: &[SocketAddr]) -> Vec<u64> {
    let mut adapters = Vec::new();
    for address in server {
        match one(address.ip().to_canonical(), 0) {
            Ok(luid) if !adapters.contains(&luid) => adapters.push(luid),
            Ok(_) => {}
            Err(code) => tracing::warn!(code, "the adapter to the server could not be read"),
        }
    }
    adapters
}

/// The adapter Windows would send to `address` through, an IPv6 one of the
/// `scope`, or of none.
fn one(address: IpAddr, scope: u32) -> Result<u64, u32> {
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
            to.Anonymous.sin6_scope_id = scope;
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

    const OF_A_COMPUTER: [u8; 6] = [0x9c, 0x6b, 0x00, 0x15, 0x5d, 0x01];
    const FIRST: [u8; 6] = [0x00, 0x15, 0x5d, 0x00, 0x00, 0x00];
    const LAST: [u8; 6] = [0x00, 0x15, 0x5d, 0xff, 0xff, 0xff];
    const BESIDE: [u8; 6] = [0x00, 0x15, 0x5e, 0x00, 0x00, 0x00];

    fn adapter(address: [u8; 6], card: bool, way_out: bool) -> Adapter {
        Adapter {
            luid: 0,
            address,
            card,
            way_out,
        }
    }

    #[test]
    fn response_ac_005_whether_an_adapter_of_the_hosts_own_is_of_the_range() {
        let computer = adapter(OF_A_COMPUTER, true, true);
        for (adapters, own) in [
            (vec![], OwnAddresses::Outside),
            // The adapter toward the machines behind a computer.
            (
                vec![computer, adapter(FIRST, false, false)],
                OwnAddresses::Outside,
            ),
            (vec![adapter(BESIDE, true, true)], OwnAddresses::Outside),
            // A Hyper-V machine's card, its second without a way out.
            (
                vec![computer, adapter(LAST, true, false)],
                OwnAddresses::InRange,
            ),
            // A Hyper-V host whose own network is an adapter on its switch.
            (
                vec![computer, adapter(FIRST, false, true)],
                OwnAddresses::InRange,
            ),
        ] {
            assert_eq!(own_of(Ok(adapters.clone())), own, "{adapters:02x?}");
        }
    }

    #[test]
    fn response_ac_005_adapters_that_cannot_be_read_count_as_of_the_range() {
        assert_eq!(own_of(Err(5)), OwnAddresses::InRange);
    }

    /// A server on a machine behind the host is reached through an adapter that
    /// is neither a card nor a way out, of the range or not. One with the
    /// address of a card, as a team's or a VLAN's, is on the card's network.
    #[test]
    fn response_ac_017_an_adapter_toward_the_hosts_machines() {
        let of = |luid, address, card, way_out| Adapter {
            luid,
            ..adapter(address, card, way_out)
        };
        let adapters = [
            of(1, OF_A_COMPUTER, true, true),
            of(2, LAST, true, false),
            of(3, BESIDE, false, true),
            of(4, FIRST, false, false),
            of(5, BESIDE, false, false),
            of(6, OF_A_COMPUTER, false, false),
            of(7, LAST, false, false),
        ];
        let toward: Vec<u64> = (1..=8)
            .filter(|luid| leads_to_machines(*luid, &adapters))
            .collect();
        assert_eq!(toward, [4, 5]);
    }

    /// Windows' own answers: loopback and each address of this host are its
    /// own; one outside is not, where the host has a way to it.
    #[test]
    fn response_ac_017_the_hosts_own_addresses_are_its_own() {
        for own in ["127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"] {
            let address = SocketAddr::new(own.parse().expect("an address"), 443);
            assert_eq!(is_behind(address), Ok(true), "{own}");
        }
        let ips = own_ips().expect("read the addresses");
        assert!(ips.contains(&IpAddr::from([127, 0, 0, 1])), "loopback");
        for own in ips {
            assert_eq!(is_behind(SocketAddr::new(own, 443)), Ok(true));
        }
        assert_ne!(
            is_behind(SocketAddr::from(([192, 0, 2, 10], 443))),
            Ok(true)
        );
    }

    /// Windows answers, whatever this host is; one with a network has a way
    /// out through one of its adapters.
    #[test]
    fn response_ac_005_the_hosts_adapters_can_be_read() {
        let adapters = read_adapters().expect("read the adapters");
        assert!(
            adapters.iter().any(|adapter| adapter.card),
            "{adapters:02x?}"
        );
    }
}
