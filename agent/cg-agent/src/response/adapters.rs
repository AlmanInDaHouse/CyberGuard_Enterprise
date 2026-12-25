//! The adapters this host reaches its server through (SPEC-037 §Operational
//! §5): an isolation permits their frames, which it would block when the
//! server, or the gateway to it, is a virtual machine beside this one.

use std::net::{IpAddr, SocketAddr};

use windows_sys::Win32::Foundation::ERROR_SUCCESS;
use windows_sys::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, GetBestInterfaceEx,
};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, AF_INET6, IN6_ADDR, IN6_ADDR_0, IN_ADDR, IN_ADDR_0, SOCKADDR_IN, SOCKADDR_IN6,
};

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
