//! The host's DNS resolvers, which an isolation permits when the server is
//! given by name (SPEC-037 §Operational §5): those of the adapters that are
//! up at that moment, read from Windows.

use std::net::IpAddr;

/// Whether `address` is one a query can go to. Windows gives an adapter with
/// no IPv6 resolver of its own three placeholders, the site-local addresses
/// `fec0:0:0:ffff::1` to `::3`, which no network routes: a permit for them
/// would only widen the isolation.
pub fn answers(address: &IpAddr) -> bool {
    let placeholder = match address {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => matches!(v6.segments(), [0xfec0, 0, 0, 0xffff, 0, 0, 0, 1..=3]),
    };
    !placeholder && !address.is_unspecified()
}

/// The host's resolvers now, each once, or the Win32 code of what failed.
#[cfg(windows)]
pub fn of_this_host() -> Result<Vec<IpAddr>, u32> {
    let mut resolvers = Vec::new();
    for address in imp::of_the_adapters_up()? {
        if answers(&address) && !resolvers.contains(&address) {
            resolvers.push(address);
        }
    }
    Ok(resolvers)
}

#[cfg(windows)]
mod imp {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use windows_sys::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, ERROR_NO_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_FRIENDLY_NAME,
        GAA_FLAG_SKIP_MULTICAST, GAA_FLAG_SKIP_UNICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6, SOCKET_ADDRESS,
    };

    /// Microsoft's advice for the first buffer, in bytes.
    const FIRST_BUFFER: u32 = 15_000;
    /// How often a larger buffer is tried, since adapters come and go.
    const TRIES: usize = 4;

    pub(super) fn of_the_adapters_up() -> Result<Vec<IpAddr>, u32> {
        let flags = GAA_FLAG_SKIP_UNICAST
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_FRIENDLY_NAME;
        let mut size = FIRST_BUFFER;
        for _ in 0..TRIES {
            // Of u64s, for the alignment the structures need.
            let mut buffer = vec![0u64; (size as usize).div_ceil(8)];
            let adapters: *mut IP_ADAPTER_ADDRESSES_LH = buffer.as_mut_ptr().cast();
            // SAFETY: a buffer of at least `size` bytes, aligned for the
            // structures, and `size` lives for the call.
            let code = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    flags,
                    std::ptr::null(),
                    adapters,
                    &mut size,
                )
            };
            match code {
                // SAFETY: on success the buffer holds the list, and lives on.
                ERROR_SUCCESS => return Ok(unsafe { resolvers(adapters) }),
                ERROR_NO_DATA => return Ok(Vec::new()),
                ERROR_BUFFER_OVERFLOW => {}
                code => return Err(code),
            }
        }
        Err(ERROR_BUFFER_OVERFLOW)
    }

    /// # Safety
    /// `adapter` is null or the first of a list GetAdaptersAddresses wrote,
    /// whose buffer is still there.
    unsafe fn resolvers(mut adapter: *const IP_ADAPTER_ADDRESSES_LH) -> Vec<IpAddr> {
        let mut found = Vec::new();
        while !adapter.is_null() {
            if (*adapter).OperStatus == IfOperStatusUp {
                let mut server = (*adapter).FirstDnsServerAddress;
                while !server.is_null() {
                    found.extend(address(&(*server).Address));
                    server = (*server).Next;
                }
            }
            adapter = (*adapter).Next;
        }
        found
    }

    /// # Safety
    /// `socket` points to an address of the family and the length it says.
    unsafe fn address(socket: &SOCKET_ADDRESS) -> Option<IpAddr> {
        let length = socket.iSockaddrLength as usize;
        if socket.lpSockaddr.is_null() || length < size_of::<SOCKADDR_IN>() {
            return None;
        }
        match (*socket.lpSockaddr).sa_family {
            AF_INET => {
                let v4 = socket.lpSockaddr.cast::<SOCKADDR_IN>().read_unaligned();
                // In the network's order, as the octets are.
                let octets = v4.sin_addr.S_un.S_addr.to_ne_bytes();
                Some(IpAddr::V4(Ipv4Addr::from(octets)))
            }
            AF_INET6 if length >= size_of::<SOCKADDR_IN6>() => {
                let v6 = socket.lpSockaddr.cast::<SOCKADDR_IN6>().read_unaligned();
                Some(IpAddr::V6(Ipv6Addr::from(v6.sin6_addr.u.Byte)))
            }
            _ => None,
        }
    }
}
