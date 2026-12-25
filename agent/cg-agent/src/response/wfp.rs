//! The product's filters in the Windows Filtering Platform (SPEC-037
//! §Operational §5): putting a set there, putting the server's permits in
//! place of others, removing everything and reading what there is. What a set
//! holds is `super::filters`'.
//!
//! Every change is one transaction of the filtering engine, which leaves
//! nothing of itself unless it commits: one that is dropped is aborted, and
//! Windows aborts that of a session that ends, whatever ends it. The provider
//! names the agent's service: at its start the engine enforces the provider's
//! persistent filters only while that service starts automatically, and it is
//! that, and not the agent, that keeps an isolation across a restart and ends
//! it once the product is gone.
//!
//! The boot-time filters and the disabled ones are not in an enumeration
//! unless it asks for them, and both are part of an isolation left behind, so
//! every one here does.

use std::path::Path;
use std::time::Duration;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::{
    ERROR_INVALID_SECURITY_DESCR, ERROR_SUCCESS, FWP_E_PROVIDER_NOT_FOUND,
    FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use super::filters::{
    Action, Condition, Filter, Found, Layer, Life, Mark, Part, PROVIDER, PROVIDER_SERVICE,
    SUBLAYER, SUBLAYER_WEIGHT, VIRTUAL_MACHINES,
};
use crate::custody::{wide, Descriptor};

/// How long a change waits for another's transaction to end.
const WAIT_TO_CHANGE: Duration = Duration::from_secs(10);
/// How long a reading does: less than the delivery loop gives it
/// (`super::channel::OBSERVE_BOUND`).
const WAIT_TO_READ: Duration = Duration::from_millis(1500);
/// How many filters one step of an enumeration asks for.
const PAGE: u32 = 128;

/// Who may read, change or remove what the product adds: SYSTEM, which is the
/// service, and the Administrators, with every right there is
/// (FWPM_GENERIC_ALL). Without it an object inherits the engine's own list,
/// which lets the members of Network Configuration Operators and four of
/// Windows' services remove it, and an isolation is an administrator's to
/// lift (ADR-0023). Protected, so that it inherits nothing.
pub const OBJECT_SDDL: &str = "D:P(A;;0xf07ff;;;SY)(A;;0xf07ff;;;BA)";

/// What Windows refused, and with which code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refusal {
    pub step: &'static str,
    pub code: u32,
}

impl std::fmt::Display for Refusal {
    /// A code of the filtering platform's as Microsoft writes it, in
    /// hexadecimal; any other in decimal, as the agent's other lines.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Refusal { step, code } = self;
        if *code > u32::from(u16::MAX) {
            write!(f, "{step}: Win32 error {code:#010x}")
        } else {
            write!(f, "{step}: Win32 error {code}")
        }
    }
}

type Done<T = ()> = Result<T, Refusal>;

/// The outcome of a call: its code, for the step it was.
fn check(step: &'static str, code: u32) -> Done {
    match code {
        ERROR_SUCCESS => Ok(()),
        code => Err(Refusal { step, code }),
    }
}

/// [`check`], where the object that is not there is one that needed no
/// deletion.
fn check_deletion(step: &'static str, code: u32, not_found: i32) -> Done {
    if code == not_found as u32 {
        return Ok(());
    }
    check(step, code)
}

/// A session with the filtering engine, closed on drop.
struct Engine(HANDLE);

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: a handle FwpmEngineOpen0 gave, closed once.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

impl Engine {
    /// Open a session whose transactions wait up to `wait` to begin.
    fn open(wait: Duration) -> Done<Self> {
        // SAFETY: an all-zero FWPM_SESSION0 is a valid one: a session that is
        // not dynamic, with no name.
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.txnWaitTimeoutInMSec = wait.as_millis() as u32;
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: the local engine, this process's own identity, and a session
        // and a handle that live for the call.
        let code = unsafe {
            FwpmEngineOpen0(
                std::ptr::null(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null(),
                &session,
                &mut handle,
            )
        };
        check("open the filtering engine", code)?;
        Ok(Engine(handle))
    }
}

/// A transaction of a session, aborted on drop unless it was committed.
struct Transaction<'e> {
    engine: &'e Engine,
    ended: bool,
}

impl<'e> Transaction<'e> {
    fn begin(engine: &'e Engine, flags: u32) -> Done<Self> {
        // SAFETY: an open session with no transaction in progress.
        let code = unsafe { FwpmTransactionBegin0(engine.0, flags) };
        check("begin a transaction", code)?;
        Ok(Transaction {
            engine,
            ended: false,
        })
    }

    fn commit(mut self) -> Done {
        // SAFETY: this session's transaction, in progress.
        let code = unsafe { FwpmTransactionCommit0(self.engine.0) };
        check("commit a transaction", code)?;
        self.ended = true;
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.ended {
            // SAFETY: this session's transaction. Should the abort fail, the
            // session's end aborts it.
            unsafe { FwpmTransactionAbort0(self.engine.0) };
        }
    }
}

/// Memory the platform's functions returned, freed on drop.
struct Returned<T>(*mut T);

impl<T> Drop for Returned<T> {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a pointer one of those functions returned, freed once.
            unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
        }
    }
}

/// An enumeration of filters, ended on drop.
struct Enumeration<'e> {
    engine: &'e Engine,
    handle: HANDLE,
}

impl Drop for Enumeration<'_> {
    fn drop(&mut self) {
        // SAFETY: a handle FwpmFilterCreateEnumHandle0 gave in this session,
        // which outlives it.
        unsafe { FwpmFilterDestroyEnumHandle0(self.engine.0, self.handle) };
    }
}

fn to_u128(guid: &GUID) -> u128 {
    (u128::from(guid.data1) << 96)
        | (u128::from(guid.data2) << 80)
        | (u128::from(guid.data3) << 64)
        | u128::from(u64::from_be_bytes(guid.data4))
}

fn layer_key(layer: Layer) -> GUID {
    match layer {
        Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::AcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::AcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        Layer::ForwardV4 => FWPM_LAYER_IPFORWARD_V4,
        Layer::ForwardV6 => FWPM_LAYER_IPFORWARD_V6,
        Layer::FrameIn => FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET,
        Layer::FrameOut => FWPM_LAYER_OUTBOUND_MAC_FRAME_ETHERNET,
    }
}

/// `path`'s program as the filters name one.
pub fn application(path: &Path) -> Done<Vec<u8>> {
    let path = wide(path);
    let mut id = Returned(std::ptr::null_mut());
    // SAFETY: a NUL-terminated path, and a pointer the call sets to memory
    // `id` frees.
    let code = unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut id.0) };
    check("name the agent's executable", code)?;
    // SAFETY: on success `id` points to a blob whose data has its size.
    let bytes = unsafe {
        let FWP_BYTE_BLOB { size, data } = *id.0;
        std::slice::from_raw_parts(data, size as usize).to_vec()
    };
    Ok(bytes)
}

/// Put `set`, a whole one, in place of whatever is left of one, with the
/// provider and the sublayer.
pub fn apply(set: &[Filter]) -> Done {
    let security = security()?;
    let engine = Engine::open(WAIT_TO_CHANGE)?;
    let transaction = Transaction::begin(&engine, 0)?;
    remove_all(&engine)?;
    add_provider(&engine, &security)?;
    add_sublayer(&engine, &security)?;
    for filter in set {
        add(&engine, filter, &security)?;
    }
    transaction.commit()
}

/// Put `server`, the server's permits, in place of the ones there are; the
/// rest of the set stays as it is.
pub fn replace_server(server: &[Filter]) -> Done {
    let security = security()?;
    let engine = Engine::open(WAIT_TO_CHANGE)?;
    let transaction = Transaction::begin(&engine, 0)?;
    for old in found(&engine)? {
        if old.mark.is_some_and(|mark| mark.part == Part::Server) {
            delete(&engine, old.key)?;
        }
    }
    for filter in server {
        add(&engine, filter, &security)?;
    }
    transaction.commit()
}

/// Remove every filter of the product's, the boot-time and the disabled ones
/// included, then the sublayer, then the provider. With nothing of it there,
/// it changes nothing.
pub fn remove() -> Done {
    let engine = Engine::open(WAIT_TO_CHANGE)?;
    let transaction = Transaction::begin(&engine, 0)?;
    remove_all(&engine)?;
    transaction.commit()
}

/// The product's filters that the host has.
pub fn read() -> Done<Vec<Found>> {
    let engine = Engine::open(WAIT_TO_READ)?;
    // Windows deletes no provider that a filter names, so a host without the
    // provider has none of them: one call, before each POST of an agent whose
    // host was never isolated.
    if !has_provider(&engine)? {
        return Ok(Vec::new());
    }
    let transaction = Transaction::begin(&engine, FWPM_TXN_READ_ONLY)?;
    let found = found(&engine)?;
    transaction.commit()?;
    Ok(found)
}

/// Whether the host has the product's provider or its sublayer, which stay
/// when only its filters are removed.
pub fn has_remains() -> Done<bool> {
    let engine = Engine::open(WAIT_TO_READ)?;
    let mut sublayer = Returned(std::ptr::null_mut());
    // SAFETY: an open session, a key, and a pointer the call sets to memory
    // `sublayer` frees.
    let code =
        unsafe { FwpmSubLayerGetByKey0(engine.0, &GUID::from_u128(SUBLAYER), &mut sublayer.0) };
    if code != FWP_E_SUBLAYER_NOT_FOUND as u32 {
        check("read the sublayer", code)?;
        return Ok(true);
    }
    has_provider(&engine)
}

fn has_provider(engine: &Engine) -> Done<bool> {
    let mut provider = Returned(std::ptr::null_mut());
    // SAFETY: an open session, a key, and a pointer the call sets to memory
    // `provider` frees.
    let code =
        unsafe { FwpmProviderGetByKey0(engine.0, &GUID::from_u128(PROVIDER), &mut provider.0) };
    if code == FWP_E_PROVIDER_NOT_FOUND as u32 {
        return Ok(false);
    }
    check("read the provider", code)?;
    Ok(true)
}

/// The filters of the product's provider, in the caller's transaction, at
/// each layer a set uses: Windows enumerates by the layer.
fn found(engine: &Engine) -> Done<Vec<Found>> {
    let mut found = Vec::new();
    let mut provider = GUID::from_u128(PROVIDER);
    for layer in Layer::ALL {
        // SAFETY: an all-zero FWPM_FILTER_ENUM_TEMPLATE0 is a valid one, with
        // no condition, no callout and no provider's context.
        let mut template: FWPM_FILTER_ENUM_TEMPLATE0 = unsafe { std::mem::zeroed() };
        template.providerKey = &mut provider;
        template.layerKey = layer_key(layer);
        template.enumType = FWP_FILTER_ENUM_OVERLAPPING;
        template.flags =
            FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED;
        template.actionMask = u32::MAX;
        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: an open session, and a template and a handle that live for
        // the call.
        let code = unsafe { FwpmFilterCreateEnumHandle0(engine.0, &template, &mut handle) };
        check("enumerate the filters", code)?;
        let enumeration = Enumeration { engine, handle };
        loop {
            let mut entries = Returned(std::ptr::null_mut());
            let mut count = 0;
            // SAFETY: the enumeration's handle, and a pointer the call sets to
            // memory `entries` frees, with `count` entries.
            let code = unsafe {
                FwpmFilterEnum0(
                    engine.0,
                    enumeration.handle,
                    PAGE,
                    &mut entries.0,
                    &mut count,
                )
            };
            check("enumerate the filters", code)?;
            for index in 0..count as usize {
                // SAFETY: one of the `count` entries, each a filter, that live
                // until `entries` is dropped.
                found.push(unsafe { reading(&**entries.0.add(index)) });
            }
            if count < PAGE {
                break;
            }
        }
    }
    Ok(found)
}

/// What is read of one filter.
///
/// # Safety
/// `filter` is one the platform's functions returned, not yet freed.
unsafe fn reading(filter: &FWPM_FILTER0) -> Found {
    let FWP_BYTE_BLOB { size, data } = filter.providerData;
    let mark = if data.is_null() {
        None
    } else {
        Mark::parse(std::slice::from_raw_parts(data, size as usize))
    };
    Found {
        key: to_u128(&filter.filterKey),
        mark,
        disabled: filter.flags & FWPM_FILTER_FLAG_DISABLED != 0,
    }
}

fn delete(engine: &Engine, key: u128) -> Done {
    // SAFETY: an open session in a transaction, and a key.
    let code = unsafe { FwpmFilterDeleteByKey0(engine.0, &GUID::from_u128(key)) };
    check("remove a filter", code)
}

/// The filters before the sublayer and the provider they name, which Windows
/// does not delete while one of them does.
fn remove_all(engine: &Engine) -> Done {
    for filter in found(engine)? {
        delete(engine, filter.key)?;
    }
    // SAFETY: an open session in a transaction, and a key.
    let code = unsafe { FwpmSubLayerDeleteByKey0(engine.0, &GUID::from_u128(SUBLAYER)) };
    check_deletion("remove the sublayer", code, FWP_E_SUBLAYER_NOT_FOUND)?;
    // SAFETY: as above.
    let code = unsafe { FwpmProviderDeleteByKey0(engine.0, &GUID::from_u128(PROVIDER)) };
    check_deletion("remove the provider", code, FWP_E_PROVIDER_NOT_FOUND)
}

/// `text` for a structure that asks for a pointer to change and changes
/// nothing through it.
fn text(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// [`OBJECT_SDDL`] as the platform takes it.
fn security() -> Done<Descriptor> {
    Descriptor::from_sddl(OBJECT_SDDL).map_err(|_| Refusal {
        step: "build the filters' security",
        code: ERROR_INVALID_SECURITY_DESCR,
    })
}

fn add_provider(engine: &Engine, security: &Descriptor) -> Done {
    let (mut name, mut service) = (text("CyberGuard Agent"), text(PROVIDER_SERVICE));
    // SAFETY: an all-zero FWPM_PROVIDER0 is a valid one, with no data.
    let mut provider: FWPM_PROVIDER0 = unsafe { std::mem::zeroed() };
    provider.providerKey = GUID::from_u128(PROVIDER);
    provider.displayData.name = name.as_mut_ptr();
    provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
    provider.serviceName = service.as_mut_ptr();
    // SAFETY: an open session in a transaction; the provider, its strings and
    // its security live for the call.
    let code = unsafe { FwpmProviderAdd0(engine.0, &provider, security.as_ptr()) };
    check("add the provider", code)
}

fn add_sublayer(engine: &Engine, security: &Descriptor) -> Done {
    let mut name = text("CyberGuard isolation");
    let mut provider = GUID::from_u128(PROVIDER);
    // SAFETY: an all-zero FWPM_SUBLAYER0 is a valid one, with no data.
    let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
    sublayer.subLayerKey = GUID::from_u128(SUBLAYER);
    sublayer.displayData.name = name.as_mut_ptr();
    sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
    sublayer.providerKey = &mut provider;
    sublayer.weight = SUBLAYER_WEIGHT;
    // SAFETY: as for the provider.
    let code = unsafe { FwpmSubLayerAdd0(engine.0, &sublayer, security.as_ptr()) };
    check("add the sublayer", code)
}

/// Add one filter. Its permits are ordinary ones, which the host's own
/// firewall can still block: no flag makes them final.
fn add(engine: &Engine, filter: &Filter, security: &Descriptor) -> Done {
    let mut name = text(filter.name);
    let mut provider = GUID::from_u128(PROVIDER);
    let mut mark = filter.mark.bytes();
    let mut values = Values::new();
    let mut conditions = Vec::with_capacity(filter.conditions.len());
    for condition in &filter.conditions {
        conditions.push(native(condition, &raw mut values));
    }

    // SAFETY: an all-zero FWPM_FILTER0 is a valid one, with no condition, no
    // provider's context and nothing the engine reads but what is set below.
    let mut native: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    native.filterKey = GUID::from_u128(filter.key);
    native.displayData.name = name.as_mut_ptr();
    native.flags = match filter.life {
        Life::Persistent => FWPM_FILTER_FLAG_PERSISTENT,
        Life::Boot => FWPM_FILTER_FLAG_BOOTTIME,
    };
    native.providerKey = &mut provider;
    native.providerData = FWP_BYTE_BLOB {
        size: mark.len() as u32,
        data: mark.as_mut_ptr(),
    };
    native.layerKey = layer_key(filter.layer);
    native.subLayerKey = GUID::from_u128(SUBLAYER);
    native.weight = FWP_VALUE0 {
        r#type: FWP_UINT8,
        Anonymous: FWP_VALUE0_0 {
            uint8: filter.weight,
        },
    };
    native.numFilterConditions = conditions.len() as u32;
    native.filterCondition = conditions.as_mut_ptr();
    native.action.r#type = match filter.action {
        Action::Block => FWP_ACTION_BLOCK,
        Action::Permit => FWP_ACTION_PERMIT,
    };
    // SAFETY: an open session in a transaction; the filter, all it points to
    // and its security live for the call, and no id is asked for.
    let code =
        unsafe { FwpmFilterAdd0(engine.0, &native, security.as_ptr(), std::ptr::null_mut()) };
    check("add a filter", code)
}

/// What the values of a filter's conditions point to: a filter has at most one
/// condition of each kind.
struct Values {
    address: FWP_BYTE_ARRAY16,
    program: FWP_BYTE_BLOB,
    first: FWP_BYTE_ARRAY6,
    last: FWP_BYTE_ARRAY6,
    range: FWP_RANGE0,
    adapter: u64,
}

impl Values {
    fn new() -> Self {
        // SAFETY: all of it is numbers and pointers, for which zero is a
        // value.
        unsafe { std::mem::zeroed() }
    }
}

/// `condition` as the platform takes it: what its value points to is written
/// at `values`, which is the caller's to keep where it is until the filter is
/// added. A port and an IPv4 address are in the host's byte order.
fn native(condition: &Condition, values: *mut Values) -> FWPM_FILTER_CONDITION0 {
    let (field, matches, kind, value) = match condition {
        Condition::Loopback => (
            FWPM_CONDITION_FLAGS,
            FWP_MATCH_FLAGS_ALL_SET,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
            },
        ),
        Condition::Application(id) => {
            // SAFETY: the caller's values; the platform only reads through
            // the blob.
            let program = unsafe {
                (*values).program = FWP_BYTE_BLOB {
                    size: id.len() as u32,
                    data: id.as_ptr().cast_mut(),
                };
                &raw mut (*values).program
            };
            (
                FWPM_CONDITION_ALE_APP_ID,
                FWP_MATCH_EQUAL,
                FWP_BYTE_BLOB_TYPE,
                FWP_CONDITION_VALUE0_0 { byteBlob: program },
            )
        }
        Condition::Protocol(number) => (
            FWPM_CONDITION_IP_PROTOCOL,
            FWP_MATCH_EQUAL,
            FWP_UINT8,
            FWP_CONDITION_VALUE0_0 { uint8: *number },
        ),
        Condition::RemoteAddress(std::net::IpAddr::V4(v4)) => (
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_MATCH_EQUAL,
            FWP_UINT32,
            FWP_CONDITION_VALUE0_0 {
                uint32: u32::from(*v4),
            },
        ),
        Condition::RemoteAddress(std::net::IpAddr::V6(v6)) => {
            // SAFETY: the caller's values.
            let address = unsafe {
                (*values).address.byteArray16 = v6.octets();
                &raw mut (*values).address
            };
            (
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWP_MATCH_EQUAL,
                FWP_BYTE_ARRAY16_TYPE,
                FWP_CONDITION_VALUE0_0 {
                    byteArray16: address,
                },
            )
        }
        Condition::RemotePort(port) => (
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_MATCH_EQUAL,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 { uint16: *port },
        ),
        // An ICMP message's type is where a port would be: Microsoft defines
        // FWPM_CONDITION_ICMP_TYPE as the local port's field.
        Condition::LocalPort(number) | Condition::IcmpType(number) => (
            FWPM_CONDITION_IP_LOCAL_PORT,
            FWP_MATCH_EQUAL,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 { uint16: *number },
        ),
        Condition::VirtualMachine | Condition::VirtualAdapter => {
            let (first, last) = VIRTUAL_MACHINES;
            // SAFETY: the caller's values, among them the two ends the range
            // points to.
            let range = unsafe {
                (*values).first.byteArray6 = first;
                (*values).last.byteArray6 = last;
                (*values).range = FWP_RANGE0 {
                    valueLow: hardware_address(&raw mut (*values).first),
                    valueHigh: hardware_address(&raw mut (*values).last),
                };
                &raw mut (*values).range
            };
            (
                match condition {
                    Condition::VirtualAdapter => FWPM_CONDITION_MAC_LOCAL_ADDRESS,
                    _ => FWPM_CONDITION_MAC_REMOTE_ADDRESS,
                },
                FWP_MATCH_RANGE,
                FWP_RANGE_TYPE,
                FWP_CONDITION_VALUE0_0 { rangeValue: range },
            )
        }
        Condition::Adapter(luid) => {
            // SAFETY: the caller's values.
            let adapter = unsafe {
                (*values).adapter = *luid;
                &raw mut (*values).adapter
            };
            (
                FWPM_CONDITION_IP_LOCAL_INTERFACE,
                FWP_MATCH_EQUAL,
                FWP_UINT64,
                FWP_CONDITION_VALUE0_0 { uint64: adapter },
            )
        }
    };
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: matches,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

fn hardware_address(address: *mut FWP_BYTE_ARRAY6) -> FWP_VALUE0 {
    FWP_VALUE0 {
        r#type: FWP_BYTE_ARRAY6_TYPE,
        Anonymous: FWP_VALUE0_0 {
            byteArray6: address,
        },
    }
}
