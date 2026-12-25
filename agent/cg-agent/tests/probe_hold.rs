//! Probe only: filters held for a while, by the hardware address a frame says
//! it comes from. A dynamic session, whose filters go with it.
#![cfg(windows)]
#![allow(dead_code)]

use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

const SUB: GUID = GUID::from_u128(0x5d1f0c1e_9d1b_4d8e_8f8d_2c4b6a3f7e10);

struct Session(HANDLE);
impl Drop for Session {
    fn drop(&mut self) {
        unsafe { FwpmEngineClose0(self.0) };
    }
}

fn session(dynamic: bool) -> Session {
    let mut settings: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
    if dynamic {
        settings.flags = FWPM_SESSION_FLAG_DYNAMIC;
    }
    let mut handle: HANDLE = std::ptr::null_mut();
    let code = unsafe {
        FwpmEngineOpen0(
            std::ptr::null(),
            RPC_C_AUTHN_WINNT,
            std::ptr::null(),
            &settings,
            &mut handle,
        )
    };
    assert_eq!(code, 0, "{code:#x}");
    Session(handle)
}

fn sublayer(session: &Session) -> u32 {
    let mut name: Vec<u16> = "probe\0".encode_utf16().collect();
    let mut sublayer: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
    sublayer.subLayerKey = SUB;
    sublayer.displayData.name = name.as_mut_ptr();
    sublayer.weight = u16::MAX;
    unsafe { FwpmSubLayerAdd0(session.0, &sublayer, std::ptr::null_mut()) }
}

fn host() -> bool {
    let to: SocketAddr = ([1, 1, 1, 1], 80).into();
    TcpStream::connect_timeout(&to, Duration::from_secs(3)).is_ok()
}

enum Of {
    All,
    Range(GUID),
    Is(GUID, [u8; 6]),
}

fn with(session: &Session, layer: GUID, action: u32, weight: u8, of: Of) -> u32 {
    let mut name: Vec<u16> = "probe\0".encode_utf16().collect();
    let mut low = FWP_BYTE_ARRAY6 {
        byteArray6: [0x00, 0x15, 0x5d, 0, 0, 0],
    };
    let mut high = FWP_BYTE_ARRAY6 {
        byteArray6: [0x00, 0x15, 0x5d, 0xff, 0xff, 0xff],
    };
    let mut range: FWP_RANGE0 = unsafe { std::mem::zeroed() };
    let mut native: FWPM_FILTER_CONDITION0 = unsafe { std::mem::zeroed() };
    let mut filter: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
    match of {
        Of::All => {}
        Of::Range(field) => {
            range.valueLow.r#type = FWP_BYTE_ARRAY6_TYPE;
            range.valueLow.Anonymous.byteArray6 = &mut low;
            range.valueHigh.r#type = FWP_BYTE_ARRAY6_TYPE;
            range.valueHigh.Anonymous.byteArray6 = &mut high;
            native.fieldKey = field;
            native.matchType = FWP_MATCH_RANGE;
            native.conditionValue.r#type = FWP_RANGE_TYPE;
            native.conditionValue.Anonymous.rangeValue = &mut range;
            filter.numFilterConditions = 1;
        }
        Of::Is(field, address) => {
            low.byteArray6 = address;
            native.fieldKey = field;
            native.matchType = FWP_MATCH_EQUAL;
            native.conditionValue.r#type = FWP_BYTE_ARRAY6_TYPE;
            native.conditionValue.Anonymous.byteArray6 = &mut low;
            filter.numFilterConditions = 1;
        }
    }
    if filter.numFilterConditions == 1 {
        filter.filterCondition = &mut native;
    }
    filter.displayData.name = name.as_mut_ptr();
    filter.layerKey = layer;
    filter.subLayerKey = SUB;
    filter.weight.r#type = FWP_UINT8;
    filter.weight.Anonymous.uint8 = weight;
    filter.action.r#type = action;
    let code = unsafe {
        FwpmFilterAdd0(
            session.0,
            &filter,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    let _ = (&low, &high, &range);
    code
}

fn own() -> Vec<[u8; 6]> {
    std::env::var("CG_OWN")
        .unwrap_or_default()
        .split(',')
        .filter_map(|text| {
            let bytes: Vec<u8> = text
                .trim()
                .split('-')
                .filter_map(|b| u8::from_str_radix(b, 16).ok())
                .collect();
            bytes.try_into().ok()
        })
        .collect()
}

#[test]
fn hold() {
    const IN: GUID = FWPM_LAYER_INBOUND_MAC_FRAME_ETHERNET;
    const OUT: GUID = FWPM_LAYER_OUTBOUND_MAC_FRAME_ETHERNET;
    let Ok(variant) = std::env::var("CG_VARIANT") else {
        return;
    };
    let seconds: u64 = std::env::var("CG_SECONDS")
        .expect("CG_SECONDS")
        .parse()
        .expect("a number");
    let s = session(true);
    let mut codes = vec![sublayer(&s)];
    match variant.as_str() {
        "none" => {}
        // What the product has today.
        "remote" => {
            for layer in [IN, OUT] {
                codes.push(with(
                    &s,
                    layer,
                    FWP_ACTION_BLOCK,
                    0,
                    Of::Range(FWPM_CONDITION_MAC_REMOTE_ADDRESS),
                ));
            }
        }
        // The host's own end of the frame is a virtual adapter's.
        "remote-and-local" => {
            for layer in [IN, OUT] {
                for field in [
                    FWPM_CONDITION_MAC_REMOTE_ADDRESS,
                    FWPM_CONDITION_MAC_LOCAL_ADDRESS,
                ] {
                    codes.push(with(&s, layer, FWP_ACTION_BLOCK, 0, Of::Range(field)));
                }
            }
        }
        // Nothing leaves but from an address of the host's own adapters.
        "own" => {
            codes.push(with(&s, OUT, FWP_ACTION_BLOCK, 0, Of::All));
            for address in own() {
                codes.push(with(
                    &s,
                    OUT,
                    FWP_ACTION_PERMIT,
                    15,
                    Of::Is(FWPM_CONDITION_MAC_LOCAL_ADDRESS, address),
                ));
            }
        }
        other => panic!("{other}"),
    }
    let codes: Vec<String> = codes.iter().map(|c| format!("{c:#x}")).collect();
    println!(
        "[evidence] {variant}: codes {codes:?}; own {:02x?}; host reaches out: {}",
        own(),
        host()
    );
    std::thread::sleep(Duration::from_secs(seconds));
    println!(
        "[evidence] {variant}: at the end the host reaches out: {}",
        host()
    );
}
