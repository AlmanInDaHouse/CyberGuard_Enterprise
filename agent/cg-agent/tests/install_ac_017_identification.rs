//! SPEC-024 install_ac_017, the identification-level opens (its Amendment
//! 2026-12-03, paragraph C, and *Tests*; debt #171): every `CreateFileW` of
//! `cg-agent`'s custody module and of the service's file log asks for an
//! impersonation level of identification (`SECURITY_SQOS_PRESENT` with
//! `SECURITY_IDENTIFICATION`), so that a path whose earlier components pass
//! through a junction to a named pipe gives that pipe's server the caller's
//! identity alone, never a token it can act with. Read from the source, and
//! seen on a pipe of the test's own: its server reads the token of the
//! custody module's open at identification level.
#![cfg(windows)]

use std::io::Write;
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::time::Duration;

use cg_agent::custody;
use tokio::io::AsyncReadExt;
use tokio::net::windows::named_pipe::ServerOptions;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, RevertToSelf, SecurityIdentification, TokenImpersonationLevel,
    SECURITY_IMPERSONATION_LEVEL, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_WRITE_DATA,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

// windows-sys binds it under a feature the crate does not enable.
#[link(name = "advapi32")]
extern "system" {
    fn ImpersonateNamedPipeClient(pipe: HANDLE) -> i32;
}

/// The impersonation level of the pipe's connected client, read by
/// impersonating it on this thread and reverting at once.
fn client_level(pipe: HANDLE) -> SECURITY_IMPERSONATION_LEVEL {
    // SAFETY: a connected server end of a pipe.
    if unsafe { ImpersonateNamedPipeClient(pipe) } == 0 {
        // SAFETY: no call between.
        panic!("impersonate the client: Win32 error {}", unsafe {
            GetLastError()
        });
    }
    let mut token: HANDLE = std::ptr::null_mut();
    // SAFETY: the current thread's pseudo-handle; opened as the process, which
    // an identification-level token requires.
    let opened = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } != 0;
    let mut level: SECURITY_IMPERSONATION_LEVEL = -1;
    let mut length = 0u32;
    let read = opened
        // SAFETY: an open token and an out-value of the size passed.
        && unsafe {
            GetTokenInformation(
                token,
                TokenImpersonationLevel,
                std::ptr::from_mut(&mut level).cast(),
                std::mem::size_of::<SECURITY_IMPERSONATION_LEVEL>() as u32,
                &mut length,
            )
        } != 0;
    // SAFETY: ends this thread's impersonation; the token, when opened, is
    // closed once.
    unsafe {
        RevertToSelf();
        if opened {
            CloseHandle(token);
        }
    }
    assert!(read, "the client's token is read");
    level
}

/// A pipe of the test's own, opened by `custody::open_existing`: its server,
/// once it has read a byte the open wrote, which Windows requires before it
/// lets a server impersonate, reads the client at identification level.
#[test]
fn install_ac_017_identification_pipe() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let _context = runtime.enter();
    let name = format!(r"\\.\pipe\cg-agent-identification-{}", std::process::id());
    let mut server = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)
        .expect("create the pipe");
    let path = PathBuf::from(&name);
    let client = std::thread::spawn(move || {
        let handle = custody::open_existing(
            &path,
            FILE_READ_ATTRIBUTES | FILE_WRITE_DATA,
            FILE_SHARE_READ,
            Duration::from_secs(10),
        )
        .expect("the open")
        .expect("the open returns the pipe");
        let mut file = handle.into_file();
        file.write_all(b"x").expect("write a byte");
        file
    });
    runtime
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(10), async {
                server.connect().await?;
                let mut byte = [0u8; 1];
                server.read_exact(&mut byte).await.map(|_| ())
            })
            .await
        })
        .expect("the custody module's open reaches the pipe")
        .expect("connect and read");
    let level = client_level(server.as_raw_handle() as HANDLE);
    let _file = client.join().expect("the open's thread");
    assert_eq!(level, SecurityIdentification, "identification, not more");
}

/// Each call that a `CreateFileW(` opens in `source`, from its name to its
/// closing parenthesis.
fn calls(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (start, _) in source.match_indices("CreateFileW(") {
        let line_start = source[..start].rfind('\n').map_or(0, |i| i + 1);
        if source[line_start..start].trim_start().starts_with("//") {
            continue;
        }
        let mut depth = 0usize;
        let mut end = start;
        for (offset, character) in source[start..].char_indices() {
            match character {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = start + offset + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        assert!(end > start, "an unclosed call at byte {start}");
        found.push(source[start..end].to_string());
    }
    found
}

/// The source: every `CreateFileW` of the custody module and of the file
/// log asks for identification.
#[test]
fn install_ac_017_identification_static() {
    for (file, source) in [
        ("custody.rs", include_str!("../src/custody.rs")),
        (
            "service/log_file.rs",
            include_str!("../src/service/log_file.rs"),
        ),
    ] {
        let calls = calls(source);
        assert!(!calls.is_empty(), "{file} opens by CreateFileW");
        for call in calls {
            assert!(
                call.contains("SECURITY_SQOS_PRESENT") && call.contains("SECURITY_IDENTIFICATION"),
                "{file}: a CreateFileW without identification:\n{call}"
            );
        }
    }
}
