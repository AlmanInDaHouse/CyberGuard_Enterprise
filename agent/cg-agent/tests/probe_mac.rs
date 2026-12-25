//! Probe only: whether root in a WSL 2 distribution leaves the range an
//! isolation blocks by changing its adapter's hardware address.
#![cfg(windows)]
#![allow(dead_code)]

mod common;
mod response_runner;
mod scm;

use std::process::Command;

use cg_agent::response::acts::InstalledActs;
use cg_agent::response::{Acts, Plan};
use response_runner::{note, Isolation};

#[test]
#[ignore = "a helper process of these tests, not a test"]
fn helper_process() {
    response_runner::helper_process();
}

fn guest(what: &str, command: &str) -> bool {
    let output = Command::new("wsl.exe")
        .args(["-d", "cg-guest", "-u", "root", "-e", "sh", "-c", command])
        .output()
        .expect("run wsl");
    let text = String::from_utf8_lossy(&output.stdout).replace('\n', " | ");
    let error = String::from_utf8_lossy(&output.stderr).replace('\n', " | ");
    note(what, (output.status.code(), text, error));
    output.status.success()
}

const REACH: &str = "nc -z -w 4 1.1.1.1 80 && echo reached";

#[test]
fn probe_a_guest_with_another_hardware_address() {
    let acts = InstalledActs::new();
    let plan = Plan {
        server: vec![([192, 0, 2, 10], 443).into()],
        resolvers: acts.resolvers(),
    };
    guest("its adapter", "/sbin/ip link show eth0; /sbin/ip route");
    guest("before", REACH);
    guest(
        "change the address",
        "export PATH=/sbin:$PATH; GW=$(ip route | awk '/default/{print $3}'); ip link set dev eth0 down; ip link set dev eth0 address 02:11:22:33:44:55; ip link set dev eth0 up; ip route add default via $GW onlink dev eth0; ip link show eth0; ip route",
    );
    guest("with another address, not isolated", REACH);
    {
        let _isolation = Isolation::allowed();
        acts.isolate(&plan).expect("isolate");
        guest("with another address, isolated", REACH);
        guest(
            "a second address beside it (macvlan)",
            "export PATH=/sbin:$PATH; ip link add link eth0 name mv0 address 02:11:22:33:44:66 type macvlan mode bridge; ip link show mv0",
        );
        acts.release().expect("release");
    }
    guest("with another address, released", REACH);
}
