# H3: the lab's KVM host

H3 runs Ubuntu Server 24.04 on bare metal. It is S, the server, and the libvirt host of DC, V-2019,
V-10 and V-11 ([validation-plan.md](../../../docs/product/validation-plan.md), *The hardware*,
`:104-109`). These scripts set up and drive its side of the lab. S's scripts are in
[`../server/`](../server/).

Each script is bash, runs as root (`sudo bash <script> ...`) and refuses with exit code 3 unless
three things hold: the system is Linux, `--lab-host` is the machine's name (`uname -n`), and the
lab marker `/etc/cg-lab-host` exists. Create the marker on H3 alone, once:
`sudo sh -c 'uname -n > /etc/cg-lab-host'`. The guard runs before `--dry-run` is read, so a dry
run elsewhere is refused too. `--dry-run` prints each action and changes nothing. Exit codes:
0 done, 1 failed, 2 usage, 3 refused. `--help` prints a script's usage.

## Scripts

| Script | What it does | Plan |
|---|---|---|
| `lab-lib.sh` | Shared by every script here and in `../server/`: the guard, the dry run, the evidence, the checks of values. It is sourced, not run. | *The evidence* `:253-274` |
| `lab-vm-create.sh` | Defines a machine and starts it on its installation ISO: a qcow2 disk on the SATA bus, an e1000e adapter, UEFI with Secure Boot and a TPM 2.0 (swtpm). | *Roles* `:54-71`; allocation `:106` |
| `lab-checkpoint.sh` | `take`, `revert`, `list` and `delete` the powered-off checkpoints: a frozen qcow2 layer with copies of the UEFI variables and the TPM state. A revert boots anew. | *Roles* `:73-80` |
| `lab-network.sh` | `define` the libvirt network; `apply` H3's routing for the home network or the hotspot; `time` points S's NTP client at DC; `status`; `remove`. | *The network* `:127-171` |
| `lab-e9-clone.sh` | `clone` an enrolled V-11 with its disk, UEFI variables and TPM state; `offline-read` a disk read-only with `qemu-nbd`, BitLocker included; `remove` the copy. | E9 `:444-460` |

## Parameters

Every lab fact is a parameter. Defaults are shown in each script's usage.

- `lab-vm-create.sh`: `--role dc|v2019|v10|v11` (memory, disk and osinfo id), `--name`,
  `--iso`, `--network` (`cglab`), `--pool-dir` (`/var/lib/libvirt/images/cglab`),
  `--memory-mib`, `--vcpus`, `--disk-gib`, `--os-variant`, `--mac`, `--no-tpm`,
  `--no-secure-boot`, `--graphics` (`vnc,listen=127.0.0.1`), `--autostart`.
- `lab-checkpoint.sh`: the action, `--vm`, `--label`, `--power-off` (revert a running machine
  by cutting its power), `--start`.
- `lab-network.sh`:
  - `define`: `--address` (H3's address and prefix on the lab's network), `--dhcp-range`,
    `--bridge`, and `--dns-libvirt` (preparation) or `--dns-server <DC>` with `--domain`
    (campaign), `--replace`.
  - `apply`: `--phase home|hotspot`, `--uplink` (H3's Wi-Fi interface), `--pe` (PE's static
    address), `--published-ports` (`80,443,8444,8443`, `install.md:46-51`).
  - `time`: `--ntp-server <DC>` or `default`.
- `lab-e9-clone.sh`: `clone --source --target [--memory-mib 3072] [--start]`;
  `offline-read --vm [--nbd nbd0] [--mount-root] [--fs ntfs3|ntfs-3g]`;
  `remove --target [--power-off]`.
- Every script: `--lab-host`, `--evidence-root` (`/var/lib/cg-evidence`), `--experiment`,
  `--dry-run`.

## Evidence

Each run writes `<evidence-root>/<experiment>/H3/<UTC stamp>-<script>[-<action>]/`, mode `0700`.
It holds `run.log`, with each action, its UTC time and its exit code, and `machine.txt`: the
invocation, kernel, OS, free memory (H3's memory is read before each experiment, plan `:109`)
and the clock's synchronization. Each reading has a `.txt` file of its own: the domain's XML,
backing chains, checkpoint SHA-256 lists, the network's XML and every firewall rule. It comes back
to the development host's `C:\tmp\` on the removable drive (plan `:268-270`).

`offline-read` records names, modes, sizes, times and SHA-256 under `ProgramData/CyberGuard`. It
also records the NTFS security descriptors (with `getfattr`, when installed) and the presence of
what unseals the agent's DPAPI-sealed key offline (`agent/cg-agent/src/secure_storage.rs:4`). It
copies no file's content: the lab's identities stay in the lab (plan `:154-155`).

## Order of use

1. Preparation, on the home network: `lab-network.sh define --dns-libvirt`, then
   `apply --phase home`, then `lab-vm-create.sh` for each machine. Once each is installed and
   updated, shut it down and run `lab-checkpoint.sh take --label installed`.
2. The campaign, on the hotspot. With the machines shut down, run
   `lab-network.sh define --replace --dns-server <DC>`. Once DC runs, run
   `apply --phase hotspot --pe <PE>` and `time --ntp-server <DC>`.
3. Before each destructive experiment (E5, E6, E8, E9, E13), `revert` to the checkpoint it starts
   from, or `take` a new one. A copy signal raised after a revert is recorded, not read as E9's
   (plan `:76-80`).
4. E9: `take` a checkpoint of the enrolled V-11, `clone`, boot both, then read the server
   (`../server/lab-evaluate.sh`). Afterwards, `offline-read`, `remove` the copy and `revert` V-11.

## Limits

- The firewall rules do not survive a reboot. Run `lab-network.sh apply` again after H3 starts
  and after Docker restarts, then `status`. `apply` refuses the hotspot phase when PE's address
  is not in the uplink's subnet (the phone may change it).
- The scripts install nothing. A missing command (`virsh`, `virt-install`, `qemu-img`, `swtpm`,
  `qemu-nbd`, `iptables`) is a refusal.
- An active `ufw` would also filter the bridge's DHCP and the forwarded traffic; the scripts
  neither read nor change it.
- The machines' consoles are reached with `virt-viewer --connect qemu:///system <vm>` on H3.
