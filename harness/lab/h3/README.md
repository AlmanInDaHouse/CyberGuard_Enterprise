# H3: the lab's KVM host

H3 runs Ubuntu Server 24.04 on bare metal. It is S, the server, and the libvirt host of DC, V-2019,
V-10 and V-11 ([validation-plan.md](../../../docs/product/validation-plan.md), *Roles* `:59-87`,
*The hardware* `:111-116`). These scripts are H3's part of the plan's P1.4 (`:643-645`): the
network, the machines, their checkpoints, E9's copy and offline reading, the web server of the
setup's download, and H3's free memory before each experiment. S's scripts are in
[`../server/`](../server/), and source this folder's `lab-lib.sh`.

The lab mark, the guard, the parameter file's keys and the exit codes are the kit's, in
[`../README.md`](../README.md).

## Experiments

| Experiment | What H3 does for it | Script |
|---|---|---|
| The preparation and the campaign's network (*The network* `:134-178`) | The libvirt network, H3's routing, NAT and S's admission rule, S's NTP from DC | `lab-network.sh` |
| The machines (*Roles* `:59-87`) | DC, V-2019, V-10 and V-11 defined and started on their ISOs | `lab-vm-create.sh` |
| E3, E5, E6, E8, E9, E13 and E14, each from a checkpoint (`:369`, `:409`, `:425`, `:456`, E9 `:70-71`, `:533`, `:543`) | The powered-off checkpoints: take, revert, list, delete | `lab-checkpoint.sh` |
| E9 (`:466-482`) | V-11 copied with its disk, UEFI variables and TPM state; a disk read offline, read-only; the copy removed | `lab-e9-clone.sh` |
| E2, E3 and E4: the setup downloaded with the Mark of the Web (`:256-258`, `:386`) | The lab's web server, at a dotted name | `lab-web.sh` |
| Every experiment (`:116`) | H3's free memory before it starts, recorded with it | `lab-memory.sh` |

## Scripts

| Script | What it does |
|---|---|
| `lab-lib.sh` | Sourced by every script here, by `../server/`'s and by `../policy/lab-server-reading.sh`, not run: the guard, the parameter file, the dry run, the evidence, the checks of values. |
| `lab-network.sh` | `define` the libvirt network (`--dns libvirt` in the preparation, `--dns dc` in the campaign); `apply --phase home\|hotspot` H3's routing and the admission of S's published ports; `time --ntp dc\|default` S's NTP client; `status`; `remove`. |
| `lab-vm-create.sh` | `--role dc\|v2019\|v10\|v11`: defines the machine and starts it on its ISO, with a qcow2 disk on the SATA bus, an e1000e adapter, UEFI with Secure Boot and a TPM 2.0 (swtpm). |
| `lab-checkpoint.sh` | `take`, `revert`, `list` and `delete` the checkpoint `--label` of `--vm dc\|v2019\|v10\|v11`: a frozen qcow2 layer with copies of the UEFI variables and the TPM state. A revert boots anew. |
| `lab-e9-clone.sh` | `clone` V-11, shut off, as V-11's copy; `offline-read --vm v11\|v11_copy` a disk read-only with `qemu-nbd`, BitLocker included; `remove` the copy and restore V-11's memory. |
| `lab-web.sh` | `start`, `stop` and `status` the setup's download: python3's `http.server` as a transient systemd service, `cg-lab-web`, under a dynamic user. |
| `lab-memory.sh` | `--experiment <E2 to E14>`: H3's memory, the running machines' and the containers', before the experiment. |
| `lab-params.example.json` | H3's one parameter file, S's keys included, with placeholder values. |
| `lab-h3.test.mjs` | The checks of P1.7 (`:670-672`): `bash -n` on each script, and each one run on this host refusing with the mark's reason and making nothing. |

Each script is Bash: run it as root, `sudo bash <script> <action> --params <file> ...`. `--help`
prints its usage, and `--dry-run` prints each action and changes nothing, but does not pass the
guard. A refusal by an action's own precondition (a machine that runs, a file that exists) exits
with code 2 and one line, as the guard's does.

## The guard here

`lab-lib.sh`'s `lab_guard` reads the mark `/etc/cg-lab/lab-host.json` with `python3`, which Ubuntu
Server carries, and names every reason it refuses on one line. The role is `H3` for this folder's
scripts and `S` for `../server/`'s; H3's mark names both (`../README.md`, *The lab mark*). The
parameter file, `--params`, is H3's one file, root's and writable by root alone, and its
`computerName` is H3's. Manuel creates the mark on H3 once H3's preparation checks are returned
(plan `:857`).

## The parameter file

This folder's scripts read `computerName`, `evidenceRoot` and the `h3` object of H3's parameter
file; [`lab-params.example.json`](lab-params.example.json) gives every key of that file, `s`
included, and `../README.md` says what each one is. The flags choose what a run does (the action,
the machine, the checkpoint's label, the phase, the experiment), never a fact of the machine. A
machine a script acts on is one of the file's, whose disk is `<poolDir>/<name>/disk.qcow2`: no
script acts on another machine of libvirt.

## Evidence

Each run writes `<evidenceRoot>/<experiment>/H3/<UTC stamp>-<script>[-<action>]/`, mode `0700`
(plan *The evidence* `:270-296`), in an evidence root that is absent, then made mode `0700`, or a
folder, not a link, that is root's and writable by root alone; any other root refuses (2) before
the first action (`lab-lib.sh`'s `lab_evidence_root`; `../README.md`, *The evidence*). It holds
`run.log`, with each action, its UTC time and its exit
code; `machine.txt`, with the invocation, the kernel, the OS, the free memory, the clock's
synchronization, the mark and the parameter file's SHA-256; `parameters.json`, the parameter
file; and a `.txt` file for each reading: the domain's XML, backing chains, checkpoint SHA-256
lists, the network's XML, every firewall rule with its counters, the web server's log, and the
state each action leaves. It comes back to the development host's `C:\tmp\` on the removable drive
(plan `:285-287`).

`lab-e9-clone.sh offline-read` records names, modes, sizes, times and SHA-256 under
`ProgramData/CyberGuard`, the NTFS security descriptors (with `getfattr`, when installed) and the
presence of what unseals the agent's DPAPI-sealed key offline
(`agent/cg-agent/src/secure_storage.rs:4`). It copies no file's content: the lab's identities stay
in the lab (plan `:161-162`). A file's SHA-256 shows whether the copy and the source hold the same
identity; it does not reveal the file.

## Order of use

1. **The preparation, on the home network.** `lab-network.sh define --dns libvirt`, then
   `apply --phase home`, then `lab-vm-create.sh --role <role>` for each machine. Once each is
   installed and updated, shut it down and `lab-checkpoint.sh take --vm <role> --label installed`.
2. **The campaign, on the hotspot.** With the machines shut down,
   `lab-network.sh define --replace --dns dc`. Once DC runs, `apply --phase hotspot` and
   `time --ntp dc`. Point DC's DNS forwarders at the internet (or its root hints), never at the
   phone: the hotspot's subnet, its gateway included, is dropped for the lab's network (plan
   `:148`).
3. **The setup's download.** Copy the setup's files to `h3.web.root` (files `0644`, the folder
   `0755`), add the name `h3.web.name` to DC's zone, then `lab-web.sh start`. `stop` keeps its log
   of the downloads.
4. **Before each experiment,** `lab-memory.sh --experiment <Ek>`. Before E3, E5, E6, E8, E9, E13
   and E14, `revert` to the checkpoint the experiment starts from, or `take` a new one. The
   revert's UTC time is in its `run.log`: a copy signal the server raises after it is read with
   `../server/lab-evaluate.sh` over a window that starts there, and recorded, not read as E9's
   (plan `:86-87`).
5. **E9.** `take` a checkpoint of the enrolled V-11, `clone`, boot both, then read the server
   (`../server/lab-evaluate.sh`). Afterwards `offline-read --vm v11`, `remove` the copy (which
   restores V-11's memory) and `revert` V-11.
6. **The campaign's end.** `lab-web.sh stop`, `lab-network.sh time --ntp default` and
   `lab-network.sh remove`.

## Limits

- The firewall rules do not survive a reboot. Run `lab-network.sh apply` again after H3 starts
  and after Docker restarts, then `status`. `apply` refuses the hotspot phase when PE's address
  is not in the uplink's subnet (the phone may change it).
- The admission of S's published ports covers IPv4: the bundle publishes on `0.0.0.0`
  (`deploy/docker/docker-compose.yml:51-52`, `:169-170`). It admits S's own containers by their
  bridges, `br-*` and `docker0`; the lab's bridge may take neither name.
- The scripts install nothing. A missing command (`virsh`, `virt-install`, `qemu-img`, `swtpm`,
  `qemu-nbd`, `iptables`, `python3`, `systemd-run`) is a refusal.
- An active `ufw` would also filter the bridge's DHCP and the forwarded traffic; the scripts
  neither read nor change it.
- The web server serves HTTP: python3 3.12's `http.server` has no TLS. A browser may warn of an
  insecure download; E4 records what it shows.
- A machine's console listens on VNC at `127.0.0.1` with no password (`lab-vm-create.sh`): any
  account on H3, or an SSH tunnel to it, reaches it. Reach it with
  `virt-viewer --connect qemu:///system <vm>`.
- The checkpoints' and the copy's TPM state is swtpm's, copied as it is: the lab machines' TPM
  secrets sit in files that root alone reads on H3.
