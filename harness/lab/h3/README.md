# H3: the lab's KVM host

H3 runs Ubuntu Server 24.04 on bare metal. It is S, the server, and the libvirt host of DC, V-2019,
V-10 and V-11 ([validation-plan.md](../../../docs/product/validation-plan.md), *Roles* `:222-253`,
*The hardware* `:281-286`). These scripts are H3's part of the plan's P1.4 (`:834-836`): the
network, the machines, their checkpoints, E9's copy and offline reading, the web server of the
setup's download, and H3's free memory before each experiment. S's scripts are in
[`../server/`](../server/), and source this folder's `lab-lib.sh`.

H3 is not in the lab of 2026-12-20 (*The lab of 2026-12-20* `:51`): this folder's scripts but
`lab-web.sh`, `lab-memory.sh` and `lab-lib.sh` are for the lab on H3, which debts #203 and #204
keep, and stay as written for it. `lab-web.sh` runs on S, under the role `S`: in that lab in
`cg-lab`, the WSL2 distribution on H1 (`../server/README.md`), and on H3, whose mark names S too.
`lab-memory.sh` runs under the role its host's mark names: `H3` on H3, and `S` in `cg-lab`, where
no virtual machine exists and it reads S's memory and its containers' alone (plan `:58-59`).

The lab mark, the guard, the parameter file's keys and the exit codes are the kit's, in
[`../README.md`](../README.md).

## Experiments

| Experiment | What H3 does for it | Script |
|---|---|---|
| The preparation and the campaign's network (*The network* `:304-352`) | The libvirt network, H3's routing, NAT and S's admission rule, S's NTP from DC | `lab-network.sh` |
| The machines (*Roles* `:222-253`) | DC, V-2019, V-10 and V-11 defined and started on their ISOs | `lab-vm-create.sh` |
| E3, E5, E6, E8, E9, E13 and E14, each from a checkpoint (`:552`, `:592`, `:608`, `:639`, E9 `:236-237`, `:716`, `:731`) | The powered-off checkpoints: take, revert, list, delete | `lab-checkpoint.sh` |
| E9 (`:649-665`) | V-11 copied with its disk, UEFI variables and TPM state; a disk read offline, read-only; the copy removed | `lab-e9-clone.sh` |
| E2, E3 and E4: the setup downloaded with the Mark of the Web (`:436-438`, `:569`) | The lab's web server, at a dotted name, on S: on H3, or in `cg-lab` (`:164-165`) | `lab-web.sh` |
| Every experiment (`:286`; in `cg-lab` `:58-59`) | H3's free memory before it starts, recorded with it, or S's in `cg-lab` | `lab-memory.sh` |

## Scripts

| Script | What it does |
|---|---|
| `lab-lib.sh` | Sourced by every script here, by `../server/`'s and by `../policy/lab-server-reading.sh`, not run: the guard, the parameter file, the dry run, the evidence, the checks of values. |
| `lab-network.sh` | `define` the libvirt network (`--dns libvirt` in the preparation, `--dns dc` in the campaign); `apply --phase home\|hotspot` H3's routing and the admission of S's published ports; `time --ntp dc\|default` S's NTP client; `status`; `remove`. |
| `lab-vm-create.sh` | `--role dc\|v2019\|v10\|v11`: defines the machine and starts it on its ISO, with a qcow2 disk on the SATA bus, an e1000e adapter, UEFI with Secure Boot and a TPM 2.0 (swtpm). |
| `lab-checkpoint.sh` | `take`, `revert`, `list` and `delete` the checkpoint `--label` of `--vm dc\|v2019\|v10\|v11`: a frozen qcow2 layer with copies of the UEFI variables and the TPM state. A revert boots anew. |
| `lab-e9-clone.sh` | `clone` V-11, shut off, as V-11's copy; `offline-read --vm v11\|v11_copy` a disk read-only with `qemu-nbd`, BitLocker included; `remove` the copy and restore V-11's memory. |
| `lab-web.sh` | `start`, `stop` and `status` the setup's download: python3's `http.server` as a transient systemd service, `cg-lab-web`, under a dynamic user, bound to an address of S's. It runs under the role `S`, on H3 or in `cg-lab`, and reads its keys under `web`, or under `h3.web` when the file holds none under `web`. |
| `lab-memory.sh` | `--experiment <E2 to E14>`: before the experiment, on H3 (role `H3`) H3's memory, the running machines' and the containers'; in `cg-lab` (role `S`, no `virsh`) `/proc/meminfo`, `free -b` and the containers', and the line says no virtual machine exists. |
| `lab-params.example.json` | H3's one parameter file, S's keys included, with placeholder values. |
| `lab-h3.test.mjs` | The checks of P1.7 (`:870-872`): `bash -n` on each script, and each one run on this host refusing with the mark's reason and making nothing; and `lab-web.sh`'s role and keys. |

Each script is Bash: run it as root, `sudo bash <script> <action> --params <file> ...`. `--help`
prints its usage, and `--dry-run` prints each action and changes nothing, but does not pass the
guard. A refusal by an action's own precondition (a machine that runs, a file that exists) exits
with code 2 and one line, as the guard's does.

## The guard here

`lab-lib.sh`'s `lab_guard` reads the mark `/etc/cg-lab/lab-host.json` with `python3`, which Ubuntu
Server carries, and names every reason it refuses on one line. The role is `H3` for this folder's
scripts but `lab-web.sh` and `lab-memory.sh`, and `S` for `lab-web.sh` and `../server/`'s;
`lab-memory.sh` takes `H3` when the mark names it and `S` when the mark names S alone, as in
`cg-lab`. H3's mark names both (`../README.md`, *The lab mark*). The parameter file, `--params`,
is H3's one file, root's and writable by root alone, and its `computerName` is H3's (in `cg-lab`,
S's own file, for `lab-memory.sh` and `lab-web.sh`). Manuel creates the mark on H3 once H3's
preparation checks are returned (plan `:1081`).

## The parameter file

This folder's scripts read `computerName`, `evidenceRoot` and the `h3` object of H3's parameter
file; [`lab-params.example.json`](lab-params.example.json) gives every key of that file, `s`
included, and `../README.md` says what each one is. `lab-web.sh` reads `web.root`, `.address`,
`.port` and `.name` when the file holds a key under `web`, as S's file in `cg-lab` does
(`../server/lab-params.example.cg-lab.json`), and `h3.web`'s otherwise. The flags choose what a
run does (the action, the machine, the checkpoint's label, the phase, the experiment), never a
fact of the machine. A machine a script acts on is one of the file's, whose disk is
`<poolDir>/<name>/disk.qcow2`: no script acts on another machine of libvirt.

## Evidence

Each run writes `<evidenceRoot>/<experiment>/H3/<UTC stamp>-<script>[-<action>]/` (`lab-web.sh`'s
under `S/`, and `lab-memory.sh`'s in `cg-lab`), mode `0700` (plan *The evidence* `:450-476`), in
an evidence root that is absent, then made mode `0700`, or a folder, not a link, that is root's and
writable by root alone; any other root refuses (2) before the first action (`lab-lib.sh`'s
`lab_evidence_root`; `../README.md`, *The evidence*). It holds `run.log`, with each action, its
UTC time and its exit code; `machine.txt`, with the invocation, the kernel, the OS, the free
memory, the clock's synchronization, the mark and the parameter file's SHA-256;
`parameters.json`, the parameter file; and a `.txt` file for each reading: the domain's XML,
backing chains, checkpoint SHA-256 lists, the network's XML, every firewall rule with its
counters, the web server's log, and the state each action leaves. It comes back to the
development host's `C:\tmp\` on the removable drive (plan `:465-467`), and in `cg-lab` as the tar
stream of `../server/README.md`'s *Moving files*.

`lab-e9-clone.sh offline-read` records names, modes, sizes, times and SHA-256 under
`ProgramData/CyberGuard`, the NTFS security descriptors (with `getfattr`, when installed) and the
presence of what unseals the agent's DPAPI-sealed key offline
(`agent/cg-agent/src/secure_storage.rs:4`). It copies no file's content: the lab's identities stay
in the lab (plan `:335-336`). A file's SHA-256 shows whether the copy and the source hold the same
identity; it does not reveal the file.

## Order of use

1. **The preparation, on the home network.** `lab-network.sh define --dns libvirt`, then
   `apply --phase home`, then `lab-vm-create.sh --role <role>` for each machine. Once each is
   installed and updated, shut it down and `lab-checkpoint.sh take --vm <role> --label installed`.
2. **The campaign, on the hotspot.** With the machines shut down,
   `lab-network.sh define --replace --dns dc`. Once DC runs, `apply --phase hotspot` and
   `time --ntp dc`. Point DC's DNS forwarders at the internet (or its root hints), never at the
   phone: the hotspot's subnet, its gateway included, is dropped for the lab's network (plan
   `:322`).
3. **The setup's download.** Copy the setup's files to `h3.web.root` (files `0644`, the folder
   `0755`), add the name `h3.web.name` to DC's zone, then `lab-web.sh start`. `stop` keeps its log
   of the downloads. In `cg-lab`, `../server/README.md` gives its order.
4. **Before each experiment,** `lab-memory.sh --experiment <Ek>`. Before E3, E5, E6, E8, E9, E13
   and E14, `revert` to the checkpoint the experiment starts from, or `take` a new one. The
   revert's UTC time is in its `run.log`: a copy signal the server raises after it is read with
   `../server/lab-evaluate.sh` over a window that starts there, and recorded, not read as E9's
   (plan `:252-253`).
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
