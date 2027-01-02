# Responding on a host

This document is for the analyst or the admin who has to act on a computer that CyberGuard watches: cut it off the network, give it its network back, or end a program that runs on it (SPEC-037). It says what each of the three orders does and does not do, how to give one, what the dashboard's words mean, and what to do next. Words in bold are the dashboard's.

Try it before you need it: isolate and release a computer of no importance, with someone sitting at it.

**Never paste into a console a path, a program's name, a host name or any other text that comes from an alert or an event.** Whoever attacked the host may have chosen it. The commands of this document are written whole and need nothing filled in. To end a process you type neither its name nor its number: the dashboard takes both from the event.

## The three orders

| Order | What it does | What it does not do |
|---|---|---|
| **Isolate** | Cuts the host off the network, in and out, for every program but CyberGuard's agent, which keeps its connection to the server. It also turns WSL off, the Linux that runs inside Windows, for every user of the host ([below](#what-turning-wsl-off-costs)). Both last through a restart of the computer, until someone releases it. | It ends no program of Windows: one that encrypts files goes on encrypting those on the host's own disks. It is not a pulled cable: the host still gets its address from the network and, when the agent knows the server by name, programs can still ask the host's DNS servers for names, by which data can leave. It does not cut every virtual machine ([below](#virtual-machines-wsl-and-containers)). |
| **Release** | Gives the host its network back, as it was before, and lets WSL run again if it could before. | It repairs nothing. Programs may have to connect again, and each user starts their Linux, and Docker Desktop, again by hand. |
| **End process** | Ends one process, at once: the one whose start the event recorded. The agent checks its number, the exact time it started and its program's file before it ends it, so it never ends another that took its number. | It does not end the processes that one started, delete its file, or stop it from starting again. When the process runs a Windows service, Windows may start it again. What it had not saved is lost. |

Two orders work well together. When a program is doing harm on the host itself, end it first, then isolate the host. End process works on an isolated host too.

A playbook gives no order. It records the isolation it would do and tells you; you decide.

## Who can order, and the code

An admin or an analyst. A viewer sees neither the hosts nor the orders.

Every submission asks for two things:

- **A reason**, of 1 to 500 characters. Every admin and analyst reads it, and nobody can change or delete it afterwards. Write what you saw and the incident; leave out what you would not want kept about a person.
- **The authenticator's code**, the six digits your own authenticator shows, as when you sign in. A release asks for one too. One code is one submission, on one host or on many, and it is used up even when the order is then refused. For another submission, wait for the authenticator's next code.

| The form says | What to do |
|---|---|
| *The code was not accepted: it is wrong or already used.* | Wait for the next code. If it goes on, check the clock of the phone that holds your authenticator. |
| *Too many codes were refused.* | Five were. Wait 15 minutes after the last one, or ask another analyst to order. The same count holds an admin's codes for creating users and changing roles. |
| *The service did not confirm it, and the order may have been given.* | Do not order again yet. Read the orders, on **Response**: if yours is there, it was given. |

Codes refused that you did not type mean that someone else is using your session. Sign out, tell an admin, and see [product-incident-response.md](../security/product-incident-response.md#a-stolen-operator-account-or-session).

## Which hosts take orders

An agent takes orders only from the server whose command key its endpoint's administrator gave it. Until then it takes none. The agent of a Linux server takes none in any version, and its page says so: that server is cut off at its network, by hand. **Agents** says of each host **Takes orders** or **Takes no orders** and why:

| Why | What to do |
|---|---|
| *Its agent's version cannot take orders, or it has not connected yet.* | Upgrade the agent on the endpoint ([upgrade.md](upgrade.md)), with the server's command key. |
| *It was installed without the server's command key.* | Its administrator gives it the key by running the agent's setup there with `CG_COMMAND_KEY`; the key comes from the installation's change record ([install.md](install.md#record-the-command-key)). |
| *It has another command key than this server's.* | Do not give it a key before you know why. Ask whoever runs the server whether the server was restored or installed anew ([backup-and-restore.md](backup-and-restore.md#after-a-restore)). |
| *Its agent is revoked, and the server refuses it.* | Nothing reaches it from here. An isolated one is released [on the host itself](#release-on-the-host-itself). |
| *16 orders already wait for it.* | Let the host carry them out, or let them expire, within 15 minutes. |
| *It is no longer one of the org's agents.* | Reload the page. |
| *The order could not be recorded, or the server does not know whether it was.* | Read the orders, on **Response**, before you order again. |

Look at this today, not during an incident: a host that takes no orders has to be cut off at its switch, its Wi-Fi or its cable.

## Before you isolate

1. **Is it the right host?** Open the incident; its **Host** section links to the host's page. The name is the one the computer gives itself, so compare the agent's id too.
2. **Who depends on it?** A file server, a domain controller, a DNS server or a gateway stops serving everyone. CyberGuard does not know what a host is for. For a server, speak to its owner first, or end the process alone.
3. **Is it there?** Read **Last heartbeat**. An order waits for its host for 15 minutes and then expires. The form warns you when the host had not been seen in the 2 minutes before the page was read: on a page that has been open for a while, load it again first.
4. **How does it reach the server?** Through a VPN, the isolation will not hold: read [A laptop behind a VPN](#a-laptop-behind-a-vpn).
5. **Does it run virtual machines or WSL?** Some machines are not cut, and WSL is turned off: read [Virtual machines, WSL and containers](#virtual-machines-wsl-and-containers). If the investigation needs what is in the memory of its WSL, take it before you isolate, with the network still open: the isolation loses it.
6. **Who can go to it?** Remote desktop and remote support stop working. If the server were lost, only someone at the computer could release it, with an administrator's account that signs in there with no network: a local one, or one that Windows remembers.

## Isolate a host

1. Open the host's page: from the incident's **Host** section, or from **Agents**.
2. Choose **Isolate**, and read what the form says.
3. Write the reason and the authenticator's code.
4. Choose **Confirm isolation**. The answer says until when the order waits for the host.
5. Stay on the page: it reads itself again every 30 seconds. With the host connected, the order goes to **Done** and the host's state to **Isolated**, usually within a minute. Where WSL was running, the state can read **Partly isolated** first, for up to about 2 minutes, while WSL ends.

**The host is isolated when its state reads Isolated, and not before.** An order that reads **Waiting for the host** or **Sent to the host** has cut nothing that you know of.

Then look once more after 5 minutes: an isolation that also cut the agent from the server is lifted by then, and the state says so.

## Isolate several hosts

1. On **Agents**, select the hosts, or every host of the page with the box of the table's head. The selection is one page's, of up to 50 hosts: for more, repeat it page by page.
2. Choose **Isolate**. The form names the hosts, those that take no orders and those not seen in the 2 minutes before the page was read.
3. One reason and one code are for all of them. Choose **Confirm isolation**.
4. Read the answer host by host. Those that were **Not ordered** come first, each with its reason: they are what is left for you to do.
5. Choose **Follow the orders**, and check that every order ends in **Done**.

Each host has an order of its own. One that fails stops none of the others.

## End a process

1. Find the start of the process: in the incident's **Events** or its timeline, or on **Events**, by a search or a host's timeline. Only a process's start has **End process**.
2. Choose **End process**, and check the image, the PID and the host that the form shows.
3. Write the reason and the code, and choose **Confirm end of process**.
4. Follow the order on the host's page.
5. Look in the host's timeline for the processes it started: their **Parent PID** is this PID. End each one from its own start.

When the dashboard answers that nothing was ordered, the code is used up all the same:

| The form says | What to do |
|---|---|
| *The host's agent was of an earlier version when it sent this event* | This process cannot be ended from here, but those that start once the agent is upgraded can. Isolate the host, or end the process on it. |
| *The event does not give the program's file on a drive or a share* | The same. |
| *The path of the program is too long for an order.* | The same. |
| *The event is not the start of a process.* | Use the event of its start. |
| *The event is no longer kept, or its id is not of one event alone.* | Look for the start again on **Events**. If it is not there, it is no longer kept. If it is, another event was sent with its id, which an honest agent does not do: isolate the host instead, and tell whoever runs the server. |

## Release

1. Before you release, make sure that what you isolated the host for is over. The release gives an attacker who is still there the network back.
2. On the host's page, or on **Agents** for several, choose **Release**. Write the reason and the code, and choose **Confirm release**.
3. The order goes to **Done** and the state to **Not isolated**.

A host marked **Released on the host** or **Isolation undone** keeps that mark until its next order to isolate or to release; the end of a process does not clear it. When you have read it, a release does: the order ends **Already so**.

## What an order's state means

On **Response** and on the host's page.

| State | What it means | What to do |
|---|---|---|
| **Waiting for the host** | The host has not connected since you ordered. | Wait until the time shown. If the host has to be cut off now, do it at its switch or its cable. |
| **Sent to the host** | The host was given the order and has not said how it ended. | Wait a minute. An isolation can take up to 5, while the agent finds out whether it still reaches the server. |
| **Expired** | 15 minutes went by. *It never reached the host*, or *It was sent, and no report came*. | In the first case the host is off or away: order again when it is back. In the second it may have obeyed: read the host's state. A report that comes late takes the place of this state. |
| **Done** | The order was carried out. | For an isolation, check that the host reads **Isolated**. For a process, look for its children, and for a new start of the same program. |
| **Already so** | The host was already isolated, or already free. Nothing changed. | Nothing. |
| **Process not found** | No running process is the one of the event: it has most likely ended. | Look in the timeline for its end, and for a later start of the same program. |
| **Protected process** | Windows needs it to run, or it is CyberGuard's agent. The agent does not end these. | Isolate the host, and go on by hand. |
| **Refused by Windows** | Windows does not let the agent end it, as with an antivirus. | Use that product's own console. If it is not one of yours, isolate the host. |
| **Failed** | The order could not be carried out, and it says why. | Read [the reasons](#why-an-order-failed). |
| **Interrupted** | The agent stopped before it finished. It does not try again. | Read the host's state, and order again if it is needed. |
| **Refused by the agent** | The order did not pass one of the agent's checks, and it says which. | Read [the checks](#why-the-agent-refused-an-order). |

### Why an order failed

| The order says | What to do |
|---|---|
| *The host could not find the server's address, so it was not isolated.* | Nothing changed on the host. Its DNS does not answer, or not with the server's address. Cut it off at its switch or its cable, or order again once its DNS works. |
| *Windows did not take the network filters.* | The host stays as it was: free after an isolation, still isolated after a release. Order once more. If it fails again, the agent's log has Windows' code ([below](#read-the-agents-log)); check on the host that Windows' filtering service, the Base Filtering Engine, runs, with `sc.exe query BFE`. |
| *The isolation cut the host from the server too* | The host is not isolated. Read [A laptop behind a VPN](#a-laptop-behind-a-vpn). |
| *The process was still running 5 seconds after it was ended.* | Look for its end in the timeline. If it does not come, order again; a restart of the computer ends it. |
| *The agent could not record the order on the host, so it did nothing.* | Look at the free space of the host's system disk, then at the agent's log. Order again. |
| *The agent runs from a console there, not as the installed service.* | It is a developer's agent, which only ends processes. |
| *Windows answered with an error, which the agent's log has.* | After a **release**, the host has its network back and its state reads **Not isolated**, but WSL is still off: Windows did not let the agent turn it back on. The agent tries again by itself, at each heartbeat. If a user still cannot start WSL after a few minutes, release once more, then read [WSL is still off after an isolation](#wsl-is-still-off-after-an-isolation). After any other order, order once more; if it fails again, read the agent's log. |

### Why the agent refused an order

| The order says | What to do |
|---|---|
| *It did not accept the order's signature.* | Read [The warning of a false signature](#the-warning-of-a-false-signature) before anything else. |
| *The order was for another agent.* | The server never sends one like that. Treat it as a false signature. |
| *The order had expired by the host's clock, or that clock is wrong.* | Correct the host's clock, and order again. |
| *The agent had already taken a later order.* | Order it again. It can happen once, after the server's database was restored from a backup. |
| *The order's form is not one this agent knows.* | The agent and the server are of versions that do not match. Upgrade the older one. |

## What a host's state means

It is what the agent last said. Read it with **Last heartbeat**: a host that is off, or whose agent was removed, keeps the last state it had.

| State | What it means | What to do |
|---|---|---|
| **Not isolated** | The host has its network. | Nothing. |
| **Isolated** | The host keeps only its connection to CyberGuard, until it is released. | Go on with the investigation. Release it when it is over. |
| **Partly isolated** | Something that isolates it is missing, so part of the traffic may pass: some of the network filters, or WSL is not off. | Just after an isolation, wait 2 minutes and a heartbeat: WSL may still be ending. If it goes on, isolate it again, which puts back all that is missing, or release it. If it still goes on, read [A host that stays Partly isolated](#a-host-that-stays-partly-isolated). |
| **Released on the host** | An administrator of that computer lifted the isolation there. The host is not isolated. | Ask who did it. If none of yours did, take it that the attacker is an administrator of that computer, who can lift the next isolation too: cut it off at its switch or its cable. |
| **Isolation undone** | The agent lifted the isolation, since no answer of the server reached it in the first 5 minutes. The host is not isolated. | Read [A laptop behind a VPN](#a-laptop-behind-a-vpn). |
| **Isolation unknown** | The agent could not read the host's network filters. | Wait for the next heartbeat. If it goes on, check on the host that `sc.exe query BFE` says it runs. |

What the dashboard shows comes from the agent through the server's ingest service. Someone who controls that service could show a host as isolated that is not. When you have a reason to doubt, check at the host: a browser there must open nothing. Check a host marked **Copy suspected** in the same way: two computers may be answering for one agent, and either may have taken the order ([agent-identity.md](agent-identity.md#a-copied-identity)).

## A laptop behind a VPN

A laptop outside the office often reaches the server through a VPN. The VPN is another program, so the isolation cuts it too, and with it the agent's own way to the server. The agent waits 5 minutes for an answer. If none comes it lifts the isolation, so that the laptop is not left cut off with nobody to release it: the host reads **Isolation undone**, and the order **Failed**, or **Done** if the server had already recorded that.

So the laptop was cut off for 5 minutes and is not any more. Isolating it again gives the same. Instead:

1. End the process that does the harm.
2. Ask whoever runs the VPN to block that device or its user there: it leaves your network, though not the internet.
3. Ask the person to turn the laptop off, or to turn off its Wi-Fi and pull its cable.
4. Isolate it when it is back on a network that reaches the server without the VPN.

Someone between the laptop and the server who blocks the agent for those 5 minutes undoes an isolation in the same way. An **Isolation undone** on a host with no VPN deserves a look at its network.

Once the server has answered under the isolation, the agent never lifts it by itself, however long the server is silent afterwards.

## A computer on Wi-Fi that restarts while isolated

An isolated computer on Wi-Fi that restarts can drop off the Wi-Fi for short spells. This was tested on one Windows 11 Home computer on a phone's hotspot. Windows found no internet through the network, and the connection was reset without anyone asking: first for 7 seconds, about half a minute after connecting; then for 69 seconds, about a minute after connecting again. The pair came back about six and a half minutes later.

- **What you see.** **Last heartbeat** stops for up to about a minute and a half and then goes on. The host stays **Isolated**.
- **The cut does not open.** The isolation stays in place while the Wi-Fi is down and when it returns. In the first of the two restarts another machine kept trying, and got no answer.
- **Orders arrive.** An order waits 15 minutes for its host, far longer than one of these spells, so a release or an end of process reaches it when it is back.

Do not release the host because of these spells. A silence of 15 minutes or more is something else: look at the computer.

## Virtual machines, WSL and containers

What runs inside an isolated host loses the network too: Hyper-V's machines behind the host's own network, and containers. One that starts during the isolation is cut as well. WSL is turned off whole, whatever its network is, and nobody can start it until the release: Windows answers that a policy of the administrator's forbids it.

These are **not** cut:

- **A virtual machine bridged to the network,** which has an address of its own there. It is another host. Isolate it as one, if it has an agent, or turn it off.
- **A virtual machine whose hardware address an administrator set by hand,** outside the range Hyper-V gives (`00-15-5D`), in three cases: the host is a Hyper-V machine itself, or has its own network on a Hyper-V virtual switch with an address of that range; the host reaches CyberGuard's server through the same virtual adapter as the machine; or the administrator also changed the address of the host's adapter toward it. In any other it is cut.
- **The virtual machines of products other than Hyper-V.** A VirtualBox machine bridged to the network was tested, and is not cut. Nobody has tested the rest yet: count them as not cut, and turn them off.
- **WSL's own containers,** the ones that WSL 3 runs with `wslc`. An isolation does not turn them off, and nobody has tested whether it cuts them: count them as not cut. If the host may run them, cut it at its switch, its Wi-Fi or its cable too.

In the seconds of a start of Windows before its filtering runs, a machine behind the host could still send something.

To know what a host runs, ask its administrator, or look at the host.

A host that is itself a virtual machine is isolated as any other. The computer that runs it is not touched. Two things differ in one that runs on Hyper-V: a virtual machine of its own that shares the network card it reaches the server through is not cut, and if that host comes to reach the server through another card while it is isolated, its agent may lose the server, and the host needs a [release on the host itself](#release-on-the-host-itself).

### What turning WSL off costs

The agent does it with Microsoft's own policy, *Allow WSL* ([WSL's settings](https://learn.microsoft.com/en-us/windows/wsl/intune)), once the network is cut. It keeps the value that was there, and gives it back when the isolation ends.

- **Every Linux that any user of the host was running ends at once,** with what it had not saved to a file. The files stay.
- **Docker Desktop and its containers stop,** when it runs on WSL.
- **What an attacker had in that Linux's memory is lost.** Its disk stays, for whoever investigates.
- **After the release nothing starts by itself.** Each user starts their Linux, and Docker Desktop, again. The computer needs no restart.

### A host that stays Partly isolated

Isolate it again: that puts back whatever is missing. When it still reads **Partly isolated** 2 minutes and a heartbeat later, [read the agent's log](#read-the-agents-log). Look at its lines about WSL since you last isolated the host, leaving out those that a line `WSL is off` follows. The first row of this table whose line is among them applies:

| The line | What to do |
|---|---|
| `WSL is left alone: the server is on this host or on a machine behind it, or Windows does not say` | WSL may be where the server runs, so the agent does not turn it off. No supported installation is so. If yours is not either, isolate it again. If the line comes again, something on that host may be passing the agent's connection along: look at its DNS, and cut it off at its switch, its Wi-Fi or its cable. |
| `WSL could not be turned off: the host is isolated by its filters alone`, or `whether WSL is off could not be read` | `step` and `code` say what Windows refused. Isolate it again once that is put right. Until then WSL may run, and with mirrored networking it keeps its network. |
| `WSL is turned off, and a machine of its still runs` | Restart the computer: the isolation and WSL's being off both outlive the restart. On a computer that runs other virtual machines, the agent may be unable to tell one of them from WSL's, and the state stays **Partly isolated** while that machine runs. |
| `WSL is allowed on a host that is isolated` | Someone on the host allowed WSL again, or a management tool of your organization writes the policy *Allow WSL* and allows it each time. The agent does not fight it by itself. Take this host out of that policy and isolate it again, or cut it off at its switch, its Wi-Fi or its cable. |
| None of these | Some of the network filters are missing. Someone removed them, the agent's service no longer starts with Windows, or the agent was installed again on a host that was still isolated and had been restarted in between. |

An agent upgraded from a version that did not turn WSL off, on a host that was isolated then, reads **Partly isolated** too: isolate it again.

### WSL is still off after an isolation

The isolation gives WSL back when it ends, however it ends. Two things look like a failure and are not: a Linux does not start by itself, and WSL stays off where it was off before the isolation. When a user is told that a policy forbids WSL some minutes after the end:

- **The agent is on the host.** It tries again at each heartbeat. Release the host once more, from the dashboard or [on the host itself](#release-on-the-host-itself). If that does not do it, use the commands below.
- **The agent is gone,** removed with `msiexec` for instance. Restart the computer first, which gives it its network back. Nothing gives WSL back by itself: use the commands below, or install the agent again and release the host or uninstall it with its setup.
- **An upgrade of the agent failed and left an earlier version,** on a host isolated during that upgrade. The earlier version does not know that WSL was turned off: use the commands below once the host is released.

Never use them on a host that has to stay isolated. Open PowerShell with **Run as administrator**, and look first. These two lines change nothing; the first shows what the isolation recorded, the second the policy as it is now:

<!-- response: wsl-look -->

```powershell
reg.exe query 'HKLM\SOFTWARE\CyberGuard\Agent\Isolation' /reg:64
reg.exe query 'HKLM\SOFTWARE\Policies\WSL' /v AllowWSL /reg:64
```

`0x0` as the value of `AllowWSL` is WSL turned off. `reg.exe` says that it cannot find a key or a value that does not exist.

| What they show | What to run |
|---|---|
| There is a record, and your organization turns WSL off by a policy | **The record alone.** |
| There is a record, and its own `AllowWSL` is `0x0`: WSL was off before the isolation | **The record alone.** |
| There is any other record | **WSL and the record.** |
| There is no record, and the policy is `0x0` | It is most likely your organization's: ask, and leave it. Only if nobody turned WSL off, run **WSL with no record.** |
| There is no record, and the policy is not `0x0` | Nothing. The isolation is not what keeps WSL from starting. |

**WSL and the record.** It allows WSL and removes the record. It changes nothing where there is no record, and leaves a policy that is not `0`, or that was `0` before the isolation, as it is:

<!-- response: wsl-give-back -->

```powershell
& {
    $ErrorActionPreference = 'Stop'
    $record = 'HKLM:\SOFTWARE\CyberGuard\Agent\Isolation'
    $policy = 'HKLM:\SOFTWARE\Policies\WSL'
    if (-not (Test-Path $record)) { return 'There is no record. Nothing was changed.' }
    $before = (Get-Item $record).GetValue('AllowWSL')
    $now = if (Test-Path $policy) { (Get-Item $policy).GetValue('AllowWSL') }
    if ($now -isnot [int] -or $now -ne 0) {
        'The policy does not turn WSL off. It was left as it is.'
    } elseif ($before -is [int] -and $before -eq 0) {
        'WSL was off before the isolation. The policy was left as it is.'
    } else {
        Remove-ItemProperty $policy -Name AllowWSL
        'WSL is allowed again.'
    }
    Remove-Item $record
    'The record was removed.'
}
```

**The record alone:**

<!-- response: wsl-record -->

```powershell
reg.exe delete 'HKLM\SOFTWARE\CyberGuard\Agent\Isolation' /f /reg:64
```

**WSL with no record:**

<!-- response: wsl-policy -->

```powershell
reg.exe delete 'HKLM\SOFTWARE\Policies\WSL' /v AllowWSL /f /reg:64
```

WSL starts again at once, with no restart. Do not leave the record behind: an agent installed later would take a `0` that someone else wrote for its own, and undo it.

## The warning of a false signature

*An order with a false signature reached this host.* The host's page shows it, with the time of the last one. The agent did nothing: it obeys only orders signed with the key its administrator gave it. The warning stays on the page.

There is one harmless cause: the host's command key was changed or removed in the 15 minutes that an order waited for it. Otherwise someone is trying to give orders as your server, from the network or from the server itself.

1. Ask who gave that host a command key, and when. If it was at the time of the warning, this is the cause: give the order again.
2. Otherwise tell whoever runs the server, at once, and keep the evidence before anyone changes the host or the server ([product-incident-response.md](../security/product-incident-response.md#preserving-evidence)).
3. On the host, [read the agent's log](#read-the-agents-log): each forged order is a line of its own, `an order the pinned key did not sign was refused`, with its time. The server cannot hide those lines.
4. On the server, in the bundle's directory, as root, read which agents reported one:

   ```sh
   docker compose logs --no-color ingest | grep -F 'command_signature_refused'
   ```

5. Compare the server's command key with the one recorded at installation: the `sha256:` line of `docker compose exec -T api node dist/cli/command-key.js`, as [install.md](install.md#record-the-command-key) gives it.
6. Go on with [product-incident-response.md](../security/product-incident-response.md#a-compromised-ingest-process-or-a-leaked-ca-key).

Until it is cleared up, do not trust what the dashboard says of a host's state: check at the host. An order of yours can read **Refused by the agent** although the host obeyed it, when the forged one copied its id. The lack of a warning proves nothing either: an ingest service in the wrong hands can hide it, and the agent's log cannot be hidden from there.

## Release on the host itself

For a host that no order reaches: the server is gone, the agent is revoked, stopped or has no key. It needs an administrator at the computer, and neither the server nor the agent's service.

1. Sign in at the computer itself, with an administrator's account: a remote session does not reach it.
2. Open PowerShell with **Run as administrator**.
3. Run:

   ```powershell
   & "$env:ProgramFiles\CyberGuard\Agent\cg-agent.exe" --release-isolation
   $LASTEXITCODE
   ```

| Code | What it means | What to do |
|---|---|---|
| 0 | `no filter of an isolation is left on this host`. It is also the answer when there was none. | The network is back, and so is WSL where it was on before. When the agent next reaches the server, the dashboard shows **Released on the host**. If a second line says `WSL stays off, by a policy that no record of an isolation explains`, WSL is off, and the agent left that policy as it is: it is most likely your organization's. If nobody turned WSL off, read [WSL is still off after an isolation](#wsl-is-still-off-after-an-isolation). |
| 9 | PowerShell does not run as administrator. Nothing was removed. | Open it with **Run as administrator**, and run it again. |
| 16, after `the isolation could not be lifted` | Windows refused, and the host stays isolated. The message gives the step and Windows' code. | Run it again. Then check Windows' filtering service with `sc.exe query BFE`. Then restart the computer and run it once more. |
| 16, after `the host has its network back, and WSL is still off` | The host is not isolated any more. Windows refused to turn WSL back on; the message gives the step and Windows' code. | Run it again. If it goes on, read [WSL is still off after an isolation](#wsl-is-still-off-after-an-isolation). |

If the host stays isolated and code 16 goes on, uninstalling the agent does not help: its setup asks Windows the same, and stops with code 50. The last resort is to disable the agent's service and restart the computer, as [install.md](install.md#release-an-isolated-endpoint-on-the-host) says, with what to do afterwards.

A release on the host is no order: **Response** does not list it, and no code or reason is asked. The host's state and the agent's log are what tell of it.

## An isolated host whose agent was removed

- **Uninstalled with its setup.** The network is back, and WSL can start: the setup ends the isolation first, and when Windows refuses it stops with code 50 and leaves the agent installed ([install.md](install.md#the-uninstallations-result)). It is not when the agent's program was missing or had been replaced, since the setup then cannot tell that the agent is its own ([install.md](install.md#an-endpoint-that-is-isolated)): it is then as if it had been removed in another way (below).
- **An uninstallation that stopped half-way.** The agent may still be there and the isolation gone. If its heartbeats go on, the host reads **Released on the host**: isolate it again. If they do not, it goes on reading **Isolated** and may not be: cut it off at its switch or its cable, and see what the setup ended with ([install.md](install.md#the-uninstallations-result)).
- **Removed in another way,** with `msiexec` for instance. The host stays cut off until Windows starts again. Restart the computer. **WSL stays off after the restart too,** for every user, until you [give it back by hand](#wsl-is-still-off-after-an-isolation).
- **Installed again before a restart.** The new agent finds what was left, and the host reads **Partly isolated** or **Isolated**. Release it, on the host itself if the new agent was given no key.

An upgrade of the agent keeps the isolation.

The dashboard goes on showing the last state of an agent that is gone, **Isolated** perhaps. An admin revokes it, with that as the reason ([agent-identity.md](agent-identity.md#revoking-an-agent)).

## An isolated host whose server is gone

The host stays isolated, also through restarts, for as long as it takes.

- **The server is down for a while.** Do nothing. The agent finds it again, at a new address too when it knows the server by name, and the release then works from the dashboard.
- **The server was restored from a backup.** The host's state comes from its agent, whatever the backup held. An order may be refused once as already taken: give it again ([backup-and-restore.md](backup-and-restore.md#after-a-restore)).
- **The server will not come back,** or was installed anew. The old agent does not know the new server. [Release on the host itself](#release-on-the-host-itself), or uninstall the agent, on each computer.

Before you take a server out of service, release every host. **Agents** shows which are isolated.

## Read the agent's log

On the host, in a PowerShell opened with **Run as administrator**. It prints what the agent did with orders and isolations, and changes nothing:

```powershell
Get-ChildItem "$env:ProgramData\CyberGuard\agent\logs\agent*.jsonl" | Select-String -SimpleMatch -Pattern 'an order', 'isolation', 'isolated', 'of a kill', 'response channel', 'WSL' | ForEach-Object Line
```

Each line has its time, the order's id, what was ordered and how it ended. When Windows refused something, `step` and `code` say what and why. No line names a process, a path or a person.

## What is recorded, and where

| Record | Where | What it holds | Who reads it |
|---|---|---|---|
| The order | **Response**, and the host's page; Postgres, `ingest.response_orders` | The host, what was ordered, the reason, who ordered it, the times and how it ended; for a process, its number and its program's path | An admin or an analyst |
| The act of ordering | **Audit**: `response.isolate`, `response.release` and `response.kill`, with the outcome `ok`, or `denied` for a refused code | Who, when and from which address; for an order that was made, on which host and the order's id, and for a process its event's id. A refused code made none, so its row names no host. No reason, no path | An admin |
| The host's state | The host's page; the agent's row in Postgres | The last one alone, with no history | An admin or an analyst |
| What the agent did | The agent's log on the host | Each order it took or refused, by its id, and each change of the isolation | An administrator of the host |

The database lets nobody who uses CyberGuard change or delete an order, its reason or its first outcome, and nothing deletes them after a time ([data-protection.md](data-protection.md#postgres)).
