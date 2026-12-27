# E15's peer

The other machine of the isolated host's network (SPEC-037, *Acceptance criteria*, E15, points 1 and
2). It runs on H1's Windows, which carries no lab mark and is no lab machine: it connects to PE's
address alone, answers it alone, changes nothing on H1, and has no guard.

| File | What it does |
|---|---|
| `e15-peer.mjs` | Tries PE's port 47815 four times a second and sends it an echo each second, and writes a line for each change of what it gets, with the time in UTC. It listens on the same port for PE's own probe, and gives PE's script those lines once PE has its network back. It writes down each line of the connection that a WSL distribution of PE's holds open (`wsl <n>`), so that the last one says when it was cut. Node.js alone. |
| `e15-peer.test.mjs` | Its tests, over loopback: `node --test harness/lab/peer/e15-peer.test.mjs`. |

```powershell
node harness\lab\peer\e15-peer.mjs --pe <PE's hotspot address> --listen <H1's hotspot address> --out C:\tmp\s<N>-lab\e15-peer.jsonl --minutes 300
```

Start it before `../endpoint/e15-isolation.ps1 -Step prepare`, which waits for it. It ends after
`--minutes`, on Ctrl+C, or when a file named as its `--out` with `.stop` after it exists. H1's
firewall must admit TCP 47815 from PE's address: that is the session's network script on H1, outside
the kit ([`../README.md`](../README.md), *Two labs*).
