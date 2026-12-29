# A clean Windows for the gathering

[SPEC-038](../../../../../../docs/specs/SPEC-038-ai-filter-and-message.md) §Operational §1 wants the list's names read on a Windows with no person's account and no other software.
These files make one, read the names there and throw it away. Nothing of this runs in the product.

- `fetch-iso.sh` downloads the medium from the page of Microsoft's evaluation centre and asks that its digest be on Microsoft's page about how to verify it. It stops at any host that is not Microsoft's and fills in no form.
- `make.sh` starts the medium in QEMU, with a TPM 2.0, Secure Boot and **no network**, and takes out what the scripts wrote. Nothing in the medium is changed.
- `Autounattend.xml` answers Setup: English (United States), one local account named `gather`, no product key.
- `at-first-logon.ps1` runs the three scripts of the folder above at the first logon, records which Windows it was, and turns the machine off.
- `watch.mjs` presses the key that the medium asks for, keeps a picture of the screen every minute and waits for the end.

**How.** On a disposable Linux with KVM, as a hosted runner of GitHub, with 40 GB free: `bash fetch-iso.sh windows.iso`, then `bash make.sh windows.iso result`. It takes about 20 minutes, two of them the download.
`result/sources` has the lists, `result/log` the record and `result/screens` the pictures. `make.sh` names the packages it needs.

**Licence.** The medium is Microsoft's Windows 11 Enterprise evaluation, under Microsoft's own terms. The owner accepted them on 2026-12-29 for one use on a disposable machine. Each new use needs the owner's yes.

**To renew.** Run it with the evaluation centre's present medium, put the lists in `../../sources/`, write in `origin.json` what `machine.json` says, and go on with the SPEC's step 4.
