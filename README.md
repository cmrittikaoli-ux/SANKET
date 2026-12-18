# Sanket

SIH prototype for tracing a leaked document back to the person (and the exact viewing session) it came from.

The sender encrypts a PDF once for a group of recipients. A recipient can only open it in our viewer, and only after they sign a decryption record with their own post-quantum key and at least 3 of the 4 ledger nodes have stored it. The viewer then shows the pages with an invisible watermark that is different for every session. If a screenshot or photo of a page turns up somewhere, `trace` pulls the watermark out, finds the matching record on the ledger and writes a report that can be checked offline.

Nothing talks to the internet. No cloud key service, no public blockchain.

## Setup (Windows)

You need Python 3.11 to 3.14 from python.org (tick "Add python.exe to PATH" in the installer) and VS Code with the Python extension.

Double-click `setup_windows.bat`. It creates a `.venv`, installs the packages and builds a demo workspace in `demo/`. This is the only step that needs internet. All packages come as prebuilt wheels, so you don't need a C compiler.

If you'd rather do it by hand:

```
py -3.12 -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python -m sanket setup-demo
```

Then open the folder in VS Code and pick the `.venv` interpreter if it asks.

## Running the demo

### Demo console

Double-click `Sanket Console.bat` (or run `python -m sanket console`). One window plays every party:

- **Ledger network**: start and stop each node, audit every copy, play a rogue admin on one node, rebuild it from its peers, print a checkpoint sheet.
- **Ledger explorer**: every distribution, decryption, viewer event and revocation, with the signed record behind each row.
- **Sender**: encrypt and send a PDF, revoke a recipient. Re-sending keeps the earlier package as `<name>_<time>.sanket`, because leaks from its sessions can only be traced with it.
- **Recipients**: open the real viewer as alice, bob or carol (secure, windowed, or recording allowed).
- **Forensic lab**: drop in a leaked photo or screenshot, trace it, open the report, verify the evidence offline.

In real use these are different people on different machines. The console only simulates them on one laptop for the demo. Nodes started from the console stop when you close it. Nodes started in a terminal keep running, and the console shows them as "running outside this console".

### From a terminal

The Run and Debug panel in VS Code (Ctrl+Shift+D) has every step as a numbered launch config. From a terminal it looks like this:

```
python -m sanket setup-demo                      # CA, 4 ledger nodes, sender, alice/bob/carol, sample PDF
python -m sanket start-nodes                     # leave this terminal running
python -m sanket send --to alice,bob,carol       # encrypt once, log the distribution
python -m sanket open --as alice                 # viewer, passphrase: alice-demo
python -m sanket history                         # what's on the ledger so far
python -m sanket trace --leak demo/leaks/x.jpg   # find whose session a leaked image came from
python -m sanket audit                           # re-check every node's copy of the ledger
```

To close the viewer, use the red "Close document" button. Other ways of closing it are blocked and get logged.

A few more commands:

- `verify-evidence <bundle.json> --ca demo/trust/ca_public.json` re-checks a trace result using only the CA public key.
- `tamper --node n3` edits one node's database the way a rogue admin would. Run `audit` after it.
- `checkpoint` prints a one-page PDF with the current ledger hash, for two officers to sign and file.
- `revoke --subject bob --package demo/outbox/circular.sanket` revokes a recipient.
- `status` shows node health.
- `keygen` and `certify` enrol a new person by hand.
- `allow-viewer` approves a changed viewer build (see "Things to know" below).

The demo passphrases are kept in `demo/workspace.json` so the demo runs smoothly. In real use everyone types their own.

### Getting a leaked copy to test with

The easiest way is to open the viewer, take a photo of the screen with your phone, copy the photo into `demo/leaks/` and run `trace` on it.

Screenshots of the viewer come out black on Windows. If you want to test a screenshot anyway, open with `--demo-recording`, which allows capture and logs that it did.

Without the GUI:

```
python -m sanket simulate-open --as bob     # real logged open, saves watermarked pages as PNG
python scripts/make_test_leaks.py              # turns them into a screenshot, a crop and a fake photo
```

`simulate-open` writes pages to disk, which the real viewer never does, so only use it for testing.

## How it works

Encryption. The document is encrypted once with AES-256-GCM. The key has two halves. One half is wrapped separately for each recipient with ML-KEM-768. The other half is split between the ledger nodes with Shamir secret sharing, 3 of 4 needed.

Opening. The viewer makes a random 64-bit session code. It builds a record containing the SHA3 hash of that code (never the code itself) and the current ledger tip, and the recipient signs it with their ML-DSA-65 key. The leader node proposes a block, and every node re-checks it and signs it. Once 3 signatures are in, the block is final and the nodes hand over their key shares, encrypted to the recipient. If the ledger can't record the opening, the document stays locked.

Keys. Everyone generates their own keys. The offline CA, whose root key is SLH-DSA, only ever sees and signs public keys, so nobody else can sign in a recipient's name.

Viewer. PySide6, full screen. The PDF is decrypted and rendered in memory. On Windows the window is excluded from screen capture, and a keyboard hook blocks PrintScreen, the Windows key (which also stops Win+Shift+S), Alt+Tab and Alt+F4. Each blocked attempt, and every time the window loses focus, goes to the ledger as a signed event. The content is hidden while the window isn't focused.

Watermark. Two faint patterns are added to the rendered page. A coarse one survives resizing, JPEG and photos. A fine one is tiled across the page so a crop still has a full copy. The signal is about 1 to 2 grey levels and mostly in the blue-yellow direction, where the eye is least sensitive. The session code is protected with Reed-Solomon.

Tracing. The leaked image is lined up against the original page (SIFT features and a homography), so zoom, cropping and camera angle don't matter much. The watermark is read from the difference. The decoding runs in a separate process with networking turned off, since the leaked file could be malicious. The report includes the verification checks and the recipient's logged events for that document.

Ledger. Each node has its own keys and its own append-only SQLite database. A node that finds its own data changed refuses to vote. `audit` replays every node's chain from scratch and compares them.

## Requirement to code

| Requirement | Where |
|---|---|
| Watermark created at decryption, per recipient and session | `session.py`, `watermark.py`, `viewer/app.py` |
| Copies look the same | `render.py` (same banner for everyone), `watermark.py` |
| Decryption signed with the recipient's own private key | `identity.py`, `ledger/chain.py` |
| ML-KEM for key exchange, ML-DSA for signatures | `pqc.py` |
| Blockchain/DLT audit log | `ledger/` |
| No single admin can change or delete records | `ledger/chain.py`, `ledger/node.py`, `ledger/audit.py` |
| Extract the watermark from a leak and look it up | `watermark.py`, `forensics.py` |
| Verifiable record of the recipient | `evidence.py` |
| Offline, no cloud KMS, no public chain | the whole thing; nodes talk over localhost or a LAN |

## Tests

```
python tests/test_end_to_end.py        # 23 checks, starts its own nodes on ports 8811-8814
python scripts/robustness_test.py      # watermark survival, writes demo/reports/robustness.md
```

The end-to-end test covers the normal flow and also the things that should fail:
- someone who isn't on the recipient list
- a modified viewer build
- only 2 nodes up
- view limits and revocation
- a node whose database was edited
- an unmarked copy (which must not match anyone)

Watermark results from our run, 5 tries per row, with the leaks simulated in software:

| Leak | Recovered |
|---|---|
| Screenshot at 100% or 62% zoom, PNG | 5/5 |
| Screenshot at 62%, JPEG quality 75 | 5/5 |
| Screenshot at 45%, JPEG quality 60 | 5/5 |
| Resized to 1280 px, JPEG 70 (like a chat app) | 5/5 |
| Greyscale screenshot | 5/5 |
| 25% of the page cropped out | 5/5 |
| 10% of the page cropped out, JPEG 80 | 2/5 |
| Simulated phone photo, mild and harsh | 5/5 each |
| Unmarked page (should give nothing) | 0/5 false matches |

Run it on your own machine, and try real phone photos too. Very small crops are the weak spot. To trade invisibility for robustness, change `amp` in `LAYERS` in `watermark.py`.

## Things to know

- The Windows-only parts (`viewer/winguard.py`: capture exclusion and the keyboard hook) were written on Linux and haven't been run on Windows yet. Try `open --as carol --windowed --no-guard` first, then the full-screen version. If anything gets stuck, Ctrl+Alt+Del still works, and the hook goes away when the program exits.
- The nodes only accept the viewer build the CA approved. If you change `viewer/*.py`, `watermark.py`, `render.py` or `session.py`, run `python -m sanket allow-viewer` and restart the nodes. In this prototype the viewer reports its own hash, so a patched viewer could lie. Doing this properly needs TPM attestation.
- Screen recorders see the viewer as black. For a recording, either film the screen or use `--demo-recording`.
- Nobody can stop a camera pointed at a screen. That's why the watermark has to survive photos.
- Four nodes on one laptop only simulate four independent owners. Node clocks have to be within 5 minutes of each other.
- Not built yet: collusion-resistant (Tardos) codes, encrypted identities with k-of-n auditor unmasking, a text-spacing layer for printouts, TPM-sealed keys, leader rotation, and a GPS time source.

### Nodes on separate laptops

All laptops go on the same Wi-Fi or LAN; no internet is needed.

1. On one laptop, run setup with one IP per node:

   ```
   python -m sanket setup-demo --node-hosts 192.168.1.10,192.168.1.11,192.168.1.12,192.168.1.13
   ```

2. Copy these to each laptop:
   - the code
   - `demo/trust/`
   - `demo/workspace.json`
   - that laptop's own `demo/nodes/nX` folder (not the other nodes' folders)
3. On each laptop, run:

   ```
   python -m sanket node --id nX --host 0.0.0.0
   ```

4. Allow the port through Windows Firewall when it asks.

## Layout

```
sanket/
  pqc.py            ML-KEM, ML-DSA, SLH-DSA, AES-GCM, passphrase key files
  identity.py       keys, offline CA, signed network config, viewer allow-list
  package.py        sender side: encrypt once, wrap keys
  shamir.py         secret sharing
  session.py        recipient side: sign, commit, collect shares, decrypt
  ledger/           chain rules, node server, client, audit
  render.py         PDF to pixels, visible banner
  watermark.py      embed, align, extract
  forensics.py      trace a leak, build the report
  evidence.py       offline evidence checks
  viewer/           the viewer and the Windows guard
scripts/            robustness test, leak simulator
tests/              end-to-end test
```
