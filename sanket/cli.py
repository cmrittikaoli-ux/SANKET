"""Command line interface.  Run  python -m sanket --help"""
from __future__ import annotations

import argparse
import getpass
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

from .util import SanketError, iso, now, read_json, write_json


def _ws(args):
    from .workspace import load_workspace
    return load_workspace(args.ws)


def _trust(args):
    from .identity import load_network
    root = Path(args.ws)
    ca_public = read_json(root / "trust" / "ca_public.json")
    return ca_public, load_network(root / "trust" / "network.json", ca_public)


def _pass(args, stored: str | None, prompt: str) -> str:
    if getattr(args, "passphrase", None):
        return args.passphrase
    if stored and not getattr(args, "ask", False):
        return stored
    return getpass.getpass(prompt)


# ---------------------------------------------------------------- setup and nodes
def cmd_setup_demo(args):
    from .workspace import create_demo
    hosts = [h.strip() for h in args.node_hosts.split(",")] if args.node_hosts else None
    create_demo(args.ws, n_nodes=args.nodes, quorum=args.quorum, base_port=args.base_port, host=args.host,
                node_hosts=hosts)
    print(f"\nWorkspace ready in {Path(args.ws).resolve()}\n"
          "Next:\n  1) python -m sanket start-nodes          (keep this window open)\n"
          "  2) python -m sanket send --to alice,bob,carol\n"
          "  3) python -m sanket open --as alice")


def cmd_node(args):
    from .ledger.node import serve
    if os.environ.get("SANKET_EXIT_WITH_PARENT"):
        threading.Thread(target=_exit_when_parent_gone, daemon=True).start()
    ws = _ws(args)
    info = ws["nodes"][args.id]
    root = Path(args.ws)
    serve(root / info["dir"], info["passphrase"], root / "trust" / "network.json",
          root / "trust" / "ca_public.json", host=args.host)


def _exit_when_parent_gone():
    """Started by the demo console: stdin is a pipe from it, and closes when the console exits for any reason."""
    try:
        while sys.stdin and sys.stdin.buffer.read(1024):
            pass
    except (OSError, ValueError):
        pass
    os._exit(0)


def cmd_start_nodes(args):
    ws = _ws(args)
    ids = args.only.split(",") if args.only else list(ws["nodes"])
    procs = []
    for nid in ids:
        cmd = [sys.executable, "-u", "-m", "sanket", "--ws", str(Path(args.ws).resolve()), "node", "--id", nid]
        if args.host:
            cmd += ["--host", args.host]
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                             cwd=str(Path(__file__).resolve().parent.parent))
        procs.append(p)
        threading.Thread(target=_pump, args=(p,), daemon=True).start()
    print(f"Started ledger nodes {', '.join(ids)}. Press Ctrl+C to stop them.", flush=True)

    def _term(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, _term)
    try:
        while any(p.poll() is None for p in procs):
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            if p.poll() is None:
                p.terminate()
        print("Nodes stopped.")


def _pump(p):
    for line in p.stdout:
        print(line, end="", flush=True)


def cmd_status(args):
    from .ledger.client import LedgerClient
    _, network = _trust(args)
    for nid, s in LedgerClient(network).status_all().items():
        if "error" in s:
            print(f"  {nid}: DOWN ({s['error']})")
        else:
            role = "leader" if s["leader"] else "follower"
            print(f"  {nid}: {role:8s} height={s['height']:<4} tip={s['tip_hash'][:16]}  self-check={s['self_check']}")


# ---------------------------------------------------------------- sender
def cmd_send(args):
    from .identity import load_identity
    from .package import build_package
    from .session import distribute
    ws = _ws(args)
    root = Path(args.ws)
    ca_public, network = _trust(args)
    sender = load_identity(root / ws["sender"]["dir"], _pass(args, ws["sender"]["passphrase"], "Sender passphrase: "))
    doc = Path(args.doc or root / "docs" / "circular.pdf")
    certs = []
    for name in args.to.split(","):
        p = Path(args.cert_dir or root / "pendrives") / name.strip() / "cert.json"
        if not p.exists():
            raise SanketError(f"no certificate for {name} at {p}")
        certs.append(read_json(p))
    pkg = build_package(sender, network, doc.read_bytes(), doc.name, certs, args.max_opens, args.days)
    print(f"Encrypted {doc.name} once (AES-256-GCM); key wrapped for {len(certs)} recipients (ML-KEM-768); "
          f"second key half split {network['quorum']}-of-{len(network['nodes'])} across ledger nodes.")
    res = distribute(pkg, sender, network)
    out = Path(args.out or root / "outbox" / (doc.stem + ".sanket"))
    write_json(out, pkg)
    print(f"Distribution recorded in ledger block {res['block']['height']} ({res['votes']} node signatures).")
    print(f"Package: {out}\nDocument id: {pkg['header']['doc_id']}")


def cmd_revoke(args):
    from .identity import load_identity
    from .session import revoke
    ws = _ws(args)
    root = Path(args.ws)
    _, network = _trust(args)
    doc_id = args.doc_id or read_json(args.package)["header"]["doc_id"]
    sender = load_identity(root / ws["sender"]["dir"], _pass(args, ws["sender"]["passphrase"], "Sender passphrase: "))
    res = revoke(doc_id, args.subject, sender, network, args.reason or "")
    print(f"Access for {args.subject} revoked in block {res['block']['height']}.")


# ---------------------------------------------------------------- recipient
def cmd_open(args):
    from .viewer.app import run_viewer
    ws = _ws(args)
    root = Path(args.ws)
    pendrive = Path(args.pendrive) if args.pendrive else root / ws["recipients"][args.as_]["dir"]
    package = Path(args.package or root / "outbox" / "circular.sanket")
    sys.exit(run_viewer(package, pendrive, root / "trust", passphrase=args.passphrase,
                        kiosk=not args.windowed, guard=not args.no_guard, demo_recording=args.demo_recording))


def cmd_simulate_open(args):
    """TEST HARNESS ONLY: performs a real logged open and writes the watermarked pages to disk.
    The real viewer never writes plaintext or pages to disk."""
    import cv2
    from . import render, watermark
    from .identity import load_identity
    from .session import log_event, open_document
    ws = _ws(args)
    root = Path(args.ws)
    ca_public, network = _trust(args)
    info = ws["recipients"][args.as_]
    ident = load_identity(root / info["dir"], _pass(args, info["passphrase"], "Passphrase: "))
    pkg = read_json(args.package or root / "outbox" / "circular.sanket")
    s = open_document(pkg, ident, network, ca_public, progress=lambda m: print("  " + m))
    out = Path(args.out or root / "leaks" / f"{args.as_}_{s.session_id[:8]}")
    out.mkdir(parents=True, exist_ok=True)
    for i, base in enumerate(render.base_pages(s.plaintext)):
        img = watermark.embed(base, s.doc_id, i, s.tag)
        cv2.imwrite(str(out / f"page{i + 1}.png"), cv2.cvtColor(img, cv2.COLOR_RGB2BGR))
    for ev in args.event or []:
        log_event(s, ev, "simulated")
    print(f"Session {s.session_id} committed in block {s.block_height} with {s.votes} node signatures.")
    print(f"TEST HARNESS: watermarked pages written to {out}")


# ---------------------------------------------------------------- forensics and audit
def cmd_trace(args):
    from .forensics import investigate
    root = Path(args.ws)
    rep = investigate(args.leak, args.package or root / "outbox" / "circular.sanket",
                      args.original or root / "docs" / "circular.pdf", root / "trust", args.out or root / "reports")
    print()
    if rep["result"] == "match":
        print(f"MATCH: this copy came from {rep['recipient']}'s session {rep['session_id'][:16]}... "
              f"(opened {iso(rep['opened_at'])}, block {rep['block_height']})")
        for c in rep["checks"]:
            print(f"  [{'PASS' if c['ok'] else 'FAIL'}] {c['check']}")
        print(f"  Confidence: bit reliability {rep['confidence']['mean_bit_reliability_z']} sd; "
              f"false-match bound {rep['confidence']['chance_match_bound']}")
        print(f"  Risk score for {rep['recipient']}: {rep['history']['risk_score']} "
              f"({len(rep['history']['events'])} signed viewer events)")
    else:
        print(f"NO MATCH: {rep.get('message')}")
    print(f"Report: {rep['report_html']}")


def cmd_verify_evidence(args):
    from .evidence import load_and_verify
    checks = load_and_verify(args.bundle, args.ca)
    for name, ok, detail in checks:
        print(f"[{'PASS' if ok else 'FAIL'}] {name}\n        {detail}")
    sys.exit(0 if all(ok for _, ok, _ in checks) else 1)


def cmd_audit(args):
    from .ledger.audit import audit
    ca_public, network = _trust(args)
    rep = audit(network, ca_public)
    for nid, n in rep["nodes"].items():
        if not n.get("reachable"):
            print(f"  {nid}: unreachable")
            continue
        state = "VERIFIED" if n.get("verified") else "FAILED VERIFICATION"
        extra = ""
        if "diverges_at" in n:
            extra += f", differs from majority at block {n['diverges_at']}"
        if "behind_by" in n:
            extra += f", behind by {n['behind_by']} blocks"
        if n.get("error"):
            extra += f"\n        reason: {n['error']}"
        print(f"  {nid}: {state} (height {n.get('height')}){extra}")
    if rep["consensus"]:
        c = rep["consensus"]
        warn = "" if len(c["agreeing_nodes"]) >= network["quorum"] else "  (WARNING: fewer verified copies than the quorum)"
        print(f"\nLongest verified chain: block {c['height']} {c['tip_hash'][:24]}... held by "
              f"{', '.join(c['agreeing_nodes'])}{warn}")
    print("\nRESULT: " + ("all copies verified and consistent" if rep["ok"] else "PROBLEMS FOUND:\n  - " + "\n  - ".join(rep["problems"])))


def cmd_history(args):
    from .ledger.chain import replay
    from .ledger.client import LedgerClient
    ca_public, network = _trust(args)
    c = LedgerClient(network)
    nid = args.node or network["nodes"][0]["id"]
    state = replay(network, ca_public, c.chain(nid, 0))
    for b in state.blocks[1:]:
        for e in b["block"]["entries"]:
            r = e["record"]
            who = e["cert"]["body"]["subject"]
            what = {"distribute": lambda: f"distributed {r['header']['filename']} to "
                                          f"{', '.join(x['subject'] for x in r['header']['recipients'])}",
                    "open": lambda: f"opened (session {r['session_id'][:8]}, fingerprint {r['tag_commitment'][:12]}...)",
                    "event": lambda: f"viewer event: {r['event']} {r.get('detail', '')}",
                    "revoke": lambda: f"revoked access for {r['subject']}"}[r["type"]]()
            print(f"  #{b['block']['height']:<4} {iso(b['block']['proposed_at'])}  {who:8s} {what}  "
                  f"[{len(b['qc']['votes'])} node sigs]")


def cmd_tamper(args):
    """Plays a rogue administrator with full access to ONE node's database."""
    import sqlite3
    from .ledger.chain import block_hash
    ws = _ws(args)
    db = Path(args.ws) / ws["nodes"][args.node]["dir"] / "ledger.sqlite"
    con = sqlite3.connect(str(db))
    con.execute("DROP TRIGGER IF EXISTS blocks_no_update")
    con.execute("DROP TRIGGER IF EXISTS blocks_no_delete")
    rows = con.execute("SELECT height, body FROM blocks ORDER BY height DESC").fetchall()
    target = next(((h, json.loads(b)) for h, b in rows if json.loads(b)["entries"] and
                   json.loads(b)["entries"][0]["record"]["type"] == "open"), None)
    if target is None:
        raise SanketError("no decryption record to tamper with yet")
    h, block = target
    if args.mode == "delete":
        con.execute("DELETE FROM blocks WHERE height >= ?", (h,))
        print(f"Rogue admin on {args.node}: deleted blocks from {h} onwards (removing a decryption record).")
    else:
        from .ledger.chain import merkle_root
        from .util import obj_hash
        rec = block["entries"][0]["record"]
        rec["time"] = rec["time"] - 86400 * 3        # pretend it happened three days earlier
        block["merkle_root"] = merkle_root([obj_hash(e) for e in block["entries"]])   # cover tracks...
        new_hash = block_hash(block)                  # ...and fix the stored hash too
        con.execute("UPDATE blocks SET body=?, hash=? WHERE height=?", (json.dumps(block, sort_keys=True), new_hash, h))
        print(f"Rogue admin on {args.node}: rewrote block {h} (moved a decryption 3 days back), "
              "recomputed its Merkle root and hash, and disabled the append-only triggers.")
    con.commit()
    con.close()
    print("Now run:  python -m sanket audit")


def cmd_checkpoint(args):
    import pymupdf
    from .ledger.audit import audit
    from .ledger.client import LedgerClient
    ca_public, network = _trust(args)
    rep = audit(network, ca_public)
    if not rep["consensus"]:
        raise SanketError("no verified chain to checkpoint")
    c = rep["consensus"]
    nid = c["agreeing_nodes"][0]
    tip = LedgerClient(network).chain(nid, c["height"])[0]
    out = Path(args.out or Path(args.ws) / "reports" / f"checkpoint_block{c['height']}.pdf")
    doc = pymupdf.open()
    page = doc.new_page(width=595, height=842)
    y = 70
    lines = [("Ledger checkpoint", 20, "hebo"), (f"Network {network['network_id']}  -  printed {iso(now())}", 10, "helv"),
             ("", 10, "helv"), (f"Block height: {c['height']}", 12, "helv"), ("Block hash (SHA3-256):", 12, "helv"),
             (c["tip_hash"], 10, "cour"), ("", 10, "helv"),
             (f"Approved by: {', '.join(v['node'] for v in tip['qc'].get('votes', []))}", 11, "helv"),
             (f"Verified identical on: {', '.join(c['agreeing_nodes'])}", 11, "helv"), ("", 10, "helv"),
             ("Keep this sheet in a sealed file. Any later rewrite of history before this block", 10, "helv"),
             ("will no longer match the hash printed above.", 10, "helv"), ("", 10, "helv"), ("", 10, "helv"),
             ("Officer 1: ____________________________   Date: ____________", 11, "helv"), ("", 10, "helv"),
             ("Officer 2: ____________________________   Date: ____________", 11, "helv")]
    for text, size, font in lines:
        if text:
            page.insert_text((60, y), text, fontsize=size, fontname=font)
        y += size + 12
    doc.save(str(out))
    doc.close()
    print(f"Checkpoint sheet for block {c['height']}: {out}")


# ---------------------------------------------------------------- enrolment (real deployments)
def cmd_keygen(args):
    from .identity import create_identity
    pw = args.passphrase or getpass.getpass("Choose a passphrase: ")
    pub = create_identity(args.dir, args.name, args.role, pw)
    print(f"Keys generated locally in {args.dir}. Give ONLY {Path(args.dir) / 'public.json'} to the CA.")
    print(f"ML-DSA public key starts {pub['sig_pub'][:24]}...")


def cmd_certify(args):
    from .identity import ca_certify
    ws = _ws(args)
    cert = ca_certify(Path(args.ws) / "ca", _pass(args, ws["ca_passphrase"], "CA passphrase: "), read_json(args.public))
    out = Path(args.out or Path(args.public).with_name("cert.json"))
    write_json(out, cert)
    print(f"Certificate for {cert['body']['subject']} ({cert['body']['role']}) written to {out}")


def cmd_console(args):
    from .console import run_console
    sys.exit(run_console(args.ws))


def cmd_allow_viewer(args):
    from .workspace import refresh_viewer_allowlist
    fp = refresh_viewer_allowlist(args.ws)
    print(f"Approved viewer build {fp[:16]}... Restart the nodes to load the new allow-list.")


# ---------------------------------------------------------------- parser
def build_parser():
    p = argparse.ArgumentParser(prog="sanket", description="SIH leak-tracing prototype (offline, post-quantum)")
    p.add_argument("--ws", default="demo", help="workspace folder (default: demo)")
    sub = p.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--ws", default=argparse.SUPPRESS, help="workspace folder (default: demo)")
    _add = sub.add_parser
    sub.add_parser = lambda *a, **k: _add(*a, parents=[common], **k)   # --ws works before or after the command

    s = sub.add_parser("setup-demo", help="create CA, ledger nodes, sender, recipients and a sample PDF")
    s.add_argument("--nodes", type=int, default=4)
    s.add_argument("--quorum", type=int, default=3)
    s.add_argument("--base-port", type=int, default=8701)
    s.add_argument("--host", default="127.0.0.1", help="address all nodes listen on (single machine)")
    s.add_argument("--node-hosts", help="one LAN IP per node, e.g. 192.168.1.10,192.168.1.11,... (several laptops)")
    s.set_defaults(fn=cmd_setup_demo)

    s = sub.add_parser("node", help="run one ledger node")
    s.add_argument("--id", required=True)
    s.add_argument("--host", default=None, help="bind address (e.g. 0.0.0.0 for LAN)")
    s.set_defaults(fn=cmd_node)

    s = sub.add_parser("start-nodes", help="run all (or some) ledger nodes from this workspace")
    s.add_argument("--only", help="comma-separated node ids, e.g. n1,n2")
    s.add_argument("--host", default=None)
    s.set_defaults(fn=cmd_start_nodes)

    sub.add_parser("status", help="show ledger node status").set_defaults(fn=cmd_status)

    s = sub.add_parser("send", help="encrypt a document for recipients and record the distribution")
    s.add_argument("--doc")
    s.add_argument("--to", required=True, help="comma-separated recipient names")
    s.add_argument("--cert-dir")
    s.add_argument("--out")
    s.add_argument("--max-opens", type=int, default=5)
    s.add_argument("--days", type=float, default=30)
    s.add_argument("--passphrase")
    s.set_defaults(fn=cmd_send)

    s = sub.add_parser("revoke", help="revoke a recipient's access to a document")
    s.add_argument("--subject", required=True)
    s.add_argument("--doc-id")
    s.add_argument("--package")
    s.add_argument("--reason")
    s.add_argument("--passphrase")
    s.set_defaults(fn=cmd_revoke)

    s = sub.add_parser("open", help="open a package in the secure viewer")
    s.add_argument("--as", dest="as_", default="alice")
    s.add_argument("--pendrive")
    s.add_argument("--package")
    s.add_argument("--passphrase")
    s.add_argument("--windowed", action="store_true", help="no kiosk mode (for debugging)")
    s.add_argument("--no-guard", action="store_true", help="disable the Windows keyboard guard")
    s.add_argument("--demo-recording", action="store_true",
                   help="allow screen recording (for filming the demo); logged as an event and shown on screen")
    s.set_defaults(fn=cmd_open)

    s = sub.add_parser("simulate-open", help="TEST HARNESS: logged open that saves watermarked pages as PNG")
    s.add_argument("--as", dest="as_", default="alice")
    s.add_argument("--package")
    s.add_argument("--out")
    s.add_argument("--event", action="append", help="also log a viewer event, e.g. printscreen_key")
    s.add_argument("--passphrase")
    s.set_defaults(fn=cmd_simulate_open)

    s = sub.add_parser("trace", help="forensic lab: find whose session a leaked copy came from")
    s.add_argument("--leak", required=True, help="screenshot, photo, image or PDF")
    s.add_argument("--package")
    s.add_argument("--original")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_trace)

    s = sub.add_parser("verify-evidence", help="re-check an evidence bundle offline")
    s.add_argument("bundle")
    s.add_argument("--ca", help="your own copy of ca_public.json (recommended)")
    s.set_defaults(fn=cmd_verify_evidence)

    sub.add_parser("audit", help="re-verify every node's copy and compare them").set_defaults(fn=cmd_audit)

    s = sub.add_parser("history", help="print the ledger in plain language")
    s.add_argument("--node")
    s.set_defaults(fn=cmd_history)

    s = sub.add_parser("tamper", help="DEMO: act as a rogue admin on one node's database")
    s.add_argument("--node", default="n3")
    s.add_argument("--mode", choices=["edit", "delete"], default="edit")
    s.set_defaults(fn=cmd_tamper)

    s = sub.add_parser("checkpoint", help="print a checkpoint sheet (PDF) of the verified ledger tip")
    s.add_argument("--out")
    s.set_defaults(fn=cmd_checkpoint)

    s = sub.add_parser("keygen", help="generate your own keys locally (enrolment step 1)")
    s.add_argument("--dir", required=True)
    s.add_argument("--name", required=True)
    s.add_argument("--role", default="recipient", choices=["recipient", "sender", "node", "auditor"])
    s.add_argument("--passphrase")
    s.set_defaults(fn=cmd_keygen)

    s = sub.add_parser("certify", help="CA signs a public.json (enrolment step 2)")
    s.add_argument("--public", required=True)
    s.add_argument("--out")
    s.add_argument("--passphrase")
    s.set_defaults(fn=cmd_certify)

    sub.add_parser("allow-viewer", help="CA approves the current viewer build").set_defaults(fn=cmd_allow_viewer)

    sub.add_parser("console", help="demo console: one window for nodes, ledger, sender, recipients and forensics"
                   ).set_defaults(fn=cmd_console)
    return p


class _SafeStream:
    """Keeps a node or viewer running when whoever reads its output (a closed console) is gone."""

    def __init__(self, stream):
        self._s = stream

    def write(self, text):
        try:
            return self._s.write(text) if self._s else len(text)
        except (OSError, ValueError):
            return len(text)

    def flush(self):
        try:
            if self._s:
                self._s.flush()
        except (OSError, ValueError):
            pass

    def __getattr__(self, name):
        return getattr(self._s, name)


def main(argv=None):
    sys.stdout, sys.stderr = _SafeStream(sys.stdout), _SafeStream(sys.stderr)
    args = build_parser().parse_args(argv)
    try:
        args.fn(args)
    except SanketError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
