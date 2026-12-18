"""End-to-end test of the whole system, including the attacks it must stop.

Run:  python tests/test_end_to_end.py
Creates a throw-away workspace, starts 4 ledger nodes on ports 8811-8814, and checks:
security properties, "no log, no key", tamper detection and leak tracing.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import cv2  # noqa: E402

from sanket import attacks, render, watermark  # noqa: E402
from sanket.evidence import verify_bundle  # noqa: E402
from sanket.identity import ca_certify, create_identity, load_identity, load_network  # noqa: E402
from sanket.ledger.audit import audit  # noqa: E402
from sanket.ledger.chain import sign_entry, tag_commitment  # noqa: E402
from sanket.ledger.client import LedgerClient  # noqa: E402
from sanket.package import build_package, header_hash  # noqa: E402
from sanket.session import distribute, open_document, revoke  # noqa: E402
from sanket.forensics import investigate  # noqa: E402
from sanket.util import SanketError, now, rand_hex, read_json, write_json  # noqa: E402
from sanket.workspace import create_demo  # noqa: E402

RESULTS = []


def check(name, cond, detail=""):
    RESULTS.append((name, bool(cond)))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}{('  - ' + detail) if detail else ''}", flush=True)


def expect_error(name, fn, needle):
    try:
        fn()
        check(name, False, "no error raised")
    except SanketError as exc:
        check(name, needle.lower() in str(exc).lower(), str(exc)[:110])


def start_nodes(ws, ids):
    procs = []
    for nid in ids:
        cmd = [sys.executable, "-u", "-m", "sanket", "--ws", str(ws), "node", "--id", nid]
        log = open(Path(ws) / f"node_{nid}.log", "a")
        procs.append(subprocess.Popen(cmd, cwd=str(ROOT), stdout=log, stderr=subprocess.STDOUT))
    return procs


def stop(procs):
    for p in procs:
        p.terminate()
    for p in procs:
        try:
            p.wait(8)
        except subprocess.TimeoutExpired:
            p.kill()
    time.sleep(0.5)


def wait_up(client, ids, timeout=20):
    t = time.time()
    while time.time() - t < timeout:
        st = client.status_all()
        if all("height" in st[i] for i in ids):
            return st
        time.sleep(0.3)
    raise RuntimeError(f"nodes {ids} did not start")


def main():
    tmp = Path(tempfile.mkdtemp(prefix="sanket_test_"))
    ws = tmp / "ws"
    print(f"workspace: {ws}")
    wsd = create_demo(ws, base_port=8811, log=lambda m: None)
    ca_public = read_json(ws / "trust" / "ca_public.json")
    network = load_network(ws / "trust" / "network.json", ca_public)
    client = LedgerClient(network)
    ident = lambda n: load_identity(ws / wsd["recipients"][n]["dir"], wsd["recipients"][n]["passphrase"])  # noqa: E731
    sender = load_identity(ws / "sender", wsd["sender"]["passphrase"])
    pdf = (ws / "docs" / "circular.pdf").read_bytes()
    certs = [read_json(ws / "pendrives" / n / "cert.json") for n in ("alice", "bob", "carol")]

    procs = {"a": start_nodes(ws, ["n1", "n2"]), "b": start_nodes(ws, ["n3", "n4"])}
    try:
        wait_up(client, ["n1", "n2", "n3", "n4"])
        # ---------------------------------------------------------- normal flow
        pkg = build_package(sender, network, pdf, "circular.pdf", certs, max_opens=3)
        res = distribute(pkg, sender, network)
        check("Distribution is recorded with a quorum certificate", res["votes"] >= network["quorum"])
        write_json(ws / "outbox" / "circular.sanket", pkg)

        s_alice = open_document(pkg, ident("alice"), network, ca_public)
        check("Authorised recipient can open (record signed, committed, key shares released)",
              s_alice.plaintext == pdf, f"block {s_alice.block_height}")
        s_bob = open_document(pkg, ident("bob"), network, ca_public)
        check("Each session gets a different secret watermark code", s_bob.tag != s_alice.tag)
        found = client.find_all(tag_commitment(pkg["header"]["doc_id"], s_alice.tag))
        check("Ledger stores only the code's fingerprint, found on all nodes",
              sum(1 for v in found.values() if v.get("found")) == 4)
        rec_json = json.dumps(found["n1"]["block"])
        check("The raw session code never appears on the ledger", s_alice.tag.hex() not in rec_json)

        # ---------------------------------------------------------- attacks on access
        dave_dir = ws / "pendrives" / "dave"
        pub = create_identity(dave_dir, "dave", "recipient", "dave-demo")
        write_json(dave_dir / "cert.json", ca_certify(ws / "ca", wsd["ca_passphrase"], pub))
        dave = load_identity(dave_dir, "dave-demo")
        expect_error("Certified but unlisted user cannot unwrap the key locally",
                     lambda: open_document(pkg, dave, network, ca_public), "not an authorised recipient")
        forged = sign_entry(dave, {"type": "open", "doc_id": pkg["header"]["doc_id"],
                                   "header_hash": header_hash(pkg["header"]), "session_id": rand_hex(16),
                                   "tag_commitment": "a" * 64, "ledger_tip": client.tip(),
                                   "viewer_hash": "x", "time": now(), "nonce": rand_hex(8)})
        expect_error("Ledger rejects an open record from an unlisted user", lambda: client.submit(forged),
                     "not authorised")
        expect_error("Ledger rejects a modified viewer build",
                     lambda: open_document(pkg, ident("carol"), network, ca_public, viewer_hash="0" * 64),
                     "viewer fingerprint")
        expect_error("No key shares for a session that was never logged",
                     lambda: client.collect_shares(pkg["header"]["doc_id"], rand_hex(16), ident("carol").kem_seed),
                     "key shares")

        # ---------------------------------------------------------- no log, no key
        stop(procs["b"])
        expect_error("With only 2 of 4 nodes up, nobody can open the document (no log, no key)",
                     lambda: open_document(pkg, ident("carol"), network, ca_public), "quorum not reached")
        procs["b"] = start_nodes(ws, ["n3", "n4"])
        wait_up(client, ["n3", "n4"])
        time.sleep(2.5)
        st = client.status_all()
        check("Restarted nodes catch up by syncing quorum-certified blocks",
              len({s["tip_hash"] for s in st.values()}) == 1, f"heights {[s['height'] for s in st.values()]}")
        s_carol = open_document(pkg, ident("carol"), network, ca_public)
        check("After the quorum is back, carol can open", s_carol.plaintext == pdf)

        # ---------------------------------------------------------- policy
        open_document(pkg, ident("carol"), network, ca_public)
        open_document(pkg, ident("carol"), network, ca_public)
        expect_error("View limit (3 opens) is enforced by the ledger",
                     lambda: open_document(pkg, ident("carol"), network, ca_public), "view limit")
        revoke(pkg["header"]["doc_id"], "bob", sender, network, "test")
        expect_error("Revoked recipient cannot open again",
                     lambda: open_document(pkg, ident("bob"), network, ca_public), "revoked")
        expect_error("A recipient cannot revoke others",
                     lambda: revoke(pkg["header"]["doc_id"], "alice", ident("carol"), network), "sender")

        # ---------------------------------------------------------- tracing
        base = render.base_pages(s_alice.plaintext)
        leak = attacks.screenshot(watermark.embed(base[0], s_alice.doc_id, 0, s_alice.tag), 0.6, 80)
        leak_path = ws / "leaks" / "alice_shot.jpg"
        cv2.imwrite(str(leak_path), cv2.cvtColor(leak, cv2.COLOR_RGB2BGR))
        rep = investigate(leak_path, ws / "outbox" / "circular.sanket", ws / "docs" / "circular.pdf", ws / "trust",
                          ws / "reports", log=lambda m: None)
        check("Leaked screenshot is traced to alice's exact session",
              rep.get("recipient") == "alice" and rep.get("session_id") == s_alice.session_id)
        check("All evidence checks pass", rep.get("result") == "match")
        bundle = read_json(rep["evidence_bundle"])
        bundle["entry"]["cert"]["body"]["subject"] = "bob"          # try to re-assign the blame
        bad = [c for c, ok, _ in verify_bundle(bundle, ca_public) if not ok]
        check("Editing the evidence to blame someone else is detected", len(bad) >= 1, bad[0] if bad else "")
        clean = attacks.screenshot(render.base_pages(pdf)[0].clip(0, 255).astype("uint8"), 0.6, 80)
        cv2.imwrite(str(ws / "leaks" / "clean.jpg"), cv2.cvtColor(clean, cv2.COLOR_RGB2BGR))
        rep2 = investigate(ws / "leaks" / "clean.jpg", ws / "outbox" / "circular.sanket", ws / "docs" / "circular.pdf",
                           ws / "trust", ws / "reports", log=lambda m: None)
        check("An unmarked copy does not match anyone (no false accusation)", rep2["result"] == "no_match")

        # ---------------------------------------------------------- tamper
        check("Audit: all copies verified before tampering", audit(network, ca_public)["ok"])
        subprocess.run([sys.executable, "-m", "sanket", "--ws", str(ws), "tamper", "--node", "n3"],
                       cwd=str(ROOT), capture_output=True, check=True)
        rep3 = audit(network, ca_public)
        check("Audit catches a rogue admin who rewrote n3's database", not rep3["nodes"]["n3"]["verified"]
              and all(rep3["nodes"][n]["verified"] for n in ("n1", "n2", "n4")), rep3["nodes"]["n3"].get("error", ""))
        stop(procs["b"])
        procs["b"] = start_nodes(ws, ["n3", "n4"])
        wait_up(client, ["n3", "n4"])
        st = client.status_all()
        check("Tampered node reports itself on restart", st["n3"]["self_check"].startswith("TAMPERED"))
        s_alice2 = open_document(pkg, ident("alice"), network, ca_public)
        check("System keeps working with 3 honest nodes (tampered node excluded)", s_alice2.plaintext == pdf,
              f"{s_alice2.votes} votes")
    finally:
        for p in procs.values():
            stop(p)
    passed = sum(ok for _, ok in RESULTS)
    print(f"\n{passed}/{len(RESULTS)} checks passed")
    if passed == len(RESULTS):
        shutil.rmtree(tmp, ignore_errors=True)
    return 0 if passed == len(RESULTS) else 1


if __name__ == "__main__":
    sys.exit(main())
