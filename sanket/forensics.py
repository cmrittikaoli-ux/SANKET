"""Forensic lab: leaked copy -> watermark -> ledger record -> verifiable evidence.

The leaked file is untrusted (it came from the attacker and could be a
booby-trapped image or PDF). It is therefore decoded in a separate worker
process that has networking disabled, an image-size limit, and no access to
ledger or signing keys. Production design: run that worker inside Windows
Sandbox / a disposable VM (see forensic_lab.wsb).
"""
from __future__ import annotations

import hashlib
import multiprocessing as mp
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from .evidence import verify_bundle
from .identity import load_network
from .ledger.chain import block_hash, merkle_proof, replay, tag_commitment, verify_qc
from .ledger.client import LedgerClient
from .package import verify_package
from .util import SanketError, iso, now, obj_hash, read_json, write_json

MAX_PIXELS = 80_000_000
SUSPICIOUS = {"printscreen_key": 3, "snip_shortcut": 3, "windows_key": 1, "alt_tab": 1, "focus_lost": 1,
              "close_attempt": 1, "capture_protection_unavailable": 2}


# ---------------------------------------------------------------- isolated worker
def _lockdown() -> None:
    import socket

    def _blocked(*a, **k):
        raise PermissionError("network access is disabled inside the forensic worker")
    socket.socket = _blocked                      # type: ignore[assignment]
    socket.create_connection = _blocked           # type: ignore[assignment]


def _worker(leak_bytes: bytes, original_pdf: bytes, doc_id: str) -> dict:
    _lockdown()
    import cv2
    import numpy as np

    from . import render, watermark

    images = []
    if leak_bytes[:5] == b"%PDF-":
        images = render.render_pdf(leak_bytes)[:10]
    else:
        arr = np.frombuffer(leak_bytes, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is None:
            raise ValueError("unsupported or corrupt image")
        if img.shape[0] * img.shape[1] > MAX_PIXELS:
            raise ValueError("image too large")
        images = [cv2.cvtColor(img, cv2.COLOR_BGR2RGB)]
    originals = render.base_pages(original_pdf)
    best = None
    for img in images:
        ex = watermark.extract(img, originals, doc_id)
        if ex and (best is None or (ex.tag is not None, ex.mean_abs_z) > (best.tag is not None, best.mean_abs_z)):
            best = ex
    if best is None:
        return {"aligned": False}

    def png(a):
        ok, buf = cv2.imencode(".png", a if a.ndim == 2 else cv2.cvtColor(a, cv2.COLOR_RGB2BGR))
        return buf.tobytes()

    small = images[0]
    scale = 700 / max(small.shape[:2])
    thumb = cv2.resize(small, None, fx=min(1, scale), fy=min(1, scale), interpolation=cv2.INTER_AREA)
    return {
        "aligned": True, "tag_hex": best.tag.hex() if best.tag else None, "page": best.page,
        "layer": best.layer, "corrected_bytes": best.corrected_bytes, "mean_abs_z": best.mean_abs_z,
        "min_abs_z": best.min_abs_z, "layer_scores": best.layer_scores, "inliers": best.inliers,
        "coverage": best.coverage, "raw_bit_error_est": watermark.bit_error_estimate(best.mean_abs_z),
        "img_residual": png(best.residual_vis), "img_aligned": png(best.aligned_vis), "img_leak": png(thumb),
    }


def run_isolated(leak_bytes: bytes, original_pdf: bytes, doc_id: str) -> dict:
    ctx = mp.get_context("spawn")
    with ProcessPoolExecutor(max_workers=1, mp_context=ctx) as pool:
        return pool.submit(_worker, leak_bytes, original_pdf, doc_id).result(timeout=600)


# ---------------------------------------------------------------- investigation
def investigate(leak_path: str | Path, package_path: str | Path, original_pdf_path: str | Path,
                trust_dir: str | Path, out_dir: str | Path, log=print) -> dict:
    trust_dir, out_dir = Path(trust_dir), Path(out_dir)
    ca_public = read_json(trust_dir / "ca_public.json")
    network_signed = read_json(trust_dir / "network.json")
    network = load_network(trust_dir / "network.json", ca_public)
    pkg = read_json(package_path)
    header = verify_package(pkg, ca_public)
    doc_id = header["doc_id"]
    original = Path(original_pdf_path).read_bytes()
    if hashlib.sha256(original).hexdigest() != header["plaintext_sha256"]:
        raise SanketError("the original PDF you supplied is not the document inside this package")
    leak = Path(leak_path).read_bytes()
    leak_sha = hashlib.sha256(leak).hexdigest()

    log("Step 1/4  Extracting the watermark in an isolated, network-disabled worker")
    ext = run_isolated(leak, original, doc_id)
    stamp = iso(now()).replace(":", "").replace(" ", "_")
    case_dir = out_dir / f"case_{stamp}"
    case_dir.mkdir(parents=True, exist_ok=True)
    images = {k: ext.pop(k) for k in list(ext) if k.startswith("img_")}
    for k, data in images.items():
        (case_dir / f"{k[4:]}.png").write_bytes(data)

    report = {"generated_at": now(), "leak": {"file": Path(leak_path).name, "sha256": leak_sha},
              "document": {"doc_id": doc_id, "filename": header["filename"],
                           "plaintext_sha256": header["plaintext_sha256"]},
              "extraction": ext, "result": "no_match", "case_dir": str(case_dir)}

    if not ext.get("aligned"):
        report["message"] = "The leaked image could not be matched to any page of the original document."
        return _finish(report, case_dir, images, None)
    if not ext.get("tag_hex"):
        report["message"] = "Page matched, but no watermark code could be decoded (too damaged or not from our viewer)."
        return _finish(report, case_dir, images, None)

    tag = bytes.fromhex(ext["tag_hex"])
    commitment = tag_commitment(doc_id, tag)
    ext["commitment"] = commitment
    log(f"Step 2/4  Code recovered ({ext['tag_hex']}); looking up its fingerprint on every ledger node")
    client = LedgerClient(network)
    answers = client.find_all(commitment)
    found = {n: a for n, a in answers.items() if a.get("found")}
    if not found:
        report["message"] = "A code was decoded, but no ledger node has a matching decryption record."
        report["node_answers"] = {n: a.get("error", "not found") for n, a in answers.items()}
        return _finish(report, case_dir, images, None)

    ref_node, ref = max(found.items(), key=lambda kv: sum(1 for a in found.values() if a["hash"] == kv[1]["hash"]))
    confirmations = {n: a["hash"] for n, a in found.items()}
    block, qc = ref["block"], ref["qc"]
    verify_qc(network, block, qc)
    entry = block["entries"][ref["index"]]

    log("Step 3/4  Fetching the chain from that block to the tip and the session's event history")
    full = client.chain(ref_node, 0)
    state = replay(network, ca_public, full)      # full re-verification of that node's copy
    blocks_to_tip = [{"block": b["block"], "qc": b["qc"]} for b in state.blocks[block["height"]:]]
    leaves = [obj_hash(e) for e in block["entries"]]

    bundle = {
        "format": "sanket-evidence-v1", "generated_at": report["generated_at"],
        "leak": report["leak"], "document": report["document"],
        "extraction": {k: ext[k] for k in ("tag_hex", "commitment", "page", "layer", "corrected_bytes",
                                            "mean_abs_z", "min_abs_z", "inliers", "coverage")},
        "entry": entry,
        "ledger": {"height": block["height"], "index": ref["index"], "block_hash": block_hash(block),
                   "merkle_proof": merkle_proof(leaves, ref["index"]), "blocks_to_tip": blocks_to_tip,
                   "node_confirmations": confirmations},
        "network_signed": network_signed, "ca_public": ca_public,
    }
    log("Step 4/4  Verifying the evidence independently")
    checks = verify_bundle(bundle, ca_public)
    write_json(case_dir / "evidence_bundle.json", bundle)

    rec = entry["record"]
    subject = entry["cert"]["body"]["subject"]
    history = _history(state, doc_id, subject, rec["session_id"])
    n_records = sum(1 for b in state.blocks for e in b["block"]["entries"] if e["record"]["type"] == "open")
    report.update({
        "result": "match" if all(ok for _, ok, _ in checks) else "match_with_failed_checks",
        "recipient": subject, "recipient_serial": entry["cert"]["body"]["serial"],
        "session_id": rec["session_id"], "opened_at": block["proposed_at"],
        "quorum_time": verify_qc(network, block, qc), "block_height": block["height"],
        "block_hash": block_hash(block), "checks": [{"check": c, "ok": ok, "detail": d} for c, ok, d in checks],
        "history": history,
        "confidence": {
            "mean_bit_reliability_z": round(ext["mean_abs_z"], 2),
            "estimated_raw_bit_error_rate": ext["raw_bit_error_est"],
            "corrected_bytes": ext["corrected_bytes"],
            "chance_match_bound": f"<= {n_records} x 2^-64 ~ {n_records * 2.0 ** -64:.1e}",
            "explanation": ("An unmarked or foreign image would have to decode, by chance, to one of the "
                            f"{n_records} committed 64-bit session codes."),
        },
        "evidence_bundle": str(case_dir / "evidence_bundle.json"),
    })
    return _finish(report, case_dir, images, bundle)


def _history(state, doc_id: str, subject: str, session_id: str) -> dict:
    sessions, events, dist = [], [], None
    for b in state.blocks:
        for e in b["block"]["entries"]:
            r = e["record"]
            if r.get("doc_id") != doc_id:
                continue
            who = e["cert"]["body"]["subject"]
            if r["type"] == "distribute":
                dist = {"time": b["block"]["proposed_at"], "recipients": [x["subject"] for x in r["header"]["recipients"]]}
            elif r["type"] == "open" and who == subject:
                sessions.append({"session_id": r["session_id"], "time": b["block"]["proposed_at"],
                                 "block": b["block"]["height"], "this_leak": r["session_id"] == session_id})
            elif r["type"] == "event" and who == subject:
                events.append({"session_id": r["session_id"], "event": r["event"], "detail": r.get("detail", ""),
                               "time": b["block"]["proposed_at"]})
    risk = sum(SUSPICIOUS.get(ev["event"], 0) for ev in events)
    return {"distribution": dist, "sessions": sessions, "events": events, "risk_score": risk}


def _finish(report: dict, case_dir: Path, images: dict, bundle: dict | None) -> dict:
    from .report_html import write_report
    write_json(case_dir / "report.json", report)
    write_report(report, images, case_dir / "report.html")
    report["report_html"] = str(case_dir / "report.html")
    return report
