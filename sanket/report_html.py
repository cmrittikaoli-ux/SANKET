"""Self-contained HTML forensic report (open it in any browser, fully offline)."""
from __future__ import annotations

import base64
import html
from pathlib import Path

from .util import iso

CSS = """
:root{--ink:#16202a;--muted:#5b6672;--rule:#d8dde2;--bg:#f3f5f6;--card:#fff;--ok:#1f6b43;--bad:#a4271f;--acc:#1d5a86}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 "Segoe UI",system-ui,sans-serif}
header{background:#16202a;color:#fff;padding:22px 28px}header h1{margin:0;font-size:22px}header p{margin:4px 0 0;color:#b9c4cf}
main{max-width:1060px;margin:0 auto;padding:20px}
.card{background:var(--card);border:1px solid var(--rule);border-radius:8px;padding:18px 20px;margin-bottom:16px}
h2{font-size:17px;margin:0 0 10px}
.verdict{font-size:20px;font-weight:600}.verdict.ok{color:var(--ok)}.verdict.bad{color:var(--bad)}
table{border-collapse:collapse;width:100%}td,th{padding:7px 8px;border-bottom:1px solid var(--rule);text-align:left;vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.mono{font-family:Consolas,"Courier New",monospace;font-size:13px;word-break:break-all}
.pass{color:var(--ok);font-weight:600}.fail{color:var(--bad);font-weight:600}
.imgs{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:14px}
.imgs figure{margin:0}.imgs img{width:100%;border:1px solid var(--rule);border-radius:4px;background:#fff}
figcaption{font-size:13px;color:var(--muted);margin-top:4px}
.kv{display:grid;grid-template-columns:200px 1fr;gap:6px 14px}.kv div:nth-child(odd){color:var(--muted)}
"""


def _img(data: bytes | None) -> str:
    if not data:
        return ""
    return f'<img alt="" src="data:image/png;base64,{base64.b64encode(data).decode()}">'


def write_report(report: dict, images: dict, path: str | Path) -> None:
    e = html.escape
    ext = report.get("extraction", {})
    match = report.get("result") == "match"
    parts = [f"<!doctype html><html><head><meta charset='utf-8'><title>Sanket Forensic Report</title><style>{CSS}</style></head><body>",
             "<header><h1>Sanket forensic leak trace report</h1>",
             f"<p>Generated {e(iso(report['generated_at']))} &middot; document {e(report['document']['filename'])} "
             f"&middot; leak file {e(report['leak']['file'])}</p></header><main>"]

    if match:
        parts.append(f"<div class='card'><div class='verdict ok'>This copy came from {e(report['recipient'])}'s "
                     f"signed decryption session</div><p>Session <span class='mono'>{e(report['session_id'])}</span>, "
                     f"opened {e(iso(report['opened_at']))}, recorded in ledger block {report['block_height']}. "
                     "All cryptographic checks below were re-computed from the evidence bundle.</p></div>")
    else:
        parts.append(f"<div class='card'><div class='verdict bad'>No verified match</div>"
                     f"<p>{e(report.get('message', 'One or more verification checks failed.'))}</p></div>")

    parts.append("<div class='card'><h2>What the lab saw</h2><div class='imgs'>"
                 f"<figure>{_img(images.get('img_leak'))}<figcaption>Leaked copy as received</figcaption></figure>"
                 f"<figure>{_img(images.get('img_aligned'))}<figcaption>Aligned to the original page "
                 f"(page {ext.get('page', 0) + 1 if ext.get('aligned') else '-'}, {ext.get('inliers', 0)} matched features)</figcaption></figure>"
                 f"<figure>{_img(images.get('img_residual'))}<figcaption>Invisible watermark, amplified about 25x "
                 "(difference from the original)</figcaption></figure></div></div>")

    if ext.get("aligned"):
        ls = ext.get("layer_scores", {})
        parts.append("<div class='card'><h2>Watermark extraction</h2><div class='kv'>"
                     f"<div>Recovered session code</div><div class='mono'>{e(str(ext.get('tag_hex')))}</div>"
                     f"<div>Fingerprint looked up</div><div class='mono'>{e(str(ext.get('commitment', '-')))}</div>"
                     f"<div>Decoded from</div><div>{e(str(ext.get('layer')))} layer(s); {ext.get('corrected_bytes', 0)} byte(s) repaired by Reed-Solomon</div>"
                     f"<div>Page area covered</div><div>{ext.get('coverage', 0) * 100:.0f}%</div>"
                     f"<div>Large layer signal</div><div>mean |z| = {ls.get('large', {}).get('mean_abs_z', 0):.1f}</div>"
                     f"<div>Small layer signal</div><div>mean |z| = {ls.get('small', {}).get('mean_abs_z', 0):.1f}</div>"
                     "</div><p style='color:var(--muted);font-size:13px'>|z| is how many standard deviations the "
                     "watermark stands above random noise (unmarked images score about 0.8).</p></div>")

    if match:
        c = report["confidence"]
        parts.append("<div class='card'><h2>Confidence (calculated)</h2><div class='kv'>"
                     f"<div>Average bit reliability</div><div>{c['mean_bit_reliability_z']} standard deviations</div>"
                     f"<div>Estimated raw bit error rate</div><div>{c['estimated_raw_bit_error_rate']:.2e}</div>"
                     f"<div>Chance of a false match</div><div>{e(c['chance_match_bound'])}</div></div>"
                     f"<p style='font-size:13px;color:var(--muted)'>{e(c['explanation'])}</p></div>")
        rows = "".join(f"<tr><td class='{'pass' if x['ok'] else 'fail'}'>{'PASS' if x['ok'] else 'FAIL'}</td>"
                       f"<td>{e(x['check'])}</td><td>{e(x['detail'])}</td></tr>" for x in report["checks"])
        parts.append(f"<div class='card'><h2>Cryptographic verification</h2><table><tr><th></th><th>Check</th>"
                     f"<th>Detail</th></tr>{rows}</table></div>")
        h = report["history"]
        srows = "".join(f"<tr><td class='mono'>{e(s['session_id'][:16])}</td><td>{e(iso(s['time']))}</td>"
                        f"<td>{s['block']}</td><td>{'<b>this leak</b>' if s['this_leak'] else ''}</td></tr>" for s in h["sessions"])
        erows = "".join(f"<tr><td>{e(iso(v['time']))}</td><td>{e(v['event'])}</td><td class='mono'>{e(v['session_id'][:16])}</td>"
                        f"<td>{e(v['detail'])}</td></tr>" for v in h["events"]) or "<tr><td colspan=4>No suspicious events recorded.</td></tr>"
        parts.append(f"<div class='card'><h2>{e(report['recipient'])}: ledger history for this document</h2>"
                     f"<p>Risk score from logged events: <b>{h['risk_score']}</b></p>"
                     f"<table><tr><th>Session</th><th>Opened</th><th>Block</th><th></th></tr>{srows}</table>"
                     f"<h2 style='margin-top:16px'>Signed viewer events</h2><table><tr><th>Time</th><th>Event</th>"
                     f"<th>Session</th><th>Detail</th></tr>{erows}</table></div>")
        parts.append(f"<div class='card'><h2>Evidence bundle</h2><p class='mono'>{e(report['evidence_bundle'])}</p>"
                     "<p>Anyone can re-check it offline with <span class='mono'>python -m sanket verify-evidence "
                     "&lt;bundle&gt;</span>, trusting only the CA public key.</p></div>")
    parts.append("</main></body></html>")
    Path(path).write_text("".join(parts), encoding="utf-8")
