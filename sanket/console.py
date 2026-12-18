"""Demo console: one window that plays every party of the system on one laptop.

In a real deployment the sender, each recipient, the four node owners and the
forensic lab are different people on different machines. This console exists
to run and film the demo. It drives the same code as the command line:
actions run as `python -m sanket ...` subprocesses (their output is exactly
what the CLI prints and appears in the Activity panel), and the read-only views
(node status, ledger explorer, audit, forensic results) call the library.

    python -m sanket console

It is not part of the approved viewer build (see fingerprint.py), so changing
it does not require `allow-viewer`.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from PySide6.QtCore import QObject, QProcess, QProcessEnvironment, QSize, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QColor, QDesktopServices, QFont, QIcon, QImageReader, QPalette, QPixmap
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QCheckBox, QComboBox, QDockWidget, QFileDialog,
                               QFrame, QGridLayout, QGroupBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
                               QListView, QListWidget, QListWidgetItem, QMainWindow, QMessageBox, QPlainTextEdit,
                               QPushButton, QSpinBox, QSplitter, QStackedWidget, QTableWidget,
                               QTableWidgetItem, QTextBrowser, QVBoxLayout, QWidget)

from .identity import load_network
from .util import SanketError, iso, read_json

ROOT = Path(__file__).resolve().parent.parent          # project folder: working directory for subprocesses
IMAGE_EXT = {".jpg", ".jpeg", ".png", ".bmp", ".webp", ".tif", ".tiff"}
LEAK_EXT = IMAGE_EXT | {".pdf"}

BLUE, GREEN, RED, AMBER, GREY = "#1d5a86", "#1f7a4d", "#a4271f", "#b7791f", "#6b7682"

STYLE = """
QWidget { font-family: 'Segoe UI', 'Noto Sans', sans-serif; font-size: 13px; color: #1b2430; }
QMainWindow, #page { background: #f4f6f7; }
#topbar { background: #16202a; }
#topbar QLabel { color: #e9eef2; }
#brand { font-size: 18px; font-weight: 600; }
#topnote { color: #aab6c1; }
#nav { background: #1f2b36; border: none; outline: none; font-size: 14px; }
#nav::item { color: #cdd6de; padding: 12px 18px; }
#nav::item:selected { background: #1d5a86; color: #ffffff; }
#pageTitle { font-size: 22px; font-weight: 600; }
#caption { color: #5b6672; }
#muted { color: #5b6672; }
#card { background: #ffffff; border: 1px solid #d9dee3; border-radius: 6px; }
QGroupBox { background: #ffffff; border: 1px solid #d9dee3; border-radius: 6px; margin-top: 16px; padding: 10px; }
QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 4px; color: #1b2430; font-weight: 600; }
QPushButton { padding: 7px 14px; border-radius: 4px; border: 1px solid #1d5a86; background: #1d5a86; color: #ffffff; }
QPushButton:hover { background: #246b9f; }
QPushButton:disabled { background: #b9c6d1; border-color: #b9c6d1; color: #f4f6f7; }
QPushButton[kind="secondary"] { background: #ffffff; color: #1d5a86; }
QPushButton[kind="secondary"]:hover { background: #eaf1f7; }
QPushButton[kind="secondary"]:disabled { background: #ffffff; color: #b9c6d1; border-color: #d9dee3; }
QPushButton[kind="danger"] { background: #a4271f; border-color: #a4271f; }
QPushButton[kind="danger"]:hover { background: #b8342b; }
QPushButton[kind="big"] { font-size: 15px; padding: 10px 20px; }
QLineEdit, QComboBox { padding: 5px 8px; border: 1px solid #b8c1c9; border-radius: 4px; background: #ffffff; }
QSpinBox { min-width: 70px; padding: 3px; }
QTableWidget, QListWidget, QTextBrowser, QPlainTextEdit { background: #ffffff; border: 1px solid #d9dee3; }
QTableWidget::item:selected, QListWidget::item:selected { background: #d6e6f3; color: #1b2430; }
QHeaderView::section { background: #eef1f3; border: none; border-bottom: 1px solid #d9dee3; padding: 6px; font-weight: 600; }
#log { font-family: 'Cascadia Mono', 'Consolas', monospace; font-size: 12px; background: #10171e; color: #d6dde3; }
"""


def child_python() -> str:
    """pythonw on Windows so child processes never pop up a console window."""
    exe = Path(sys.executable)
    w = exe.with_name("pythonw.exe")
    return str(w if os.name == "nt" and w.exists() else exe)


def short(v, n: int = 72):
    """Shortens long strings (keys, signatures) inside nested values for display."""
    if isinstance(v, str):
        return v if len(v) <= n else f"{v[:n]}... ({len(v)} chars)"
    if isinstance(v, dict):
        return {k: short(x, n) for k, x in v.items()}
    if isinstance(v, list):
        return [short(x, n) for x in v]
    return v


def esc(s) -> str:
    return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def button(text: str, kind: str | None = None, slot=None) -> QPushButton:
    b = QPushButton(text)
    if kind:
        b.setProperty("kind", kind)
    if slot:
        b.clicked.connect(slot)
    return b


def pill(label: QLabel, text: str, color: str) -> None:
    label.setText(text)
    label.setStyleSheet(f"background:{color}; color:#fff; border-radius:9px; padding:2px 10px; font-weight:600;")


def thumb(path: Path, size: int) -> QPixmap:
    r = QImageReader(str(path))
    r.setAutoTransform(True)
    s = r.size()
    if s.isValid():
        r.setScaledSize(s.scaled(QSize(size, size), Qt.KeepAspectRatio))
    img = r.read()
    return QPixmap.fromImage(img) if not img.isNull() else QPixmap()


class Relay(QObject):
    """Runs a function on a worker thread and delivers the result on the GUI thread."""
    done = Signal(object, object, object)

    def __init__(self):
        super().__init__()
        self.done.connect(self._deliver)

    def run(self, fn, on_done, on_error=None) -> None:
        def work():
            try:
                res, err = fn(), None
            except Exception as exc:          # delivered to on_error / shown to the user
                res, err = None, exc
            try:
                self.done.emit((on_done, on_error), res, err)
            except RuntimeError:              # window already closed
                pass
        threading.Thread(target=work, daemon=True).start()

    @Slot(object, object, object)
    def _deliver(self, cbs, res, err):
        on_done, on_error = cbs
        if err is None:
            on_done(res)
        elif on_error:
            on_error(err)


class Page(QWidget):
    def __init__(self, title: str, caption: str):
        super().__init__()
        self.setObjectName("page")
        self.lay = QVBoxLayout(self)
        self.lay.setContentsMargins(24, 18, 24, 18)
        self.lay.setSpacing(10)
        t = QLabel(title)
        t.setObjectName("pageTitle")
        c = QLabel(caption)
        c.setObjectName("caption")
        c.setWordWrap(True)
        self.lay.addWidget(t)
        self.lay.addWidget(c)


# ================================================================ ledger network
class NodeCard(QFrame):
    def __init__(self, win: "Console", nid: str, url: str):
        super().__init__()
        self.win, self.nid = win, nid
        self.setObjectName("card")
        g = QVBoxLayout(self)
        top = QHBoxLayout()
        name = QLabel(f"Node {nid}")
        name.setStyleSheet("font-size:17px; font-weight:600;")
        self.state = QLabel()
        top.addWidget(name)
        top.addStretch()
        top.addWidget(self.state)
        g.addLayout(top)
        self.role = QLabel(url)
        self.role.setObjectName("muted")
        self.info = QLabel()
        self.info.setTextFormat(Qt.RichText)
        self.owner = QLabel()
        self.owner.setObjectName("muted")
        self.owner.setWordWrap(True)
        g.addWidget(self.role)
        g.addWidget(self.info)
        g.addWidget(self.owner)
        g.addStretch()
        row = QHBoxLayout()
        self.start = button("Start", slot=lambda: win.start_node(nid))
        self.stop = button("Stop", "secondary", slot=lambda: win.stop_node(nid))
        row.addWidget(self.start)
        row.addWidget(self.stop)
        g.addLayout(row)
        self.setMinimumWidth(210)
        self.update_state(None)

    def update_state(self, st: dict | None) -> None:
        managed = self.nid in self.win.node_procs
        up = bool(st) and "error" not in st
        if up:
            bad = st["self_check"] != "ok"
            pill(self.state, "TAMPERED" if bad else "UP", RED if bad else GREEN)
            self.info.setText(f"{'Leader' if st['leader'] else 'Follower'} &middot; height <b>{st['height']}</b><br>"
                              f"tip <code>{st['tip_hash'][:16]}</code><br>self-check: "
                              + (f"<span style='color:{RED}'>{esc(st['self_check'])}</span>" if bad else "ok"))
        elif managed:
            pill(self.state, "STARTING", AMBER)
            self.info.setText("waiting for the node to answer...")
        else:
            pill(self.state, "DOWN" if st else "...", GREY)
            self.info.setText("not reachable" if st else "")
        self.owner.setText("started from this console" if managed else
                           ("running outside this console" if up else ""))
        self.start.setEnabled(not managed and not up)
        self.stop.setEnabled(managed)


class NetworkPage(Page):
    def __init__(self, win: "Console"):
        super().__init__("Ledger network",
                         f"Four independent node owners. Each node keeps its own copy of the ledger and its own keys; "
                         f"{win.network['quorum']} of {len(win.network['nodes'])} must sign every block before a "
                         "document can be opened. In real use each node runs on a different owner's machine.")
        self.win = win
        row = QHBoxLayout()
        row.addWidget(button("Start all nodes", slot=win.start_all))
        row.addWidget(button("Stop all nodes", "secondary", slot=win.stop_all))
        row.addStretch()
        row.addWidget(button("Audit every copy", slot=self.run_audit))
        row.addWidget(button("Print checkpoint sheet", "secondary", slot=self.checkpoint))
        self.lay.addLayout(row)

        cards = QHBoxLayout()
        self.cards = {}
        for n in win.network["nodes"]:
            c = NodeCard(win, n["id"], n["url"])
            self.cards[n["id"]] = c
            cards.addWidget(c)
        self.lay.addLayout(cards)

        bottom = QHBoxLayout()
        tg = QGroupBox("Rogue administrator")
        tl = QVBoxLayout(tg)
        note = QLabel("Plays an administrator with full access to one node's database who rewrites history. "
                      "Run the audit afterwards: the other copies expose the change. A restarted node detects it "
                      "itself and refuses to vote.")
        note.setWordWrap(True)
        note.setObjectName("muted")
        tl.addWidget(note)
        f = QHBoxLayout()
        self.t_node = QComboBox()
        self.t_node.addItems([n["id"] for n in win.network["nodes"]])
        self.t_node.setCurrentText("n3" if "n3" in self.cards else self.t_node.itemText(0))
        self.t_mode = QComboBox()
        self.t_mode.addItem("Edit: move a decryption 3 days back", "edit")
        self.t_mode.addItem("Delete: remove a decryption record", "delete")
        f.addWidget(QLabel("Node"))
        f.addWidget(self.t_node)
        f.addWidget(self.t_mode, 1)
        tl.addLayout(f)
        b = QHBoxLayout()
        b.addWidget(button("Tamper with its database", "danger", slot=self.tamper))
        b.addWidget(button("Restart node", "secondary", slot=lambda: win.restart_node(self.t_node.currentText())))
        b.addWidget(button("Rebuild from peers", "secondary", slot=lambda: win.rebuild_node(self.t_node.currentText())))
        tl.addLayout(b)
        tl.addStretch()
        bottom.addWidget(tg, 2)

        ag = QGroupBox("Audit result")
        al = QVBoxLayout(ag)
        self.audit_view = QTextBrowser()
        self.audit_view.setHtml("<p style='color:#5b6672'>Press <b>Audit every copy</b> to fetch each node's "
                                "full chain, re-verify every block and signature, and compare the copies.</p>")
        al.addWidget(self.audit_view)
        bottom.addWidget(ag, 3)
        self.lay.addLayout(bottom, 1)

    def update_status(self, status: dict) -> None:
        for nid, c in self.cards.items():
            c.update_state(status.get(nid))

    def run_audit(self) -> None:
        from .ledger.audit import audit
        self.audit_view.setHtml("<p>Auditing every copy...</p>")
        self.win.log("Audit: fetching and re-verifying every node's copy", "audit")
        self.win.relay.run(lambda: audit(self.win.network, self.win.ca_public), self._audit_done,
                           lambda e: self.audit_view.setHtml(f"<p style='color:{RED}'>{esc(e)}</p>"))

    def _audit_done(self, rep: dict) -> None:
        rows = []
        for nid, n in rep["nodes"].items():
            if not n.get("reachable"):
                rows.append(f"<tr><td><b>{nid}</b></td><td style='color:{GREY}'>UNREACHABLE</td><td></td></tr>")
                continue
            ok = n.get("verified")
            extra = []
            if "diverges_at" in n:
                extra.append(f"differs from the majority at block {n['diverges_at']}")
            if "behind_by" in n:
                extra.append(f"missing {n['behind_by']} block(s)")
            if n.get("error"):
                extra.append(esc(n["error"]))
            color = GREEN if ok and not extra else RED
            rows.append(f"<tr><td><b>{nid}</b></td><td style='color:{color}'><b>"
                        f"{'VERIFIED' if ok else 'FAILED VERIFICATION'}</b> (height {n.get('height')})</td>"
                        f"<td>{'<br>'.join(extra)}</td></tr>")
        html = "<table cellpadding='4'>" + "".join(rows) + "</table>"
        if rep["consensus"]:
            c = rep["consensus"]
            html += (f"<p>Longest verified chain: block {c['height']} <code>{c['tip_hash'][:24]}</code> held by "
                     f"{', '.join(c['agreeing_nodes'])}</p>")
        html += (f"<h3 style='color:{GREEN}'>All copies verified and consistent</h3>" if rep["ok"] else
                 f"<h3 style='color:{RED}'>Problems found</h3><ul>" +
                 "".join(f"<li>{esc(p)}</li>" for p in rep["problems"]) + "</ul>")
        self.audit_view.setHtml(html)
        self.win.log("Audit: " + ("all copies verified and consistent" if rep["ok"] else
                                  "PROBLEMS: " + "; ".join(rep["problems"])), "audit")

    def tamper(self) -> None:
        nid, mode = self.t_node.currentText(), self.t_mode.currentData()
        if QMessageBox.question(self, "Tamper with a node",
                                f"This really edits node {nid}'s database, as a rogue administrator would.\n\n"
                                f"Afterwards, use Audit to catch it, and Rebuild from peers to repair {nid}.\n\n"
                                "Continue?") != QMessageBox.Yes:
            return
        self.win.run_cli(["tamper", "--node", nid, "--mode", mode], "tamper")

    def checkpoint(self) -> None:
        def done(code, out):
            for line in out.splitlines():
                if line.startswith("Checkpoint sheet") and ": " in line:
                    QDesktopServices.openUrl(QUrl.fromLocalFile(line.split(": ", 1)[1].strip()))
        self.win.run_cli(["checkpoint"], "checkpoint", done)


# ================================================================ ledger explorer
TYPE_COLORS = {"distribute": BLUE, "open": GREEN, "event": AMBER, "revoke": RED}
TYPE_NAMES = {"distribute": "Distribution", "open": "Decryption", "event": "Viewer event", "revoke": "Revocation"}


class ExplorerPage(Page):
    def __init__(self, win: "Console"):
        super().__init__("Ledger explorer",
                         "Everything the ledger recorded, in plain language: who sent what to whom, every signed "
                         "decryption, every blocked screenshot or focus loss, every revocation. Each row is signed "
                         "by the person it names and approved by a quorum of nodes.")
        self.win = win
        self.state = None
        row = QHBoxLayout()
        row.addWidget(QLabel("Read from node"))
        self.node = QComboBox()
        self.node.addItems([n["id"] for n in win.network["nodes"]])
        self.node.currentIndexChanged.connect(self.refresh)
        row.addWidget(self.node)
        row.addSpacing(16)
        row.addWidget(QLabel("Show"))
        self.kind = QComboBox()
        self.kind.addItem("Everything", None)
        for k, v in TYPE_NAMES.items():
            self.kind.addItem(v + "s", k)
        self.kind.currentIndexChanged.connect(self.fill)
        row.addWidget(self.kind)
        self.who = QComboBox()
        self.who.addItem("Anyone", None)
        self.who.currentIndexChanged.connect(self.fill)
        row.addWidget(self.who)
        row.addStretch()
        self.summary = QLabel()
        self.summary.setObjectName("muted")
        row.addWidget(self.summary)
        row.addWidget(button("Refresh", "secondary", slot=self.refresh))
        self.lay.addLayout(row)
        self.banner = QLabel()
        self.banner.setWordWrap(True)
        self.banner.hide()
        self.lay.addWidget(self.banner)

        split = QSplitter(Qt.Vertical)
        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(["Block", "Time", "Signed by", "Type", "What happened", "Node signatures"])
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        h = self.table.horizontalHeader()
        for i in range(6):
            h.setSectionResizeMode(i, QHeaderView.ResizeToContents)
        h.setSectionResizeMode(4, QHeaderView.Stretch)
        self.table.itemSelectionChanged.connect(self.show_detail)
        self.detail = QTextBrowser()
        self.detail.setHtml("<p style='color:#5b6672'>Select a row to see the signed record behind it.</p>")
        split.addWidget(self.table)
        split.addWidget(self.detail)
        split.setSizes([420, 240])
        self.lay.addWidget(split, 1)

    def refresh(self) -> None:
        from .ledger.chain import replay
        from .ledger.client import LedgerClient
        nid = self.node.currentText()

        def load():
            blocks = LedgerClient(self.win.network).chain(nid, 0)
            return replay(self.win.network, self.win.ca_public, blocks)     # re-verifies every block
        self.win.relay.run(load, self._loaded, self._failed)

    def _failed(self, err) -> None:
        self.state = None
        self.table.setRowCount(0)
        self.summary.setText("")
        self._banner(f"Could not read a verified chain from node {self.node.currentText()}: {err}", RED)

    def _banner(self, text: str | None, color: str = RED) -> None:
        self.banner.setVisible(bool(text))
        if text:
            self.banner.setText(text)
            self.banner.setStyleSheet(f"background:{color}; color:#fff; padding:8px; border-radius:4px;")

    def _loaded(self, state) -> None:
        self.state = state
        self._banner(None)
        whos = sorted({e["cert"]["body"]["subject"] for b in state.blocks[1:] for e in b["block"]["entries"]})
        cur = self.who.currentData()
        self.who.blockSignals(True)
        self.who.clear()
        self.who.addItem("Anyone", None)
        for w in whos:
            self.who.addItem(w, w)
        i = self.who.findData(cur)
        self.who.setCurrentIndex(max(i, 0))
        self.who.blockSignals(False)
        self.summary.setText(f"{len(state.blocks) - 1} blocks, verified tip {state.tip_hash[:12]}")
        self.fill()

    @staticmethod
    def describe(r: dict) -> str:
        t = r.get("type")
        if t == "distribute":
            h = r["header"]
            return f"sent {h['filename']} to {', '.join(x['subject'] for x in h['recipients'])}"
        if t == "open":
            return f"decrypted the document (session {r['session_id'][:8]}, fingerprint {r['tag_commitment'][:12]}...)"
        if t == "event":
            return f"{r['event'].replace('_', ' ')}  {r.get('detail', '')}".strip()
        if t == "revoke":
            return f"revoked access for {r['subject']}"
        return t or "?"

    def fill(self) -> None:
        self.table.setRowCount(0)
        if not self.state:
            return
        kind, who = self.kind.currentData(), self.who.currentData()
        rows = []
        for b in self.state.blocks[1:]:
            for i, e in enumerate(b["block"]["entries"]):
                r = e["record"]
                subject = e["cert"]["body"]["subject"]
                if (kind and r.get("type") != kind) or (who and subject != who):
                    continue
                rows.append((b, i, e))
        rows.reverse()                                   # newest first
        self.table.setRowCount(len(rows))
        for row, (b, i, e) in enumerate(rows):
            r = e["record"]
            t = r.get("type", "?")
            vals = [str(b["block"]["height"]), iso(b["block"]["proposed_at"]), e["cert"]["body"]["subject"],
                    TYPE_NAMES.get(t, t), self.describe(r), str(len(b["qc"].get("votes", [])))]
            for col, v in enumerate(vals):
                it = QTableWidgetItem(v)
                if col == 3:
                    it.setForeground(QColor(TYPE_COLORS.get(t, GREY)))
                    f = it.font()
                    f.setBold(True)
                    it.setFont(f)
                it.setData(Qt.UserRole, (b, i))
                self.table.setItem(row, col, it)

    def show_detail(self) -> None:
        items = self.table.selectedItems()
        if not items:
            return
        b, i = items[0].data(Qt.UserRole)
        blk, qc = b["block"], b["qc"]
        e = blk["entries"][i]
        cert = e["cert"]["body"]
        votes = qc.get("votes", [])
        head = {k: v for k, v in blk.items() if k != "entries"}
        other = {k: v for k, v in e.items() if k not in ("record", "cert")}
        html = (f"<h3>Block {blk['height']} &middot; {esc(self.describe(e['record']))}</h3>"
                f"<p><b>Signed by</b> {esc(cert['subject'])} ({esc(cert.get('role', ''))}, certificate serial "
                f"{esc(cert.get('serial', ''))}) with their own ML-DSA-65 key.<br>"
                f"<b>Approved by</b> {len(votes)} of {len(self.win.network['nodes'])} nodes: "
                f"{', '.join(esc(v.get('node', '?')) for v in votes)} (quorum {self.win.network['quorum']}).<br>"
                f"<b>Block hash</b> <code>{esc(b['hash'])}</code></p>"
                f"<p><b>Signed record</b></p><pre>{esc(json.dumps(short(e['record']), indent=2))}</pre>"
                f"<p><b>Signature and other entry fields</b></p><pre>{esc(json.dumps(short(other, 48), indent=2))}</pre>"
                f"<p><b>Block header</b></p><pre>{esc(json.dumps(short(head), indent=2))}</pre>")
        self.detail.setHtml(html)


# ================================================================ sender
class SenderPage(Page):
    def __init__(self, win: "Console"):
        super().__init__("Sender",
                         "The document owner. The PDF is encrypted once (AES-256-GCM); the key is wrapped for each "
                         "recipient with ML-KEM-768 and partly split across the ledger nodes. The distribution is "
                         "signed by the sender and recorded on the ledger.")
        self.win = win
        g = QGroupBox("Send a document")
        f = QGridLayout(g)
        f.addWidget(QLabel("Document"), 0, 0)
        self.doc = QComboBox()
        f.addWidget(self.doc, 0, 1)
        f.addWidget(button("Add PDF...", "secondary", slot=self.add_pdf), 0, 2)
        f.addWidget(QLabel("Recipients"), 1, 0, Qt.AlignTop)
        rl = QHBoxLayout()
        self.checks = {}
        for name in win.ws["recipients"]:
            c = QCheckBox(name)
            c.setChecked(True)
            self.checks[name] = c
            rl.addWidget(c)
        rl.addStretch()
        f.addLayout(rl, 1, 1, 1, 2)
        f.addWidget(QLabel("Opens allowed per recipient"), 2, 0)
        self.opens = QSpinBox()
        self.opens.setRange(1, 100)
        self.opens.setValue(5)
        f.addWidget(self.opens, 2, 1, Qt.AlignLeft)
        f.addWidget(QLabel("Valid for (days)"), 3, 0)
        self.days = QSpinBox()
        self.days.setRange(1, 365)
        self.days.setValue(30)
        f.addWidget(self.days, 3, 1, Qt.AlignLeft)
        self.send_btn = button("Encrypt and send", "big", slot=self.send)
        f.addWidget(self.send_btn, 4, 1, Qt.AlignLeft)
        f.setColumnStretch(1, 1)
        self.lay.addWidget(g)

        r = QGroupBox("Revoke a recipient")
        rf = QGridLayout(r)
        rf.addWidget(QLabel("Package"), 0, 0)
        self.r_pkg = QComboBox()
        rf.addWidget(self.r_pkg, 0, 1)
        rf.addWidget(QLabel("Recipient"), 1, 0)
        self.r_who = QComboBox()
        self.r_who.addItems(list(win.ws["recipients"]))
        rf.addWidget(self.r_who, 1, 1, Qt.AlignLeft)
        rf.addWidget(QLabel("Reason"), 2, 0)
        self.r_reason = QLineEdit()
        self.r_reason.setPlaceholderText("optional, recorded on the ledger")
        rf.addWidget(self.r_reason, 2, 1)
        rf.addWidget(button("Revoke access", "danger", slot=self.revoke), 3, 1, Qt.AlignLeft)
        rf.setColumnStretch(1, 1)
        self.lay.addWidget(r)
        self.lay.addStretch()
        self.refresh_docs()

    def refresh_docs(self) -> None:
        cur = self.doc.currentText()
        self.doc.clear()
        self.doc.addItems(sorted(p.name for p in (self.win.root / "docs").glob("*.pdf")))
        if cur:
            self.doc.setCurrentText(cur)

    def refresh_packages(self, pkgs: list[Path]) -> None:
        cur = self.r_pkg.currentText()
        self.r_pkg.clear()
        self.r_pkg.addItems([p.name for p in pkgs])
        if cur:
            self.r_pkg.setCurrentText(cur)

    def add_pdf(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Choose a PDF to send", "", "PDF files (*.pdf)")
        if not path:
            return
        dest = self.win.root / "docs" / Path(path).name
        if dest.exists() and dest.resolve() != Path(path).resolve():
            QMessageBox.warning(self, "Add PDF", f"A document called {dest.name} already exists in docs.")
            return
        if not dest.exists():
            dest.write_bytes(Path(path).read_bytes())
        self.refresh_docs()
        self.doc.setCurrentText(dest.name)

    def send(self) -> None:
        to = [n for n, c in self.checks.items() if c.isChecked()]
        if not self.doc.currentText() or not to:
            QMessageBox.warning(self, "Send", "Choose a document and at least one recipient.")
            return
        doc = self.win.root / "docs" / self.doc.currentText()
        out = self.win.root / "outbox" / (doc.stem + ".sanket")
        backup = None
        if out.exists():
            # keep the earlier package: leaks from its sessions can only be traced with it
            backup = out.with_name(f"{doc.stem}_{time.strftime('%Y%m%d-%H%M%S')}.sanket")
            out.rename(backup)
        self.send_btn.setEnabled(False)

        def done(code, _out):
            self.send_btn.setEnabled(True)
            if code != 0 and backup and not out.exists():
                backup.rename(out)
            elif backup:
                self.win.log(f"The earlier package was kept as {backup.name} (needed to trace leaks from its sessions)",
                             "send")
            self.win.refresh_packages()
        self.win.run_cli(["send", "--doc", str(doc), "--to", ",".join(to), "--max-opens", str(self.opens.value()),
                          "--days", str(self.days.value()), "--out", str(out)], "send", done)

    def revoke(self) -> None:
        if not self.r_pkg.currentText():
            return
        who = self.r_who.currentText()
        if QMessageBox.question(self, "Revoke", f"Revoke {who}'s access to {self.r_pkg.currentText()}?") != QMessageBox.Yes:
            return
        args = ["revoke", "--package", str(self.win.root / "outbox" / self.r_pkg.currentText()), "--subject", who]
        if self.r_reason.text().strip():
            args += ["--reason", self.r_reason.text().strip()]
        self.win.run_cli(args, "revoke")


# ================================================================ recipients
class RecipientsPage(Page):
    MODES = [("Open (secure, full screen)", []),
             ("Open windowed (no keyboard guard)", ["--windowed", "--no-guard"]),
             ("Open with recording allowed", ["--demo-recording"])]

    def __init__(self, win: "Console"):
        super().__init__("Recipients",
                         "Each recipient on their own laptop, with keys on their own pendrive. Opening asks for "
                         "their passphrase, signs a decryption record and waits for the ledger quorum; only then "
                         "does the document appear, watermarked for this session only.")
        self.win = win
        self.warned = False
        row = QHBoxLayout()
        row.addWidget(QLabel("Package"))
        self.pkg = QComboBox()
        self.pkg.setMinimumWidth(260)
        row.addWidget(self.pkg)
        row.addStretch()
        self.lay.addLayout(row)
        cards = QHBoxLayout()
        for name, info in win.ws["recipients"].items():
            c = QFrame()
            c.setObjectName("card")
            v = QVBoxLayout(c)
            t = QLabel(name.capitalize())
            t.setStyleSheet("font-size:17px; font-weight:600;")
            v.addWidget(t)
            m = QLabel(f"Keys on: {info['dir']}<br>Demo passphrase: <code>{esc(info['passphrase'])}</code>")
            m.setTextInteractionFlags(Qt.TextSelectableByMouse)
            m.setObjectName("muted")
            v.addWidget(m)
            for i, (label, flags) in enumerate(self.MODES):
                v.addWidget(button(label, None if i == 0 else "secondary",
                                   slot=lambda _=False, n=name, f=flags: self.open(n, f)))
            v.addStretch()
            cards.addWidget(c)
        self.lay.addLayout(cards)
        tips = QLabel("<b>Filming tip:</b> the secure viewer is excluded from screen capture, so a screen recorder "
                      "shows it as black. Film the laptop screen with a phone, or use <i>recording allowed</i> "
                      "(this is logged on the ledger and shown on screen).<br>"
                      "<b>Closing:</b> use the red <i>Close document</i> button. Other ways out are blocked and logged. "
                      "Ctrl+Alt+Del always works.")
        tips.setWordWrap(True)
        tips.setObjectName("muted")
        self.lay.addWidget(tips)
        self.lay.addStretch()

    def refresh_packages(self, pkgs: list[Path]) -> None:
        cur = self.pkg.currentText()
        self.pkg.clear()
        self.pkg.addItems([p.name for p in pkgs])
        if cur:
            self.pkg.setCurrentText(cur)

    def open(self, name: str, flags: list[str]) -> None:
        if not self.pkg.currentText():
            QMessageBox.information(self, "Open", "Nothing has been sent yet. Use the Sender page first.")
            return
        if not flags and not self.warned:
            self.warned = True
            if QMessageBox.question(self, "Secure viewer",
                                    "The secure viewer runs full screen and blocks Alt+Tab, Alt+F4, the Windows key "
                                    "and Print Screen.\n\nClose it with the red \"Close document\" button. "
                                    "Ctrl+Alt+Del always works.\n\nOpen it now?") != QMessageBox.Yes:
                return
        args = ["open", "--as", name, "--package", str(self.win.root / "outbox" / self.pkg.currentText()), *flags]
        self.win.run_cli(args, f"viewer:{name}", keep=self.win.viewer_procs)


# ================================================================ forensic lab
class LeakList(QListWidget):
    dropped = Signal(list)

    def __init__(self):
        super().__init__()
        self.setViewMode(QListView.IconMode)
        self.setIconSize(QSize(130, 130))
        self.setGridSize(QSize(160, 175))
        self.setResizeMode(QListView.Adjust)
        self.setMovement(QListView.Static)
        self.setWordWrap(True)
        self.setAcceptDrops(True)
        self.setDragEnabled(False)

    def dragEnterEvent(self, ev):
        if ev.mimeData().hasUrls():
            ev.acceptProposedAction()

    def dragMoveEvent(self, ev):
        if ev.mimeData().hasUrls():
            ev.acceptProposedAction()

    def dropEvent(self, ev):
        paths = [u.toLocalFile() for u in ev.mimeData().urls() if u.isLocalFile()]
        if paths:
            self.dropped.emit(paths)
            ev.acceptProposedAction()


class Bridge(QObject):
    progress = Signal(str)


class ForensicsPage(Page):
    def __init__(self, win: "Console"):
        super().__init__("Forensic lab",
                         "Investigators with a leaked screenshot or photo. The watermark is read in an isolated, "
                         "network-disabled worker, looked up on every ledger node, and turned into evidence that "
                         "anyone can re-check offline with only the CA public key.")
        self.win = win
        self.report = None
        self.bridge = Bridge()
        self.bridge.progress.connect(self._progress)
        split = QSplitter(Qt.Horizontal)

        left = QWidget()
        ll = QVBoxLayout(left)
        ll.setContentsMargins(0, 0, 8, 0)
        pr = QHBoxLayout()
        pr.addWidget(QLabel("Document package"))
        self.pkg = QComboBox()
        pr.addWidget(self.pkg, 1)
        ll.addLayout(pr)
        ll.addWidget(QLabel("Leaked copies (drop files here)"))
        self.list = LeakList()
        self.list.dropped.connect(self.add_files)
        self.list.itemDoubleClicked.connect(lambda _: self.trace())
        ll.addWidget(self.list, 1)
        br = QHBoxLayout()
        br.addWidget(button("Add file...", "secondary", slot=self.pick_files))
        br.addWidget(button("Open folder", "secondary",
                            slot=lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.leaks)))))
        br.addWidget(button("Refresh", "secondary", slot=self.refresh_leaks))
        ll.addLayout(br)
        self.trace_btn = button("Trace selected copy", "big", slot=self.trace)
        ll.addWidget(self.trace_btn)
        self.steps = QLabel()
        self.steps.setWordWrap(True)
        self.steps.setObjectName("muted")
        ll.addWidget(self.steps)

        hg = QGroupBox("Test harness (not part of the real system)")
        hl = QVBoxLayout(hg)
        n = QLabel("Performs a real, logged open and writes the watermarked page to disk, then makes a simulated "
                   "screenshot, crop and phone photo from it. Use when you have no real photo to hand.")
        n.setWordWrap(True)
        n.setObjectName("muted")
        hl.addWidget(n)
        hr = QHBoxLayout()
        self.sim_who = QComboBox()
        self.sim_who.addItems(list(win.ws["recipients"]))
        hr.addWidget(QLabel("Leak as"))
        hr.addWidget(self.sim_who)
        self.sim_btn = button("Create sample leaks", "secondary", slot=self.simulate)
        hr.addWidget(self.sim_btn)
        hl.addLayout(hr)
        ll.addWidget(hg)
        split.addWidget(left)

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(8, 0, 0, 0)
        self.banner = QLabel("Select a leaked copy and press Trace.")
        self.banner.setWordWrap(True)
        self.banner.setTextFormat(Qt.RichText)
        self._set_banner("Select a leaked copy and press <b>Trace</b>.", GREY)
        rl.addWidget(self.banner)
        imgs = QHBoxLayout()
        self.img_leak, self.img_resid = QLabel(), QLabel()
        for lab, cap in ((self.img_leak, "Leaked copy"), (self.img_resid, "Recovered watermark signal")):
            box = QVBoxLayout()
            lab.setAlignment(Qt.AlignCenter)
            lab.setMinimumHeight(40)
            c = QLabel(cap)
            c.setObjectName("muted")
            c.setAlignment(Qt.AlignCenter)
            box.addWidget(lab)
            box.addWidget(c)
            imgs.addLayout(box)
        rl.addLayout(imgs)
        self.detail = QTextBrowser()
        rl.addWidget(self.detail, 1)
        bb = QHBoxLayout()
        self.open_report = button("Open full report", slot=self.show_report)
        self.verify_btn = button("Verify evidence offline", "secondary", slot=self.verify)
        self.open_case = button("Open case folder", "secondary", slot=self.show_case)
        for b in (self.open_report, self.verify_btn, self.open_case):
            b.setEnabled(False)
            bb.addWidget(b)
        bb.addStretch()
        rl.addLayout(bb)
        split.addWidget(right)
        split.setSizes([420, 700])
        self.lay.addWidget(split, 1)
        self.refresh_leaks()

    @property
    def leaks(self) -> Path:
        return self.win.root / "leaks"

    def refresh_packages(self, pkgs: list[Path]) -> None:
        cur = self.pkg.currentText()
        self.pkg.clear()
        self.pkg.addItems([p.name for p in pkgs])
        if cur:
            self.pkg.setCurrentText(cur)

    def refresh_leaks(self, select: str | None = None) -> None:
        cur = select or (self.list.currentItem().data(Qt.UserRole) if self.list.currentItem() else None)
        self.list.clear()
        files = sorted((p for p in self.leaks.iterdir() if p.is_file() and p.suffix.lower() in LEAK_EXT),
                       key=lambda p: p.stat().st_mtime, reverse=True) if self.leaks.exists() else []
        for p in files:
            it = QListWidgetItem(p.name)
            it.setData(Qt.UserRole, str(p))
            if p.suffix.lower() in IMAGE_EXT:
                it.setIcon(QIcon(thumb(p, 130)))
            else:
                it.setIcon(self.style().standardIcon(self.style().StandardPixmap.SP_FileIcon))
            self.list.addItem(it)
            if str(p) == cur:
                self.list.setCurrentItem(it)
        if not self.list.currentItem() and self.list.count():
            self.list.setCurrentRow(0)

    def add_files(self, paths: list[str]) -> None:
        self.leaks.mkdir(parents=True, exist_ok=True)
        last = None
        for s in paths:
            p = Path(s)
            if p.suffix.lower() not in LEAK_EXT or not p.is_file():
                continue
            dest = self.leaks / p.name
            if dest.resolve() != p.resolve():
                if dest.exists():
                    dest = self.leaks / f"{p.stem}_{time.strftime('%H%M%S')}{p.suffix}"
                dest.write_bytes(p.read_bytes())
            last = str(dest)
        self.refresh_leaks(last)

    def pick_files(self) -> None:
        paths, _ = QFileDialog.getOpenFileNames(self, "Choose leaked copies", "",
                                                "Images and PDFs (*.jpg *.jpeg *.png *.bmp *.webp *.tif *.tiff *.pdf)")
        if paths:
            self.add_files(paths)

    def _set_banner(self, html: str, color: str) -> None:
        self.banner.setText(html)
        self.banner.setStyleSheet(f"background:{color}; color:#fff; padding:12px 14px; border-radius:6px; "
                                  "font-size:15px;")

    @Slot(str)
    def _progress(self, msg: str) -> None:
        self.steps.setText(msg)
        self.win.log(msg, "trace")

    def trace(self) -> None:
        it = self.list.currentItem()
        if not it or not self.pkg.currentText():
            QMessageBox.information(self, "Trace", "Choose a leaked copy and a document package.")
            return
        from .forensics import investigate
        leak = Path(it.data(Qt.UserRole))
        pkg = self.win.root / "outbox" / self.pkg.currentText()
        try:
            original = self.win.root / "docs" / read_json(pkg)["header"]["filename"]
        except Exception as exc:
            QMessageBox.warning(self, "Trace", f"Cannot read {pkg.name}: {exc}")
            return
        if not original.exists():
            QMessageBox.warning(self, "Trace", f"The original {original.name} is not in {original.parent}.")
            return
        self.trace_btn.setEnabled(False)
        for b in (self.open_report, self.verify_btn, self.open_case):
            b.setEnabled(False)
        self.report = None
        self.img_leak.setPixmap(thumb(leak, 220) if leak.suffix.lower() in IMAGE_EXT else QPixmap())
        self.img_resid.clear()
        self.detail.clear()
        self._set_banner(f"Tracing <b>{esc(leak.name)}</b>...", BLUE)
        self.win.log(f"Tracing {leak.name} against {pkg.name}", "trace")
        self.win.relay.run(lambda: investigate(leak, pkg, original, self.win.root / "trust",
                                               self.win.root / "reports", log=self.bridge.progress.emit),
                           self._traced, self._trace_failed)

    def _trace_failed(self, err) -> None:
        self.trace_btn.setEnabled(True)
        self.steps.setText("")
        self._set_banner(f"<b>Trace failed</b><br>{esc(err)}", RED)
        self.win.log(f"Trace failed: {err}", "trace")

    def _traced(self, rep: dict) -> None:
        self.trace_btn.setEnabled(True)
        self.steps.setText("")
        self.report = rep
        case = Path(rep["case_dir"])
        for lab, name in ((self.img_leak, "leak.png"), (self.img_resid, "residual.png")):
            if (case / name).exists():
                lab.setPixmap(thumb(case / name, 220))
        self.open_report.setEnabled(True)
        self.open_case.setEnabled(True)
        if rep["result"] == "no_match":
            self._set_banner(f"<b style='font-size:20px'>NO MATCH</b><br>{esc(rep.get('message', ''))}", GREY)
            self.detail.setHtml("<p>The tool never guesses: when the watermark is too damaged to decode, or the copy "
                                "did not come from our viewer, it names nobody.</p>"
                                "<p>For photos: show one whole page, shoot straight on, fill the frame, use full "
                                "camera resolution, avoid glare and moire.</p>")
            self.win.log(f"NO MATCH: {rep.get('message', '')}", "trace")
            return
        self.verify_btn.setEnabled(bool(rep.get("evidence_bundle")))
        ok = rep["result"] == "match"
        who = rep["recipient"]
        self._set_banner(f"<b style='font-size:22px'>{'MATCH' if ok else 'MATCH, BUT SOME CHECKS FAILED'}: "
                         f"{esc(who.upper())}</b><br>This copy came from {esc(who)}'s session "
                         f"<code>{esc(rep['session_id'][:16])}</code>, opened {iso(rep['opened_at'])}, "
                         f"ledger block {rep['block_height']}.", GREEN if ok else AMBER)
        conf = rep["confidence"]
        hist = rep["history"]
        checks = "".join(f"<tr><td style='color:{GREEN if c['ok'] else RED}'><b>{'PASS' if c['ok'] else 'FAIL'}</b>"
                         f"</td><td>{esc(c['check'])}<br><span style='color:#5b6672'>{esc(c['detail'])}</span>"
                         f"</td></tr>" for c in rep["checks"])
        dist = hist.get("distribution")
        sessions = "".join(f"<li>{iso(s['time'])} &middot; session {s['session_id'][:8]} &middot; block {s['block']}"
                           f"{' &larr; <b>this leak</b>' if s['this_leak'] else ''}</li>" for s in hist["sessions"])
        events = "".join(f"<li>{iso(ev['time'])} &middot; {esc(ev['event'].replace('_', ' '))} "
                         f"{esc(ev.get('detail', ''))} (session {ev['session_id'][:8]})</li>" for ev in hist["events"])
        html = (f"<h3>Verification ({sum(c['ok'] for c in rep['checks'])} of {len(rep['checks'])} passed)</h3>"
                f"<table cellpadding='3'>{checks}</table>"
                f"<h3>Confidence</h3><p>Bit reliability {conf['mean_bit_reliability_z']} sd. "
                f"Chance of a false match: {esc(conf['chance_match_bound'])}.<br>"
                f"<span style='color:#5b6672'>{esc(conf['explanation'])}</span></p>"
                f"<h3>{esc(who)}'s record for this document</h3>"
                + (f"<p>Received it {iso(dist['time'])} with {esc(', '.join(dist['recipients']))}.</p>" if dist else "")
                + f"<p><b>Sessions</b></p><ul>{sessions or '<li>none</li>'}</ul>"
                f"<p><b>Signed viewer events</b> (risk score {hist['risk_score']})</p>"
                f"<ul>{events or '<li>none</li>'}</ul>")
        self.detail.setHtml(html)
        self.win.log(f"MATCH: {who}, session {rep['session_id'][:16]}, block {rep['block_height']}; "
                     f"{sum(c['ok'] for c in rep['checks'])}/{len(rep['checks'])} checks passed", "trace")

    def show_report(self) -> None:
        if self.report:
            QDesktopServices.openUrl(QUrl.fromLocalFile(self.report["report_html"]))

    def show_case(self) -> None:
        if self.report:
            QDesktopServices.openUrl(QUrl.fromLocalFile(self.report["case_dir"]))

    def verify(self) -> None:
        from .evidence import load_and_verify
        bundle = self.report and self.report.get("evidence_bundle")
        if not bundle:
            return
        ca = str(self.win.root / "trust" / "ca_public.json")
        self.win.log(f"Verifying {bundle} offline with only the CA public key", "verify")
        self.win.relay.run(lambda: load_and_verify(bundle, ca), self._verified,
                           lambda e: QMessageBox.warning(self, "Verify evidence", str(e)))

    def _verified(self, checks) -> None:
        ok = all(c[1] for c in checks)
        for name, passed, detail in checks:
            self.win.log(f"[{'PASS' if passed else 'FAIL'}] {name}: {detail}", "verify")
        box = QMessageBox(self)
        box.setWindowTitle("Offline verification")
        box.setIcon(QMessageBox.Information if ok else QMessageBox.Warning)
        box.setText(f"<b>{sum(c[1] for c in checks)} of {len(checks)} checks passed</b> using only the evidence file "
                    "and the CA public key. No ledger node or operator had to be trusted.")
        box.setInformativeText("<br>".join(f"{'&#10004;' if p else '&#10008;'} {esc(n)}" for n, p, _ in checks))
        box.exec()

    def simulate(self) -> None:
        if not self.pkg.currentText():
            QMessageBox.information(self, "Sample leaks", "Nothing has been sent yet. Use the Sender page first.")
            return
        who = self.sim_who.currentText()
        self.sim_btn.setEnabled(False)

        def made(code, _out):
            self.sim_btn.setEnabled(True)
            self.refresh_leaks()

        def opened(code, _out):
            if code != 0:
                self.sim_btn.setEnabled(True)
                return
            self.win.run(child_python(), ["-u", str(ROOT / "scripts" / "make_test_leaks.py"), str(self.leaks)],
                         "harness", made)
        self.win.run_cli(["simulate-open", "--as", who, "--package",
                          str(self.win.root / "outbox" / self.pkg.currentText())], "harness", opened)


# ================================================================ main window
class Console(QMainWindow):
    def __init__(self, root: Path):
        super().__init__()
        from .workspace import load_workspace
        self.root = root
        self.ws = load_workspace(root)
        self.ca_public = read_json(root / "trust" / "ca_public.json")
        self.network = load_network(root / "trust" / "network.json", self.ca_public)
        self.relay = Relay()
        self.node_procs: dict[str, QProcess] = {}
        self.viewer_procs: dict[str, QProcess] = {}
        self._partial: dict[int, str] = {}
        self._polling = False
        self._last_tips = None
        self.status: dict = {}

        self.setWindowTitle("Sanket demo console")
        self.resize(1320, 840)
        self.setMinimumSize(1060, 700)
        central = QWidget()
        outer = QVBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        bar = QFrame()
        bar.setObjectName("topbar")
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(18, 10, 18, 10)
        brand = QLabel("Sanket")
        brand.setObjectName("brand")
        bl.addWidget(brand)
        sub = QLabel("demo console: plays every party on one laptop. In real use each role is a different person "
                     "on a different machine.")
        sub.setObjectName("topnote")
        bl.addWidget(sub, 1)
        self.health = QLabel()
        bl.addWidget(self.health)
        outer.addWidget(bar)

        body = QHBoxLayout()
        body.setSpacing(0)
        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setFixedWidth(200)
        self.nav.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.stack = QStackedWidget()
        self.network_page = NetworkPage(self)
        self.explorer = ExplorerPage(self)
        self.sender = SenderPage(self)
        self.recipients = RecipientsPage(self)
        self.forensics = ForensicsPage(self)
        for name, page in (("Ledger network", self.network_page), ("Ledger explorer", self.explorer),
                           ("Sender", self.sender), ("Recipients", self.recipients),
                           ("Forensic lab", self.forensics)):
            self.nav.addItem(name)
            self.stack.addWidget(page)
        self.nav.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav.setCurrentRow(0)
        body.addWidget(self.nav)
        body.addWidget(self.stack, 1)
        outer.addLayout(body, 1)
        self.setCentralWidget(central)

        dock = QDockWidget("Activity", self)
        dock.setFeatures(QDockWidget.DockWidgetMovable | QDockWidget.DockWidgetFloatable)
        dw = QWidget()
        dl = QVBoxLayout(dw)
        dl.setContentsMargins(6, 0, 6, 6)
        self.logview = QPlainTextEdit()
        self.logview.setObjectName("log")
        self.logview.setReadOnly(True)
        self.logview.setMaximumBlockCount(5000)
        dl.addWidget(self.logview)
        dock.setWidget(dw)
        self.addDockWidget(Qt.BottomDockWidgetArea, dock)
        self.resizeDocks([dock], [170], Qt.Vertical)

        self.refresh_packages()
        self.log(f"Workspace {root}  -  network {self.network['network_id']}, "
                 f"quorum {self.network['quorum']} of {len(self.network['nodes'])}", "console")
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.poll)
        self.timer.start(1500)
        self.poll()
        QTimer.singleShot(300, self.explorer.refresh)

    # ------------------------------------------------------------ activity log and processes
    def log(self, text: str, tag: str = "") -> None:
        stamp = time.strftime("%H:%M:%S")
        for line in text.splitlines() or [""]:
            self.logview.appendPlainText(f"{stamp}  {('[' + tag + ']').ljust(14)} {line}")

    def run_cli(self, args: list[str], tag: str, done=None, keep: dict | None = None) -> QProcess:
        return self.run(child_python(), ["-u", "-m", "sanket", "--ws", str(self.root), *args], tag, done, keep)

    def run(self, program: str, args: list[str], tag: str, done=None, keep: dict | None = None) -> QProcess:
        p = QProcess(self)
        p.setProgram(program)
        p.setArguments(args)
        p.setWorkingDirectory(str(ROOT))
        p.setProcessChannelMode(QProcess.ProcessChannelMode.MergedChannels)
        env = QProcessEnvironment.systemEnvironment()
        env.insert("PYTHONUNBUFFERED", "1")
        env.insert("PYTHONIOENCODING", "utf-8")
        env.insert("SANKET_EXIT_WITH_PARENT", "1")      # nodes stop if the console exits, even if it crashes
        p.setProcessEnvironment(env)
        out: list[str] = []
        key = id(p)
        self._partial[key] = ""

        def read():
            try:
                raw = bytes(p.readAllStandardOutput().data())
            except RuntimeError:              # process object already gone (window closing)
                return
            data = self._partial.get(key, "") + raw.decode("utf-8", "replace")
            *lines, self._partial[key] = data.replace("\r\n", "\n").split("\n")
            for line in lines:
                out.append(line)
                self.log(line, tag)

        def finished(code, _status):
            if key not in self._partial:
                return
            read()
            if self._partial.get(key):
                out.append(self._partial[key])
                self.log(self._partial[key], tag)
            self._partial.pop(key, None)
            if keep is not None:
                for k, v in list(keep.items()):
                    if v is p:
                        del keep[k]
            if code != 0:
                self.log(f"exited with code {code}", tag)
            if done:
                done(code, "\n".join(out))
            p.deleteLater()

        def failed(err):
            if err == QProcess.ProcessError.FailedToStart:
                self.log(f"could not start {program}", tag)
        p.readyReadStandardOutput.connect(read)
        p.finished.connect(finished)
        p.errorOccurred.connect(failed)
        if keep is not None:
            keep[tag] = p
        self.log("$ sanket " + " ".join(args[5:]) if args[:3] == ["-u", "-m", "sanket"]
                 else "$ " + " ".join(Path(a).name if i == 1 else a for i, a in enumerate(args)), tag)
        p.start()
        return p

    # ------------------------------------------------------------ packages
    def packages(self) -> list[Path]:
        pkgs = sorted((self.root / "outbox").glob("*.sanket"), key=lambda p: p.stat().st_mtime, reverse=True)
        pkgs.sort(key=lambda p: "_" in p.stem)            # current packages first, kept older ones after
        return pkgs

    def refresh_packages(self) -> None:
        pkgs = self.packages()
        for page in (self.sender, self.recipients, self.forensics):
            page.refresh_packages(pkgs)

    # ------------------------------------------------------------ nodes
    def poll(self) -> None:
        if self._polling:
            return
        from .ledger.client import LedgerClient
        self._polling = True
        self.relay.run(LedgerClient(self.network, timeout=3).status_all, self._polled,
                       lambda e: setattr(self, "_polling", False))

    def _polled(self, status: dict) -> None:
        self._polling = False
        self.status = status
        self.network_page.update_status(status)
        up = [s for s in status.values() if "error" not in s]
        good = [s for s in up if s.get("self_check") == "ok"]
        q = self.network["quorum"]
        color = GREEN if len(good) >= q else RED
        self.health.setText(f"<span style='color:{color}'>&#9679;</span> {len(good)} of {len(status)} nodes healthy "
                            f"&middot; {'can' if len(good) >= q else 'CANNOT'} reach quorum ({q})")
        tips = tuple(sorted((nid, s.get("height"), s.get("tip_hash")) for nid, s in status.items()))
        if tips != self._last_tips:
            self._last_tips = tips
            if up:
                self.explorer.refresh()

    def _is_up(self, nid: str) -> bool:
        s = self.status.get(nid)
        return bool(s) and "error" not in s

    def start_node(self, nid: str) -> None:
        if nid in self.node_procs:
            return
        if self._is_up(nid):
            QMessageBox.information(self, "Start node", f"{nid} is already running outside this console.")
            return
        self.run_cli(["node", "--id", nid], nid, keep=self.node_procs)
        self.network_page.cards[nid].update_state(None)

    def stop_node(self, nid: str, wait: bool = False) -> bool:
        p = self.node_procs.get(nid)
        if p is None:
            if self._is_up(nid):
                QMessageBox.information(self, "Stop node",
                                        f"{nid} was started outside this console (for example by a terminal running "
                                        "start-nodes). Close that terminal to stop it, then start the nodes here.")
            return False
        self.log(f"stopping {nid}", nid)
        p.kill()
        if wait:
            p.waitForFinished(5000)
        self.status[nid] = {"error": "stopped"}          # don't let the last poll make it look still running
        return True

    def start_all(self) -> None:
        for n in self.network["nodes"]:
            if n["id"] not in self.node_procs and not self._is_up(n["id"]):
                self.start_node(n["id"])

    def stop_all(self) -> None:
        external = [n["id"] for n in self.network["nodes"] if n["id"] not in self.node_procs and self._is_up(n["id"])]
        for nid in list(self.node_procs):
            self.stop_node(nid)
        if external:
            QMessageBox.information(self, "Stop nodes", f"{', '.join(external)} were started outside this console. "
                                    "Close the terminal running them to stop them.")

    def restart_node(self, nid: str) -> None:
        if nid not in self.node_procs and self._is_up(nid):
            self.stop_node(nid)                 # explains why it can't
            return
        if nid in self.node_procs:
            self.stop_node(nid, wait=True)
        QTimer.singleShot(500, lambda: self.start_node(nid))

    def rebuild_node(self, nid: str) -> None:
        if nid not in self.node_procs and self._is_up(nid):
            self.stop_node(nid)
            return
        if QMessageBox.question(self, "Rebuild node",
                                f"Stop {nid}, set its damaged database aside (kept as evidence) and let it re-download "
                                "every block from its peers? Each block's quorum signatures are checked on the way "
                                "in.") != QMessageBox.Yes:
            return
        if nid in self.node_procs:
            self.stop_node(nid, wait=True)
        db = self.root / self.ws["nodes"][nid]["dir"] / "ledger.sqlite"
        stamp = time.strftime("%Y%m%d-%H%M%S")
        # the venv launcher's python child can hold the file for a moment after the launcher is killed
        deadline = time.time() + 10
        for suffix in ("", "-journal", "-wal", "-shm"):
            p = Path(str(db) + suffix)
            while p.exists():
                try:
                    p.rename(Path(f"{db}.tampered-{stamp}{suffix}"))
                except PermissionError:
                    if time.time() > deadline:
                        QMessageBox.warning(self, "Rebuild node", f"{p.name} is still in use by another program. "
                                            f"Make sure {nid} is stopped, then try again.")
                        return
                    QApplication.processEvents()
                    time.sleep(0.25)
        self.log(f"{nid}: damaged database kept as {db.name}.tampered-{stamp}; restarting to sync from peers", nid)
        QTimer.singleShot(500, lambda: self.start_node(nid))

    # ------------------------------------------------------------ shutdown
    def closeEvent(self, ev) -> None:
        running = list(self.node_procs) + list(self.viewer_procs)
        if running and QMessageBox.question(
                self, "Close console", f"Closing the console stops what it started ({', '.join(running)}). "
                                       "Close?") != QMessageBox.Yes:
            ev.ignore()
            return
        self.timer.stop()
        for p in list(self.node_procs.values()) + list(self.viewer_procs.values()):
            p.kill()
            p.waitForFinished(3000)
        ev.accept()


def _palette() -> QPalette:
    pal = QPalette()
    for role, color in ((QPalette.Window, "#f4f6f7"), (QPalette.WindowText, "#1b2430"), (QPalette.Base, "#ffffff"),
                        (QPalette.AlternateBase, "#f4f6f7"), (QPalette.Text, "#1b2430"), (QPalette.Button, "#ffffff"),
                        (QPalette.ButtonText, "#1b2430"), (QPalette.Highlight, BLUE),
                        (QPalette.HighlightedText, "#ffffff"), (QPalette.ToolTipBase, "#ffffff"),
                        (QPalette.ToolTipText, "#1b2430"), (QPalette.PlaceholderText, "#8a96a3")):
        pal.setColor(role, QColor(color))
    return pal


def run_console(ws: str | Path = "demo") -> int:
    for name in ("stdout", "stderr"):                  # pythonw has no console; library code may print
        if getattr(sys, name) is None:
            setattr(sys, name, open(os.devnull, "w"))
    root = Path(ws)
    if not (root / "workspace.json").exists() and not root.is_absolute() and (ROOT / root / "workspace.json").exists():
        root = ROOT / root
    root = root.resolve()
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyle("Fusion")
    app.setPalette(_palette())
    app.setStyleSheet(STYLE)
    app.setFont(QFont("Segoe UI", 10))
    if not (root / "workspace.json").exists():
        if QMessageBox.question(None, "Sanket", f"There is no demo workspace in {root}.\n\n"
                                "Create one now (CA, 4 ledger nodes, sender, alice/bob/carol, sample PDF)?") \
                != QMessageBox.Yes:
            return 1
        QApplication.setOverrideCursor(Qt.WaitCursor)
        res = subprocess.run([sys.executable, "-m", "sanket", "--ws", str(root), "setup-demo"], cwd=str(ROOT),
                             capture_output=True, text=True,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        QApplication.restoreOverrideCursor()
        if res.returncode != 0:
            QMessageBox.critical(None, "Sanket", f"Setup failed:\n\n{res.stdout}\n{res.stderr}")
            return 1
    try:
        win = Console(root)
    except SanketError as exc:
        QMessageBox.critical(None, "Sanket", str(exc))
        return 1
    win.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(run_console(sys.argv[1] if len(sys.argv) > 1 else "demo"))
