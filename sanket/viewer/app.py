"""The secure sandbox viewer (PySide6 desktop app).

* decrypts only in memory; never saves, prints or copies
* full-screen kiosk; content is hidden whenever the window loses focus
* Windows: window excluded from screenshots/recordings, keyboard guard active
* every suspicious action becomes a signed event on the ledger
"""
from __future__ import annotations

import gc
import queue
import sys
import threading
import time
from pathlib import Path

from PySide6.QtCore import QObject, Qt, QTimer, Signal
from PySide6.QtGui import QFont, QGuiApplication, QImage, QKeySequence, QPixmap
from PySide6.QtWidgets import (QApplication, QDialog, QFrame, QHBoxLayout, QLabel, QLineEdit, QMessageBox,
                               QPushButton, QScrollArea, QStackedWidget, QVBoxLayout, QWidget)

from .. import render, watermark
from ..identity import load_identity, load_network
from ..package import verify_package
from ..session import Session, log_event, open_document
from ..util import SanketError, iso, read_json
from .winguard import IS_WINDOWS, KeyboardGuard, set_capture_protection

STYLE = """
QWidget { font-family: 'Segoe UI', 'Noto Sans', sans-serif; font-size: 14px; color: #1b2430; }
QDialog, #unlock { background: #f4f6f7; }
QLineEdit { padding: 8px; border: 1px solid #b8c1c9; border-radius: 4px; background: #fff; }
QPushButton { padding: 8px 16px; border-radius: 4px; border: 1px solid #1d5a86; background: #1d5a86; color: #fff; }
QPushButton:disabled { background: #9fb3c3; border-color: #9fb3c3; }
QPushButton#secondary { background: transparent; color: #1d5a86; }
#bar { background: #16202a; }
#bar QLabel { color: #e9eef2; }
#bar QPushButton { background: #a4271f; border-color: #a4271f; }
#pages { background: #5b6570; }
#notice { color: #5b6672; font-size: 13px; }
#warn { color: #f0b35a; }
#paused { background: #16202a; color: #e9eef2; font-size: 20px; }
"""


class Bridge(QObject):
    progress = Signal(str)
    opened = Signal(object, object)   # session, list of page images
    failed = Signal(str)


class EventLogger:
    """Signs and submits viewer events in the background so the UI never blocks."""

    def __init__(self, session: Session):
        self.session = session
        self.q: "queue.Queue[tuple[str, str] | None]" = queue.Queue()
        self.last: dict[str, float] = {}
        self.t = threading.Thread(target=self._run, daemon=True)
        self.t.start()

    def log(self, event: str, detail: str = "") -> None:
        if time.time() - self.last.get(event, 0) < 5:      # de-duplicate bursts
            return
        self.last[event] = time.time()
        self.q.put((event, detail))

    def _run(self):
        while True:
            item = self.q.get()
            if item is None:
                return
            try:
                res = log_event(self.session, *item)
                print(f"[viewer] event '{item[0]}' signed and committed in block {res['block']['height']}", flush=True)
            except Exception as exc:
                print(f"[viewer] could not log event {item[0]}: {exc}", flush=True)

    def close(self, timeout: float = 8.0) -> None:
        self.q.put(None)
        self.t.join(timeout)


# ---------------------------------------------------------------- unlock dialog
class UnlockDialog(QDialog):
    def __init__(self, package_path: Path, pendrive: Path, trust_dir: Path, passphrase: str | None):
        super().__init__()
        self.setObjectName("unlock")
        self.setWindowTitle("Secure document viewer")
        self.setMinimumWidth(520)
        self.package_path, self.pendrive, self.trust_dir = package_path, pendrive, trust_dir
        self.result_session = None
        self.result_pages = None
        self.bridge = Bridge()
        self.bridge.progress.connect(self._progress)
        self.bridge.opened.connect(self._opened)
        self.bridge.failed.connect(self._failed)

        self.ca_public = read_json(trust_dir / "ca_public.json")
        self.network = load_network(trust_dir / "network.json", self.ca_public)
        self.pkg = read_json(package_path)
        header = verify_package(self.pkg, self.ca_public)
        who = read_json(pendrive / "public.json")["name"]

        lay = QVBoxLayout(self)
        lay.setContentsMargins(28, 24, 28, 24)
        lay.setSpacing(12)
        title = QLabel(header["filename"])
        f = QFont()
        f.setPointSize(15)
        f.setBold(True)
        title.setFont(f)
        lay.addWidget(title)
        lay.addWidget(QLabel(f"From {header['sender_cert']['body']['subject']}  ·  sent {iso(header['created_at'])}"))
        lay.addWidget(QLabel(f"Opening as <b>{who}</b> (key from {pendrive.name})"))
        notice = QLabel("Opening this document is signed with your post-quantum key and recorded on the "
                        "offline ledger before it unlocks. Your copy carries an invisible mark unique to this "
                        "session.")
        notice.setObjectName("notice")
        notice.setWordWrap(True)
        lay.addWidget(notice)
        self.pw = QLineEdit()
        self.pw.setEchoMode(QLineEdit.Password)
        self.pw.setPlaceholderText("Key passphrase")
        if passphrase:
            self.pw.setText(passphrase)
        lay.addWidget(self.pw)
        self.status = QLabel("")
        self.status.setObjectName("notice")
        self.status.setWordWrap(True)
        lay.addWidget(self.status)
        row = QHBoxLayout()
        row.addStretch(1)
        cancel = QPushButton("Cancel")
        cancel.setObjectName("secondary")
        cancel.clicked.connect(self.reject)
        self.go = QPushButton("Sign and open")
        self.go.clicked.connect(self._start)
        self.go.setDefault(True)
        row.addWidget(cancel)
        row.addWidget(self.go)
        lay.addLayout(row)

    def _start(self):
        try:
            identity = load_identity(self.pendrive, self.pw.text())
        except SanketError as exc:
            self.status.setText(str(exc))
            return
        self.go.setEnabled(False)
        self.pw.setEnabled(False)
        threading.Thread(target=self._work, args=(identity,), daemon=True).start()

    def _work(self, identity):
        try:
            s = open_document(self.pkg, identity, self.network, self.ca_public, progress=self.bridge.progress.emit)
            self.bridge.progress.emit("Rendering pages and adding your session's invisible mark")
            pages = [watermark.embed(b, s.doc_id, i, s.tag) for i, b in enumerate(render.base_pages(s.plaintext))]
            self.bridge.opened.emit(s, pages)
        except SanketError as exc:
            msg = str(exc)
            if "quorum" in msg or "key shares" in msg:
                msg += ("\n\nThe ledger could not record this opening, so the document stays locked "
                        "(no log, no key). Check that the ledger nodes are running.")
            self.bridge.failed.emit(msg)
        except Exception as exc:
            self.bridge.failed.emit(f"Unexpected error: {exc}")

    def _progress(self, msg):
        self.status.setText(msg + " ...")

    def _opened(self, session, pages):
        self.result_session, self.result_pages = session, pages
        self.accept()

    def _failed(self, msg):
        self.status.setText("")
        self.go.setEnabled(True)
        self.pw.setEnabled(True)
        QMessageBox.critical(self, "Could not open", msg)


# ---------------------------------------------------------------- viewer window
class ViewerWindow(QWidget):
    def __init__(self, session: Session, pages, kiosk: bool, guard: bool, demo_recording: bool):
        super().__init__()
        self.session, self.pages, self.kiosk = session, pages, kiosk
        self.events = EventLogger(session)
        self.guard = KeyboardGuard() if (guard and IS_WINDOWS) else None
        self.demo_recording = demo_recording
        self.allow_close = False
        self.setWindowTitle(f"{session.filename} - secure viewer")
        self.setContextMenuPolicy(Qt.NoContextMenu)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)
        bar = QFrame()
        bar.setObjectName("bar")
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(18, 10, 18, 10)
        info = QLabel(f"<b>{session.filename}</b>   ·   opened by {session.identity.name}   ·   session "
                      f"{session.session_id[:8]}   ·   ledger block {session.block_height} "
                      f"({session.votes} node signatures)")
        bl.addWidget(info)
        bl.addStretch(1)
        self.warn = QLabel("")
        self.warn.setObjectName("warn")
        bl.addWidget(self.warn)
        close = QPushButton("Close document")
        close.clicked.connect(self._close_clicked)
        bl.addWidget(close)
        outer.addWidget(bar)

        self.stack = QStackedWidget()
        self.scroll = QScrollArea()
        self.scroll.setObjectName("pages")
        self.scroll.setWidgetResizable(True)
        self.scroll.setAlignment(Qt.AlignHCenter)
        holder = QWidget()
        holder.setObjectName("pages")
        self.page_layout = QVBoxLayout(holder)
        self.page_layout.setContentsMargins(24, 24, 24, 24)
        self.page_layout.setSpacing(18)
        self.labels = []
        for _ in pages:
            lab = QLabel()
            lab.setAlignment(Qt.AlignHCenter)
            self.labels.append(lab)
            self.page_layout.addWidget(lab)
        self.scroll.setWidget(holder)
        paused = QLabel("Viewer paused.\nReturn to this window to continue reading.")
        paused.setObjectName("paused")
        paused.setAlignment(Qt.AlignCenter)
        self.stack.addWidget(self.scroll)
        self.stack.addWidget(paused)
        outer.addWidget(self.stack, 1)

        self._last_width = 0
        self.guard_timer = QTimer(self)
        self.guard_timer.timeout.connect(self._drain_guard)
        self.guard_timer.start(200)
        QGuiApplication.instance().applicationStateChanged.connect(self._app_state)

    # -- display
    def showEvent(self, e):
        super().showEvent(e)
        QTimer.singleShot(0, self._protect)
        QTimer.singleShot(0, self._layout_pages)

    def _protect(self):
        if self.demo_recording:
            status = set_capture_protection(int(self.winId()), enable=False)
            self.warn.setText("DEMO RECORDING MODE (capture allowed)  ")
            self.events.log("capture_protection_unavailable", "demo recording mode")
        else:
            status = set_capture_protection(int(self.winId()))
            if status == "unavailable":
                self.warn.setText("Screenshot blocking not available on this OS  ")
                self.events.log("capture_protection_unavailable", sys.platform)
        if self.guard and not self.guard.install():
            self.warn.setText(self.warn.text() + "Keyboard guard failed  ")
        print(f"[viewer] capture protection: {status}; keyboard guard: {'on' if self.guard else 'off'}", flush=True)

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self._layout_pages()

    def _layout_pages(self):
        width = max(400, self.scroll.viewport().width() - 60)
        if abs(width - self._last_width) < 4:
            return
        self._last_width = width
        dpr = self.devicePixelRatioF()
        for lab, arr in zip(self.labels, self.pages):
            h, w = arr.shape[:2]
            img = QImage(arr.data, w, h, 3 * w, QImage.Format_RGB888).copy()
            target = min(int(width * dpr), w)
            pix = QPixmap.fromImage(img).scaledToWidth(target, Qt.SmoothTransformation)
            pix.setDevicePixelRatio(dpr)
            lab.setPixmap(pix)

    # -- protections
    def _app_state(self, state):
        if state != Qt.ApplicationActive:
            self.stack.setCurrentIndex(1)                # hide content while another window has focus
            self.events.log("focus_lost", "viewer lost focus")
        else:
            self.stack.setCurrentIndex(0)

    def _drain_guard(self):
        if not self.guard:
            return
        while True:
            try:
                name, detail = self.guard.events.get_nowait()
            except queue.Empty:
                break
            self.events.log(name, detail)
            self.warn.setText(f"Blocked: {name.replace('_', ' ')}  ")

    def keyPressEvent(self, e):
        if e.key() == Qt.Key_Print:
            self.events.log("printscreen_key", "caught by viewer")
            return
        if e.matches(QKeySequence.Copy) or e.matches(QKeySequence.Print) or e.matches(QKeySequence.Save) \
                or e.matches(QKeySequence.SelectAll):
            return
        super().keyPressEvent(e)

    def keyReleaseEvent(self, e):
        if e.key() == Qt.Key_Print:
            self.events.log("printscreen_key", "caught by viewer")
            return
        super().keyReleaseEvent(e)

    def closeEvent(self, e):
        if not self.allow_close:
            self.events.log("close_attempt", "window close requested")
            e.ignore()
            return
        super().closeEvent(e)

    def _close_clicked(self):
        self.events.log("closed", "closed by recipient")
        self.allow_close = True
        if self.guard:
            self.guard.uninstall()
        for lab in self.labels:
            lab.clear()
        self.pages.clear()
        self.session.plaintext = b""
        gc.collect()
        self.events.close()
        self.close()
        QApplication.instance().quit()


def run_viewer(package_path, pendrive, trust_dir, passphrase=None, kiosk=True, guard=True,
               demo_recording=False) -> int:
    app = QApplication.instance() or QApplication(sys.argv)
    app.setStyleSheet(STYLE)
    try:
        dlg = UnlockDialog(Path(package_path), Path(pendrive), Path(trust_dir), passphrase)
    except SanketError as exc:
        QMessageBox.critical(None, "Cannot open package", str(exc))
        return 2
    if dlg.exec() != QDialog.Accepted:
        return 1
    win = ViewerWindow(dlg.result_session, dlg.result_pages, kiosk, guard, demo_recording)
    if kiosk:
        win.setWindowFlags(Qt.FramelessWindowHint | Qt.WindowStaysOnTopHint)
        win.showFullScreen()
    else:
        win.resize(1100, 850)
        win.show()
    return app.exec()
