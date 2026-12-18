"""Windows-only protections for the viewer window (safe no-ops on other systems).

1. Capture protection: SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) makes the
   window appear black/empty in screenshots, Snipping Tool, screen recorders and
   screen sharing (Windows 10 2004+). Falls back to WDA_MONITOR on older builds.
2. Keyboard guard: a low-level keyboard hook, active only while the viewer runs,
   that swallows PrintScreen, the Windows key (so Win+Shift+S cannot start a
   snip), Alt+Tab, Alt+Esc, Ctrl+Esc and Alt+F4, and reports every attempt so
   it can be signed and written to the ledger.
Neither can stop a camera pointed at the screen; that is what the watermark is for.
"""
from __future__ import annotations

import queue
import sys

IS_WINDOWS = sys.platform == "win32"

WDA_MONITOR = 0x01
WDA_EXCLUDEFROMCAPTURE = 0x11


def set_capture_protection(hwnd: int, enable: bool = True) -> str:
    """Returns 'excluded', 'monitor-only', 'disabled' or 'unavailable'."""
    if not IS_WINDOWS:
        return "unavailable"
    import ctypes
    from ctypes import wintypes
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    user32.SetWindowDisplayAffinity.argtypes = [wintypes.HWND, wintypes.DWORD]
    user32.SetWindowDisplayAffinity.restype = wintypes.BOOL
    if not enable:
        user32.SetWindowDisplayAffinity(hwnd, 0)
        return "disabled"
    if user32.SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE):
        return "excluded"
    if user32.SetWindowDisplayAffinity(hwnd, WDA_MONITOR):
        return "monitor-only"
    return "unavailable"


class KeyboardGuard:
    """Low-level keyboard hook. Events are put on `self.events` as (name, detail)."""

    VK_TAB, VK_SHIFT, VK_CONTROL, VK_ESCAPE = 0x09, 0x10, 0x11, 0x1B
    VK_SNAPSHOT, VK_LWIN, VK_RWIN, VK_F4, VK_S = 0x2C, 0x5B, 0x5C, 0x73, 0x53
    LLKHF_ALTDOWN = 0x20

    def __init__(self):
        self.events: "queue.SimpleQueue[tuple[str, str]]" = queue.SimpleQueue()
        self._hook = None
        self._proc = None
        self._win_held = False

    def install(self) -> bool:
        if not IS_WINDOWS:
            return False
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        LRESULT = ctypes.c_ssize_t

        class KBDLLHOOKSTRUCT(ctypes.Structure):
            _fields_ = [("vkCode", wintypes.DWORD), ("scanCode", wintypes.DWORD), ("flags", wintypes.DWORD),
                        ("time", wintypes.DWORD), ("dwExtraInfo", ctypes.c_size_t)]

        HOOKPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM)
        user32.SetWindowsHookExW.argtypes = [ctypes.c_int, HOOKPROC, wintypes.HINSTANCE, wintypes.DWORD]
        user32.SetWindowsHookExW.restype = wintypes.HHOOK
        user32.CallNextHookEx.argtypes = [wintypes.HHOOK, ctypes.c_int, wintypes.WPARAM, wintypes.LPARAM]
        user32.CallNextHookEx.restype = LRESULT
        user32.UnhookWindowsHookEx.argtypes = [wintypes.HHOOK]
        user32.GetAsyncKeyState.argtypes = [ctypes.c_int]
        user32.GetAsyncKeyState.restype = ctypes.c_short
        kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetModuleHandleW.restype = wintypes.HMODULE
        WM_KEYDOWN, WM_SYSKEYDOWN = 0x0100, 0x0104

        def pressed(vk):
            return bool(user32.GetAsyncKeyState(vk) & 0x8000)

        def proc(n_code, w_param, l_param):
            try:
                if n_code == 0:
                    kb = ctypes.cast(l_param, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                    vk, down = kb.vkCode, w_param in (WM_KEYDOWN, WM_SYSKEYDOWN)
                    alt = bool(kb.flags & self.LLKHF_ALTDOWN)
                    if vk in (self.VK_LWIN, self.VK_RWIN):
                        if down and not self._win_held:
                            self.events.put(("windows_key", "blocked"))
                        self._win_held = down
                        return 1
                    if vk == self.VK_SNAPSHOT:
                        if not down:           # PrintScreen often only sends key-up
                            self.events.put(("printscreen_key", "blocked"))
                        return 1
                    if vk == self.VK_S and down and self._win_held and pressed(self.VK_SHIFT):
                        self.events.put(("snip_shortcut", "Win+Shift+S blocked"))
                        return 1
                    if vk == self.VK_TAB and alt:
                        if down:
                            self.events.put(("alt_tab", "blocked"))
                        return 1
                    if vk == self.VK_ESCAPE and (alt or pressed(self.VK_CONTROL)):
                        return 1
                    if vk == self.VK_F4 and alt:
                        if down:
                            self.events.put(("close_attempt", "Alt+F4 blocked"))
                        return 1
            except Exception:
                pass
            return user32.CallNextHookEx(None, n_code, w_param, l_param)

        self._proc = HOOKPROC(proc)          # keep a reference or Windows calls freed memory
        self._user32 = user32
        self._hook = user32.SetWindowsHookExW(13, self._proc, kernel32.GetModuleHandleW(None), 0)
        return bool(self._hook)

    def uninstall(self) -> None:
        if self._hook:
            self._user32.UnhookWindowsHookEx(self._hook)
            self._hook = None
