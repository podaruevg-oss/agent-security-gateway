"""Separate Windows F12 listener process; observes keys and sends STOP only.

Live hook installation occurs only in run_listener(). Importing this module and
its pure event classifier is headless. No mouse/keyboard input API is used.
"""

import ctypes
from ctypes import wintypes
import os
import sys


WH_KEYBOARD_LL = 13
VK_F12 = 0x7B
HC_ACTION = 0
WM_KEYDOWN = 0x0100
WM_SYSKEYDOWN = 0x0104
WM_TIMER = 0x0113
WM_APP_STOP = 0x8001


def is_f12_keydown(code: int, message: int, vk_code: int) -> bool:
    return code == HC_ACTION and message in (WM_KEYDOWN, WM_SYSKEYDOWN) and vk_code == VK_F12


def dispatch_key_event(code: int, message: int, vk_code: int, signal_stop) -> bool:
    """Pure callback decision: signal only on F12 key-down; never send input."""
    if is_f12_keydown(code, message, vk_code):
        signal_stop()
        return True
    return False


class POINT(ctypes.Structure):
    _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]


class MSG(ctypes.Structure):
    _fields_ = [("hwnd", wintypes.HWND), ("message", wintypes.UINT),
                ("wParam", wintypes.WPARAM), ("lParam", wintypes.LPARAM),
                ("time", wintypes.DWORD), ("pt", POINT), ("lPrivate", wintypes.DWORD)]


class KBDLLHOOKSTRUCT(ctypes.Structure):
    _fields_ = [("vkCode", wintypes.DWORD), ("scanCode", wintypes.DWORD),
                ("flags", wintypes.DWORD), ("time", wintypes.DWORD),
                ("dwExtraInfo", ctypes.c_size_t)]


def run_listener(connection, shutdown_event) -> None:
    """Install a low-level hook and pump this process's own message queue."""
    if sys.platform != "win32":
        raise RuntimeError("Interactive Windows desktop required")
    user = ctypes.WinDLL("user32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    hook_proc_type = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int,
                                        wintypes.WPARAM, wintypes.LPARAM)
    user.SetWindowsHookExW.argtypes = [ctypes.c_int, hook_proc_type,
                                       wintypes.HINSTANCE, wintypes.DWORD]
    user.SetWindowsHookExW.restype = wintypes.HANDLE
    user.CallNextHookEx.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                    wintypes.WPARAM, wintypes.LPARAM]
    user.CallNextHookEx.restype = ctypes.c_ssize_t
    user.UnhookWindowsHookEx.argtypes = [wintypes.HANDLE]
    user.UnhookWindowsHookEx.restype = wintypes.BOOL
    user.GetMessageW.argtypes = [ctypes.POINTER(MSG), wintypes.HWND,
                                 wintypes.UINT, wintypes.UINT]
    user.GetMessageW.restype = ctypes.c_int
    user.PeekMessageW.argtypes = [ctypes.POINTER(MSG), wintypes.HWND,
                                  wintypes.UINT, wintypes.UINT, wintypes.UINT]
    user.PeekMessageW.restype = wintypes.BOOL
    user.TranslateMessage.argtypes = [ctypes.POINTER(MSG)]
    user.DispatchMessageW.argtypes = [ctypes.POINTER(MSG)]
    user.SetTimer.argtypes = [wintypes.HWND, ctypes.c_size_t,
                              wintypes.UINT, ctypes.c_void_p]
    user.SetTimer.restype = ctypes.c_size_t
    user.KillTimer.argtypes = [wintypes.HWND, ctypes.c_size_t]
    user.PostThreadMessageW.argtypes = [wintypes.DWORD, wintypes.UINT,
                                        wintypes.WPARAM, wintypes.LPARAM]
    user.PostThreadMessageW.restype = wintypes.BOOL
    kernel.GetCurrentThreadId.restype = wintypes.DWORD
    kernel.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel.GetModuleHandleW.restype = wintypes.HMODULE

    thread_id = kernel.GetCurrentThreadId()
    pending_stop = False
    callback_fault = False
    sent_stop = False

    def callback(code, message, data):
        nonlocal pending_stop, callback_fault
        try:
            if code >= 0:
                key = ctypes.cast(data, ctypes.POINTER(KBDLLHOOKSTRUCT)).contents
                def signal_stop():
                    nonlocal pending_stop
                    pending_stop = True
                    user.PostThreadMessageW(thread_id, WM_APP_STOP, 0, 0)
                dispatch_key_event(code, message, key.vkCode, signal_stop)
        except BaseException:
            callback_fault = True
        return user.CallNextHookEx(None, code, message, data)

    proc = hook_proc_type(callback)  # Retain callback for full hook lifetime.
    msg = MSG()
    user.PeekMessageW(ctypes.byref(msg), None, 0, 0, 0)  # Create thread queue.
    module = kernel.GetModuleHandleW(None)
    if not module:
        raise ctypes.WinError(ctypes.get_last_error())
    hook = user.SetWindowsHookExW(WH_KEYBOARD_LL, proc, module, 0)
    if not hook:
        raise ctypes.WinError(ctypes.get_last_error())
    timer = 0
    try:
        timer = user.SetTimer(None, 0, 100, None)
        if not timer:
            raise ctypes.WinError(ctypes.get_last_error())
        connection.send(("heartbeat", os.getpid()))
        while not shutdown_event.is_set():
            result = user.GetMessageW(ctypes.byref(msg), None, 0, 0)
            if result <= 0:
                raise RuntimeError("listener message loop ended or failed")
            if callback_fault:
                raise RuntimeError("keyboard hook callback failed")
            if pending_stop and not sent_stop:
                connection.send(("emergency_stop", os.getpid()))
                sent_stop = True
                pending_stop = False
            if msg.message == WM_TIMER and msg.wParam == timer:
                connection.send(("heartbeat", os.getpid()))
            elif msg.message != WM_APP_STOP:
                user.TranslateMessage(ctypes.byref(msg))
                user.DispatchMessageW(ctypes.byref(msg))
    finally:
        if timer:
            user.KillTimer(None, timer)
        user.UnhookWindowsHookEx(hook)
        connection.close()


if __name__ == "__main__":
    if sys.argv[1:] == ["--headless-identity"]:
        print(f"LISTENER_PROCESS_ID={os.getpid()}")
    else:
        # Live mode is started only by the broker with an inherited private Pipe.
        raise SystemExit("Start the live listener through the Cerberus broker")
