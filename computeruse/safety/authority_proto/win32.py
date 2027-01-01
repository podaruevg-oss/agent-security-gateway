"""Small Windows primitives used by the deny-only authority prototype."""

import ctypes
from ctypes import wintypes
import msvcrt
import os
import subprocess
import sys

if os.name != "nt":
    raise RuntimeError("authority prototype requires Windows")

kernel = ctypes.WinDLL("kernel32", use_last_error=True)
advapi = ctypes.WinDLL("advapi32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")

PROCESS_TERMINATE = 0x0001
PROCESS_CREATE_THREAD = 0x0002
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020
PROCESS_DUP_HANDLE = 0x0040
PROCESS_CREATE_PROCESS = 0x0080
PROCESS_SET_QUOTA = 0x0100
PROCESS_SET_INFORMATION = 0x0200
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_SUSPEND_RESUME = 0x0800
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
BAD_PROCESS_RIGHTS = (PROCESS_TERMINATE | PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION |
                      PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_DUP_HANDLE |
                      PROCESS_CREATE_PROCESS | PROCESS_SET_QUOTA |
                      PROCESS_SET_INFORMATION | PROCESS_QUERY_INFORMATION |
                      PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION |
                      WRITE_DAC | WRITE_OWNER)
SE_KERNEL_OBJECT = 6
DACL_SECURITY_INFORMATION = 4
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
CREATE_SUSPENDED = 0x00000004
CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
EXTENDED_STARTUPINFO_PRESENT = 0x00080000
CREATE_UNICODE_ENVIRONMENT = 0x00000400
PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D
STILL_ACTIVE = 259
INFINITE = 0xFFFFFFFF


class FILETIME(ctypes.Structure):
    _fields_ = [("low", wintypes.DWORD), ("high", wintypes.DWORD)]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, ctypes.c_ulonglong) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class BASIC_LIMIT(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_longlong),
                ("PerJobUserTimeLimit", ctypes.c_longlong),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD)]


class EXTENDED_LIMIT(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", BASIC_LIMIT),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t)]


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("nLength", wintypes.DWORD),
                ("lpSecurityDescriptor", ctypes.c_void_p),
                ("bInheritHandle", wintypes.BOOL)]


class STARTUPINFO(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR),
                ("lpDesktop", wintypes.LPWSTR), ("lpTitle", wintypes.LPWSTR),
                ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
                ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
                ("dwXCountChars", wintypes.DWORD),
                ("dwYCountChars", wintypes.DWORD),
                ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
                ("lpReserved2", ctypes.c_void_p),
                ("hStdInput", wintypes.HANDLE), ("hStdOutput", wintypes.HANDLE),
                ("hStdError", wintypes.HANDLE)]


class STARTUPINFOEX(ctypes.Structure):
    _fields_ = [("StartupInfo", STARTUPINFO),
                ("lpAttributeList", ctypes.c_void_p)]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
                ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]


class SYSTEM_HANDLE_EX(ctypes.Structure):
    _fields_ = [("Object", ctypes.c_void_p),
                ("UniqueProcessId", ctypes.c_size_t),
                ("HandleValue", ctypes.c_size_t),
                ("GrantedAccess", wintypes.DWORD),
                ("CreatorBackTraceIndex", wintypes.WORD),
                ("ObjectTypeIndex", wintypes.WORD),
                ("HandleAttributes", wintypes.DWORD),
                ("Reserved", wintypes.DWORD)]


class UNICODE_STRING(ctypes.Structure):
    _fields_ = [("Length", wintypes.WORD),
                ("MaximumLength", wintypes.WORD),
                ("Buffer", ctypes.c_void_p)]


kernel.GetCurrentProcess.restype = wintypes.HANDLE
kernel.GetProcessId.argtypes = [wintypes.HANDLE]
kernel.GetProcessId.restype = wintypes.DWORD
kernel.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(FILETIME)] * 4
kernel.GetProcessTimes.restype = wintypes.BOOL
kernel.PeekNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                 ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD),
                                 ctypes.c_void_p]
kernel.PeekNamedPipe.restype = wintypes.BOOL
kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel.OpenProcess.restype = wintypes.HANDLE
kernel.DuplicateHandle.argtypes = [wintypes.HANDLE, wintypes.HANDLE,
    wintypes.HANDLE, ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
    wintypes.BOOL, wintypes.DWORD]
kernel.DuplicateHandle.restype = wintypes.BOOL
kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD,
    wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
    wintypes.HANDLE]
kernel.CreateFileW.restype = wintypes.HANDLE
kernel.CloseHandle.argtypes = [wintypes.HANDLE]
kernel.CloseHandle.restype = wintypes.BOOL
kernel.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
kernel.GetExitCodeProcess.restype = wintypes.BOOL
kernel.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
kernel.CreateJobObjectW.restype = wintypes.HANDLE
kernel.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                           ctypes.c_void_p, wintypes.DWORD]
kernel.SetInformationJobObject.restype = wintypes.BOOL
kernel.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE,
                                  ctypes.POINTER(wintypes.BOOL)]
kernel.IsProcessInJob.restype = wintypes.BOOL
kernel.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int,
    ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
kernel.QueryInformationJobObject.restype = wintypes.BOOL
advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
    wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
    ctypes.c_void_p]
advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL
advapi.GetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p,
    ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p),
    ctypes.POINTER(wintypes.BOOL)]
advapi.GetSecurityDescriptorDacl.restype = wintypes.BOOL
advapi.SetSecurityInfo.argtypes = [wintypes.HANDLE, wintypes.DWORD,
    wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
    ctypes.c_void_p]
advapi.SetSecurityInfo.restype = wintypes.DWORD
advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                    ctypes.POINTER(wintypes.HANDLE)]
advapi.OpenProcessToken.restype = wintypes.BOOL
kernel.LocalFree.argtypes = [ctypes.c_void_p]
kernel.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p,
    wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.c_size_t)]
kernel.InitializeProcThreadAttributeList.restype = wintypes.BOOL
kernel.UpdateProcThreadAttribute.argtypes = [ctypes.c_void_p, wintypes.DWORD,
    ctypes.c_size_t, ctypes.c_void_p, ctypes.c_size_t,
    ctypes.c_void_p, ctypes.c_void_p]
kernel.UpdateProcThreadAttribute.restype = wintypes.BOOL
kernel.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
kernel.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR,
    ctypes.POINTER(SECURITY_ATTRIBUTES), ctypes.c_void_p, wintypes.BOOL,
    wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
    ctypes.POINTER(STARTUPINFOEX), ctypes.POINTER(PROCESS_INFORMATION)]
kernel.CreateProcessW.restype = wintypes.BOOL
kernel.ResumeThread.argtypes = [wintypes.HANDLE]
kernel.ResumeThread.restype = wintypes.DWORD
kernel.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
kernel.TerminateProcess.restype = wintypes.BOOL
kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
kernel.WaitForSingleObject.restype = wintypes.DWORD
kernel.GetHandleInformation.argtypes = [wintypes.HANDLE,
                                         ctypes.POINTER(wintypes.DWORD)]
kernel.GetHandleInformation.restype = wintypes.BOOL
kernel.GetFileType.argtypes = [wintypes.HANDLE]
kernel.GetFileType.restype = wintypes.DWORD
kernel.GetFinalPathNameByHandleW.argtypes = [wintypes.HANDLE,
    wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
kernel.GetFinalPathNameByHandleW.restype = wintypes.DWORD
ntdll.NtQuerySystemInformation.argtypes = [wintypes.ULONG, ctypes.c_void_p,
    wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
ntdll.NtQuerySystemInformation.restype = ctypes.c_long
ntdll.NtQueryObject.argtypes = [wintypes.HANDLE, wintypes.ULONG,
    ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)]
ntdll.NtQueryObject.restype = ctypes.c_long


def handle(fd):
    return msvcrt.get_osfhandle(fd)


def creation_identity(process_handle):
    values = [FILETIME() for _ in range(4)]
    if not kernel.GetProcessTimes(process_handle, *(ctypes.byref(x) for x in values)):
        raise ctypes.WinError(ctypes.get_last_error())
    return (values[0].high << 32) | values[0].low


def self_creation_identity():
    return creation_identity(kernel.GetCurrentProcess())


def available(fd):
    count = wintypes.DWORD()
    if not kernel.PeekNamedPipe(handle(fd), None, 0, None,
                                ctypes.byref(count), None):
        return -ctypes.get_last_error()
    return count.value


def open_process_denied(pid, rights=PROCESS_DUP_HANDLE):
    result = open_process_probe(pid, rights)
    if result["granted"]:
        return False
    if result["error"] != 5:
        raise RuntimeError(f"process access probe inconclusive: {result!r}")
    return True


def open_process_probe(pid, rights):
    h = kernel.OpenProcess(rights, False, pid)
    if h:
        kernel.CloseHandle(h)
        return {"mask": rights, "granted": True, "error": 0}
    return {"mask": rights, "granted": False,
            "error": ctypes.get_last_error()}


def duplicate_handle_probe(pid, source_value=4):
    source = kernel.OpenProcess(0x1000, False, pid)
    if not source:
        return {"granted": False, "stage": "OpenProcessQuery",
                "error": ctypes.get_last_error()}
    try:
        target = wintypes.HANDLE()
        ok = kernel.DuplicateHandle(source, source_value,
            kernel.GetCurrentProcess(), ctypes.byref(target), 0, False, 2)
        if ok:
            kernel.CloseHandle(target)
        return {"granted": bool(ok), "stage": "DuplicateHandle",
                "error": 0 if ok else ctypes.get_last_error()}
    finally:
        kernel.CloseHandle(source)


def duplicate_from_process(pid, source_value):
    source = kernel.OpenProcess(PROCESS_DUP_HANDLE, False, pid)
    if not source:
        return None, {"stage": "OpenProcess", "error": ctypes.get_last_error()}
    try:
        target = wintypes.HANDLE()
        ok = kernel.DuplicateHandle(source, source_value,
            kernel.GetCurrentProcess(), ctypes.byref(target), 0, False, 2)
        if not ok:
            return None, {"stage": "DuplicateHandle",
                          "error": ctypes.get_last_error()}
        return target.value, {"stage": "DuplicateHandle", "error": 0}
    finally:
        kernel.CloseHandle(source)


def process_token_theft_probe(pid):
    source = kernel.OpenProcess(0x1000, False, pid)
    if not source:
        return {"granted": False, "stage": "OpenProcessQuery",
                "error": ctypes.get_last_error()}
    try:
        token = wintypes.HANDLE()
        ok = advapi.OpenProcessToken(source, 0x0002, ctypes.byref(token))
        if ok:
            kernel.CloseHandle(token)
        return {"granted": bool(ok), "stage": "OpenProcessToken",
                "error": 0 if ok else ctypes.get_last_error()}
    finally:
        kernel.CloseHandle(source)


def file_write_probe(path):
    # Opening with FILE_WRITE_DATA is a read-only capability probe: no bytes
    # are changed. Share all to avoid a false sharing-violation result.
    h = kernel.CreateFileW(str(path), 0x0002, 7, None, 3, 0, None)
    if h != wintypes.HANDLE(-1).value:
        kernel.CloseHandle(h)
        return {"granted": True, "error": 0, "mask": 0x0002}
    return {"granted": False, "error": ctypes.get_last_error(),
            "mask": 0x0002}


def current_handle_inventory():
    """Snapshot this process's kernel handle table for test evidence only."""
    size = 1 << 20
    while size <= 64 << 20:
        buffer = ctypes.create_string_buffer(size)
        needed = wintypes.ULONG()
        status = ntdll.NtQuerySystemInformation(64, buffer, size,
                                                 ctypes.byref(needed))
        if status == 0:
            break
        if status & 0xffffffff != 0xC0000004:
            raise OSError(status & 0xffffffff, "NtQuerySystemInformation")
        size = max(size * 2, needed.value + 4096)
    else:
        raise RuntimeError("system handle table too large")
    count = ctypes.c_size_t.from_buffer_copy(buffer, 0).value
    if count > 1_000_000:
        raise RuntimeError("invalid handle count")
    offset = ctypes.sizeof(ctypes.c_size_t) * 2
    stride = ctypes.sizeof(SYSTEM_HANDLE_EX)
    own_pid = os.getpid()
    result = []
    for index in range(count):
        entry = SYSTEM_HANDLE_EX.from_buffer_copy(buffer, offset + index * stride)
        if entry.UniqueProcessId != own_pid:
            continue
        value = int(entry.HandleValue)
        flags = wintypes.DWORD()
        if not kernel.GetHandleInformation(value, ctypes.byref(flags)):
            continue
        type_buffer = ctypes.create_string_buffer(4096)
        type_length = wintypes.ULONG()
        type_status = ntdll.NtQueryObject(value, 2, type_buffer, 4096,
                                         ctypes.byref(type_length))
        if type_status == 0:
            label = UNICODE_STRING.from_buffer_copy(type_buffer).Buffer
            length = UNICODE_STRING.from_buffer_copy(type_buffer).Length
            object_type = ctypes.wstring_at(label, length // 2)
        else:
            object_type = f"NTSTATUS_{type_status & 0xffffffff:08x}"
        record = {"handle": value, "type": object_type,
                  "access": entry.GrantedAccess,
                  "inheritable": bool(flags.value & 1)}
        if object_type == "File" and record["inheritable"]:
            record["file_type"] = kernel.GetFileType(value)
            path_buffer = ctypes.create_unicode_buffer(1024)
            length = kernel.GetFinalPathNameByHandleW(value, path_buffer,
                                                       len(path_buffer), 0)
            record["path"] = path_buffer.value if 0 < length < 1024 else None
            if record["file_type"] == 2:
                name_buffer = ctypes.create_string_buffer(4096)
                name_length = wintypes.ULONG()
                name_status = ntdll.NtQueryObject(value, 1, name_buffer, 4096,
                                                  ctypes.byref(name_length))
                if name_status == 0:
                    name = UNICODE_STRING.from_buffer_copy(name_buffer)
                    record["object_name"] = (ctypes.wstring_at(
                        name.Buffer, name.Length // 2) if name.Buffer else "")
                else:
                    record["object_name"] = None
        result.append(record)
    return sorted(result, key=lambda item: item["handle"])


def process_alive(pid):
    h = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE only
    if not h:
        return False
    try:
        result = kernel.WaitForSingleObject(h, 0)
        if result not in (0, 0x102):
            raise ctypes.WinError(ctypes.get_last_error())
        return result == 0x102  # WAIT_TIMEOUT means still running
    finally:
        kernel.CloseHandle(h)


def _restricted_descriptor():
    sddl = f"D:P(D;;0x{BAD_PROCESS_RIGHTS:08x};;;WD)(A;;GA;;;SY)(A;;GA;;;OW)"
    descriptor = ctypes.c_void_p()
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    return descriptor


def restrict_process_access(process_handle):
    """Deny dangerous external opens, including DACL rewrite, to everyone.

    The current process retains its pseudo handle. This is defense in depth,
    not separation from an administrator/SeDebugPrivilege attacker.
    """
    descriptor = _restricted_descriptor()
    try:
        present, defaulted = wintypes.BOOL(), wintypes.BOOL()
        dacl = ctypes.c_void_p()
        if not advapi.GetSecurityDescriptorDacl(descriptor,
                ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not present or not dacl:
            raise RuntimeError("authority process DACL absent")
        code = advapi.SetSecurityInfo(process_handle,
            SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, None, None, dacl, None)
        if code:
            raise OSError(code, "SetSecurityInfo denied")
    finally:
        kernel.LocalFree(descriptor)


def restrict_authority_process_access():
    restrict_process_access(kernel.GetCurrentProcess())


def create_kill_job():
    if sys.getwindowsversion().major < 10:
        raise RuntimeError("creation-time Job assignment requires Windows 10 or later")
    job = kernel.CreateJobObjectW(None, None)
    if not job:
        raise ctypes.WinError(ctypes.get_last_error())
    info = EXTENDED_LIMIT()
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if not kernel.SetInformationJobObject(job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(info), ctypes.sizeof(info)):
        error = ctypes.WinError(ctypes.get_last_error())
        kernel.CloseHandle(job)
        raise error
    actual = EXTENDED_LIMIT()
    needed = wintypes.DWORD()
    if (not kernel.QueryInformationJobObject(job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(actual), ctypes.sizeof(actual), ctypes.byref(needed)) or
            actual.BasicLimitInformation.LimitFlags != JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE):
        error = RuntimeError("kill-on-close Job policy did not persist")
        kernel.CloseHandle(job)
        raise error
    return job


def assert_job_member(process_handle, job):
    member = wintypes.BOOL()
    if not kernel.IsProcessInJob(process_handle, job, ctypes.byref(member)):
        raise ctypes.WinError(ctypes.get_last_error())
    if not member.value:
        raise RuntimeError("CreateProcess returned a Worker outside its Job")


def assert_kill_on_close(job):
    actual = EXTENDED_LIMIT()
    needed = wintypes.DWORD()
    if not kernel.QueryInformationJobObject(job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            ctypes.byref(actual), ctypes.sizeof(actual), ctypes.byref(needed)):
        raise ctypes.WinError(ctypes.get_last_error())
    if not actual.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE:
        raise RuntimeError("Job lost kill-on-close policy")


def close_handle(value):
    if value:
        kernel.CloseHandle(value)


class NativeChild:
    """Process created suspended with restrictive DACL and exact handle list."""

    def __init__(self, info):
        self.pid = info.dwProcessId
        self._handle = info.hProcess
        self._thread = info.hThread
        self.returncode = None

    def resume(self):
        if kernel.ResumeThread(self._thread) == 0xFFFFFFFF:
            raise ctypes.WinError(ctypes.get_last_error())
        close_handle(self._thread)
        self._thread = None

    def poll(self):
        code = wintypes.DWORD()
        if not kernel.GetExitCodeProcess(self._handle, ctypes.byref(code)):
            raise ctypes.WinError(ctypes.get_last_error())
        if code.value != STILL_ACTIVE:
            self.returncode = code.value
        return self.returncode

    def wait(self, timeout=3):
        wait_ms = max(0, int(timeout * 1000))
        if kernel.WaitForSingleObject(self._handle, wait_ms) != 0:
            raise TimeoutError("child wait timeout")
        return self.poll()

    def kill(self):
        if self.poll() is None and not kernel.TerminateProcess(self._handle, 1):
            raise ctypes.WinError(ctypes.get_last_error())

    def close(self):
        close_handle(self._thread)
        close_handle(self._handle)
        self._thread = self._handle = None


def create_suspended_child(command, inherited_handles, cwd, environment,
                           job, after_create=None):
    """Return only a suspended child assigned to the kill Job at creation."""
    if sys.getwindowsversion().major < 10 or not job or len(inherited_handles) != 2:
        raise RuntimeError("supported creation-time Job and two child handles required")
    descriptor = _restricted_descriptor()
    attribute_buffer = None
    initialized = False
    info = PROCESS_INFORMATION()
    created = False
    try:
        size = ctypes.c_size_t()
        kernel.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(size))
        attribute_buffer = ctypes.create_string_buffer(size.value)
        attribute_ptr = ctypes.cast(attribute_buffer, ctypes.c_void_p)
        if not kernel.InitializeProcThreadAttributeList(
                attribute_ptr, 2, 0, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        initialized = True
        handles = (wintypes.HANDLE * len(inherited_handles))(*inherited_handles)
        if not kernel.UpdateProcThreadAttribute(attribute_ptr, 0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST, ctypes.cast(handles, ctypes.c_void_p),
                ctypes.sizeof(handles), None, None):
            raise ctypes.WinError(ctypes.get_last_error())
        jobs = (wintypes.HANDLE * 1)(job)
        if not kernel.UpdateProcThreadAttribute(attribute_ptr, 0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST, ctypes.cast(jobs, ctypes.c_void_p),
                ctypes.sizeof(jobs), None, None):
            raise ctypes.WinError(ctypes.get_last_error())
        startup = STARTUPINFOEX()
        startup.StartupInfo.cb = ctypes.sizeof(startup)
        startup.lpAttributeList = attribute_ptr
        attrs = SECURITY_ATTRIBUTES(ctypes.sizeof(SECURITY_ATTRIBUTES), descriptor,
                                    False)
        line = ctypes.create_unicode_buffer(subprocess.list2cmdline(command))
        entries = [f"{key}={value}" for key, value in sorted(
            environment.items(), key=lambda item: item[0].casefold())]
        env_buffer = ctypes.create_unicode_buffer("\0".join(entries) + "\0\0")
        if not kernel.CreateProcessW(command[0], line, ctypes.byref(attrs), None,
                True, CREATE_SUSPENDED | DETACHED_PROCESS |
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                ctypes.cast(env_buffer, ctypes.c_void_p), cwd,
                ctypes.byref(startup), ctypes.byref(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        created = True
        if after_create is not None:
            after_create(info.dwProcessId, info.hProcess)
        assert_job_member(info.hProcess, job)
        created = False
        return NativeChild(info)
    finally:
        if created:
            kernel.TerminateProcess(info.hProcess, 1)
            kernel.WaitForSingleObject(info.hProcess, 3000)
            kernel.CloseHandle(info.hThread)
            kernel.CloseHandle(info.hProcess)
        if initialized:
            kernel.DeleteProcThreadAttributeList(attribute_ptr)
        kernel.LocalFree(descriptor)
