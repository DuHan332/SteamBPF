"""Windows process and loader primitives only; no Steam patch or message logic."""
import ctypes as C
from ctypes import wintypes as W
from pathlib import Path
import winreg

class PROCESSENTRY32W(C.Structure):
    _fields_ = [('dwSize', W.DWORD), ('cntUsage', W.DWORD), ('th32ProcessID', W.DWORD),
                ('th32DefaultHeapID', C.c_size_t), ('th32ModuleID', W.DWORD),
                ('cntThreads', W.DWORD), ('th32ParentProcessID', W.DWORD),
                ('pcPriClassBase', W.LONG), ('dwFlags', W.DWORD), ('szExeFile', W.WCHAR * 260)]

class MODULEENTRY32W(C.Structure):
    _fields_ = [('dwSize', W.DWORD), ('th32ModuleID', W.DWORD), ('th32ProcessID', W.DWORD),
                ('GlblcntUsage', W.DWORD), ('ProccntUsage', W.DWORD), ('modBaseAddr', C.c_void_p),
                ('modBaseSize', W.DWORD), ('hModule', W.HMODULE),
                ('szModule', W.WCHAR * 256), ('szExePath', W.WCHAR * 260)]


def api(dll, name, result, args):
    f = getattr(dll, name)
    f.restype, f.argtypes = result, args
    return f

class Windows:
    def __init__(self):
        self.k = C.WinDLL('kernel32', use_last_error=True)
        self.snapshot = api(self.k, 'CreateToolhelp32Snapshot', W.HANDLE, [W.DWORD,W.DWORD])
        self.close = api(self.k, 'CloseHandle', W.BOOL, [W.HANDLE])
        self.pfirst = api(self.k, 'Process32FirstW', W.BOOL, [W.HANDLE,C.POINTER(PROCESSENTRY32W)])
        self.pnext = api(self.k, 'Process32NextW', W.BOOL, [W.HANDLE,C.POINTER(PROCESSENTRY32W)])
        self.mfirst = api(self.k, 'Module32FirstW', W.BOOL, [W.HANDLE,C.POINTER(MODULEENTRY32W)])
        self.mnext = api(self.k, 'Module32NextW', W.BOOL, [W.HANDLE,C.POINTER(MODULEENTRY32W)])
        self.open = api(self.k, 'OpenProcess', W.HANDLE, [W.DWORD,W.BOOL,W.DWORD])
        self.write_api = api(self.k, 'WriteProcessMemory', W.BOOL,
                             [W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)])
        self.alloc = api(self.k, 'VirtualAllocEx', C.c_void_p, [W.HANDLE,C.c_void_p,C.c_size_t,W.DWORD,W.DWORD])
        self.release = api(self.k, 'VirtualFreeEx', W.BOOL, [W.HANDLE,C.c_void_p,C.c_size_t,W.DWORD])

    def process_ids(self, executable='steam.exe'):
        snap = self.snapshot(2,0)
        if snap == C.c_void_p(-1).value:raise C.WinError(C.get_last_error())
        result = []
        try:
            row = PROCESSENTRY32W();row.dwSize = C.sizeof(row)
            ok = self.pfirst(snap,C.byref(row))
            while ok:
                if row.szExeFile.lower()==executable.lower():result.append(row.th32ProcessID)
                ok = self.pnext(snap,C.byref(row))
        finally:self.close(snap)
        return result


    def free(self,handle,address):
        if not self.release(handle,address,0,0x8000):raise C.WinError(C.get_last_error())


def steam_directory():
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r'Software\Valve\Steam') as key:
        try:return Path(winreg.QueryValueEx(key,'SteamPath')[0])
        except FileNotFoundError:return Path(winreg.QueryValueEx(key,'SteamExe')[0]).parent
