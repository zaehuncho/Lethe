"""Owner-only files and directories for the deployment's keys, secrets and database.

On POSIX a private file is created with mode 0600 and a private directory
with 0700. On Windows ``os.open(..., 0o600)`` only decides the read-only
attribute: the file gets whatever its folder passes down, and a folder made at
``C:\\`` hands every local user read and modify. So on Windows a private file
or directory is created with an explicit, *protected* DACL (inheritance from
the parent disabled) that grants full control to the account the server runs
as, SYSTEM and Administrators, and nobody else.

``exposure(path)`` names the broad principals (Everyone, Users, Authenticated
Users, ...) that can still read or change a path on Windows; the server
refuses to start while a secret has any (``runtime.open_service``), and
``keys protect`` fixes an existing deployment.

Only ``ctypes`` and the standard library are used.
"""
from __future__ import annotations

import errno
import os
import re

IS_WINDOWS = os.name == "nt"


def make_private_dir(path: str) -> None:
    """Create ``path`` (parents as needed) owner-only, or make an existing one so.

    On Windows an existing directory gets the protected DACL, and its
    children that inherit their ACL pick up the new one.
    """
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)
    if IS_WINDOWS:
        if not os.path.isdir(path):
            try:
                _win_create_directory(path)
                return
            except FileExistsError:
                pass
        _win_set_protected(path, directory=True)
        return
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        if os.stat(path).st_uid != os.geteuid():
            return      # e.g. a mounted volume owned by root: its mode is the mount's
    os.chmod(path, 0o700)


def create_private_file(path: str) -> int:
    """``os.open(path, O_WRONLY | O_CREAT | O_EXCL)``, owner-only from the start.

    Returns a file descriptor for ``os.fdopen(fd, "wb")``. The ACL is set by
    the call that creates the file, so there is no moment in which another
    account could open it.
    """
    if IS_WINDOWS:
        return _win_create_file(path)
    return os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)


def make_private_file(path: str) -> None:
    """Make an existing file owner-only (``keys protect``)."""
    if IS_WINDOWS:
        _win_set_protected(path, directory=False)
    else:
        os.chmod(path, 0o600)


def exposure(path: str) -> list[str]:
    """Broad principals that can read or change ``path``, e.g. ``"BUILTIN\\Users (read)"``.

    Windows only: on POSIX the server's files are created 0600 inside a 0700
    directory, and the mode bits are left to the operator, so this is empty.
    """
    if not IS_WINDOWS:
        return []
    return _win_exposure(path)


# =============================================================================
# Windows
# =============================================================================
# Well-known SIDs for "anyone on this machine or domain".
_BROAD_SIDS = {
    "S-1-1-0": "Everyone",
    "S-1-2-0": "LOCAL",
    "S-1-2-1": "CONSOLE LOGON",
    "S-1-5-1": "DIALUP",
    "S-1-5-2": "NETWORK",
    "S-1-5-3": "BATCH",
    "S-1-5-4": "INTERACTIVE",
    "S-1-5-6": "SERVICE",
    "S-1-5-7": "ANONYMOUS LOGON",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-13": "TERMINAL SERVER USER",
    "S-1-5-14": "REMOTE INTERACTIVE LOGON",
    "S-1-5-15": "This Organization",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-546": "BUILTIN\\Guests",
    "S-1-5-32-555": "BUILTIN\\Remote Desktop Users",
    "S-1-15-2-1": "ALL APPLICATION PACKAGES",
    "S-1-15-2-2": "ALL RESTRICTED APPLICATION PACKAGES",
}
# Domain Users, Domain Guests, Domain Computers, and the Guest account.
_BROAD_DOMAIN_RID = re.compile(r"^S-1-5-21-\d+-\d+-\d+-(501|513|514|515)$")

_READ_RIGHTS = 0x0001 | 0x80000000 | 0x10000000          # READ_DATA, GENERIC_READ, GENERIC_ALL
_WRITE_RIGHTS = (0x0002 | 0x0004 | 0x0040 | 0x00010000 | 0x00040000 | 0x00080000
                 | 0x40000000 | 0x10000000)   # WRITE/APPEND_DATA, DELETE_CHILD, DELETE,
                                              # WRITE_DAC, WRITE_OWNER, GENERIC_WRITE/ALL
_ACCESS_ALLOWED_ACE_TYPE = 0
_INHERIT_ONLY_ACE = 0x08
_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 0x00000004
_PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
_GENERIC_WRITE = 0x40000000
_CREATE_NEW = 1
_FILE_ATTRIBUTE_NORMAL = 0x80
_ERROR_FILE_EXISTS = 80
_ERROR_ALREADY_EXISTS = 183
_TOKEN_QUERY = 0x0008
_TOKEN_USER = 1

_api = None


def _win():
    """The Win32 functions, bound once with explicit signatures."""
    global _api
    if _api is not None:
        return _api
    import ctypes
    from ctypes import wintypes

    class SecurityAttributes(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", wintypes.LPVOID),
                    ("bInheritHandle", wintypes.BOOL)]

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    p_void = ctypes.POINTER(wintypes.LPVOID)
    p_sa = ctypes.POINTER(SecurityAttributes)
    for dll, name, restype, argtypes in (
        (kernel32, "GetCurrentProcess", wintypes.HANDLE, []),
        (kernel32, "CloseHandle", wintypes.BOOL, [wintypes.HANDLE]),
        (kernel32, "LocalFree", wintypes.HLOCAL, [wintypes.HLOCAL]),
        (kernel32, "CreateFileW", wintypes.HANDLE,
         [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, p_sa, wintypes.DWORD,
          wintypes.DWORD, wintypes.HANDLE]),
        (kernel32, "CreateDirectoryW", wintypes.BOOL, [wintypes.LPCWSTR, p_sa]),
        (advapi32, "OpenProcessToken", wintypes.BOOL,
         [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]),
        (advapi32, "GetTokenInformation", wintypes.BOOL,
         [wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID, wintypes.DWORD,
          ctypes.POINTER(wintypes.DWORD)]),
        (advapi32, "ConvertSidToStringSidW", wintypes.BOOL,
         [wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)]),
        (advapi32, "ConvertStringSecurityDescriptorToSecurityDescriptorW", wintypes.BOOL,
         [wintypes.LPCWSTR, wintypes.DWORD, p_void, ctypes.POINTER(wintypes.ULONG)]),
        (advapi32, "GetSecurityDescriptorDacl", wintypes.BOOL,
         [wintypes.LPVOID, ctypes.POINTER(wintypes.BOOL), p_void,
          ctypes.POINTER(wintypes.BOOL)]),
        (advapi32, "SetNamedSecurityInfoW", wintypes.DWORD,
         [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID,
          wintypes.LPVOID, wintypes.LPVOID]),
        (advapi32, "GetNamedSecurityInfoW", wintypes.DWORD,
         [wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD, p_void, p_void, p_void, p_void,
          p_void]),
        (advapi32, "GetAce", wintypes.BOOL, [wintypes.LPVOID, wintypes.DWORD, p_void]),
    ):
        function = getattr(dll, name)
        function.restype, function.argtypes = restype, argtypes

    class Api:
        pass
    api = Api()
    api.ctypes, api.wintypes = ctypes, wintypes
    api.advapi32, api.kernel32, api.SecurityAttributes = advapi32, kernel32, SecurityAttributes
    _api = api
    return api


def _win_error(api, code: int | None = None) -> OSError:
    return api.ctypes.WinError(api.ctypes.get_last_error() if code is None else code)


def _sid_string(api, psid) -> str:
    text = api.wintypes.LPWSTR()
    if not api.advapi32.ConvertSidToStringSidW(psid, api.ctypes.byref(text)):
        raise _win_error(api)
    try:
        return text.value
    finally:
        api.kernel32.LocalFree(api.ctypes.cast(text, api.wintypes.HLOCAL))


def _user_sid() -> str:
    """The SID of the account this process runs as."""
    api = _win()
    ctypes, wintypes = api.ctypes, api.wintypes
    token = wintypes.HANDLE()
    if not api.advapi32.OpenProcessToken(api.kernel32.GetCurrentProcess(), _TOKEN_QUERY,
                                         ctypes.byref(token)):
        raise _win_error(api)
    try:
        size = wintypes.DWORD()
        api.advapi32.GetTokenInformation(token, _TOKEN_USER, None, 0, ctypes.byref(size))
        buffer = ctypes.create_string_buffer(size.value)
        if not api.advapi32.GetTokenInformation(token, _TOKEN_USER, buffer, size,
                                                ctypes.byref(size)):
            raise _win_error(api)
        psid = ctypes.cast(buffer, ctypes.POINTER(wintypes.LPVOID))[0]   # TOKEN_USER.User.Sid
        return _sid_string(api, psid)
    finally:
        api.kernel32.CloseHandle(token)


def _private_sddl(directory: bool) -> str:
    """Protected DACL: full control for SYSTEM, Administrators and this account only."""
    inherit = "OICI" if directory else ""
    return "D:P" + "".join(f"(A;{inherit};FA;;;{sid})" for sid in ("SY", "BA", _user_sid()))


class _Descriptor:
    """A self-relative security descriptor built from SDDL, freed on exit."""

    def __init__(self, sddl: str) -> None:
        self.api = _win()
        self.pointer = self.api.wintypes.LPVOID()
        if not self.api.advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, self.api.ctypes.byref(self.pointer), None):
            raise _win_error(self.api)

    def __enter__(self) -> "_Descriptor":
        return self

    def __exit__(self, *_exc) -> None:
        self.api.kernel32.LocalFree(self.pointer)

    def attributes(self):
        api = self.api
        return api.SecurityAttributes(api.ctypes.sizeof(api.SecurityAttributes),
                                      self.pointer, False)

    def dacl(self):
        api = self.api
        present, defaulted = api.wintypes.BOOL(), api.wintypes.BOOL()
        acl = api.wintypes.LPVOID()
        if not api.advapi32.GetSecurityDescriptorDacl(self.pointer, api.ctypes.byref(present),
                                                      api.ctypes.byref(acl),
                                                      api.ctypes.byref(defaulted)):
            raise _win_error(api)
        return acl


def _win_create_directory(path: str) -> None:
    with _Descriptor(_private_sddl(directory=True)) as descriptor:
        api = descriptor.api
        attributes = descriptor.attributes()
        if not api.kernel32.CreateDirectoryW(path, api.ctypes.byref(attributes)):
            code = api.ctypes.get_last_error()
            if code == _ERROR_ALREADY_EXISTS:
                raise FileExistsError(errno.EEXIST, "directory exists", path)
            raise _win_error(api, code)


def _win_create_file(path: str) -> int:
    import msvcrt
    with _Descriptor(_private_sddl(directory=False)) as descriptor:
        api = descriptor.api
        attributes = descriptor.attributes()
        handle = api.kernel32.CreateFileW(path, _GENERIC_WRITE, 0, api.ctypes.byref(attributes),
                                          _CREATE_NEW, _FILE_ATTRIBUTE_NORMAL, None)
        if handle is None or handle == api.wintypes.HANDLE(-1).value:
            code = api.ctypes.get_last_error()
            if code in (_ERROR_FILE_EXISTS, _ERROR_ALREADY_EXISTS):
                raise FileExistsError(errno.EEXIST, "file exists", path)
            raise _win_error(api, code)
    try:
        return msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
    except BaseException:
        api.kernel32.CloseHandle(handle)
        raise


def _win_set_protected(path: str, *, directory: bool) -> None:
    with _Descriptor(_private_sddl(directory)) as descriptor:
        api = descriptor.api
        code = api.advapi32.SetNamedSecurityInfoW(
            os.path.abspath(path), _SE_FILE_OBJECT,
            _DACL_SECURITY_INFORMATION | _PROTECTED_DACL_SECURITY_INFORMATION,
            None, None, descriptor.dacl(), None)
        if code:
            raise _win_error(api, code)


def _win_exposure(path: str) -> list[str]:
    api = _win()
    ctypes, wintypes = api.ctypes, api.wintypes
    dacl, descriptor = wintypes.LPVOID(), wintypes.LPVOID()
    code = api.advapi32.GetNamedSecurityInfoW(
        os.path.abspath(path), _SE_FILE_OBJECT, _DACL_SECURITY_INFORMATION, None, None,
        ctypes.byref(dacl), None, ctypes.byref(descriptor))
    if code:
        raise _win_error(api, code)
    try:
        if not dacl.value:
            return ["Everyone (the file has no DACL)"]
        found: dict[str, set[str]] = {}
        count = ctypes.c_uint16.from_address(dacl.value + 4).value     # ACL.AceCount
        for index in range(count):
            ace = wintypes.LPVOID()
            if not api.advapi32.GetAce(dacl, index, ctypes.byref(ace)):
                raise _win_error(api)
            ace_type = ctypes.c_uint8.from_address(ace.value).value
            ace_flags = ctypes.c_uint8.from_address(ace.value + 1).value
            if ace_type != _ACCESS_ALLOWED_ACE_TYPE or ace_flags & _INHERIT_ONLY_ACE:
                continue
            mask = ctypes.c_uint32.from_address(ace.value + 4).value
            sid = _sid_string(api, ace.value + 8)
            name = _BROAD_SIDS.get(sid) or (sid if _BROAD_DOMAIN_RID.match(sid) else None)
            if name is None:
                continue
            if mask & _READ_RIGHTS:
                found.setdefault(name, set()).add("read")
            if mask & _WRITE_RIGHTS:
                found.setdefault(name, set()).add("modify")
        return [f"{name} ({' and '.join(r for r in ('read', 'modify') if r in rights)})"
                for name, rights in sorted(found.items())]
    finally:
        api.kernel32.LocalFree(descriptor)
