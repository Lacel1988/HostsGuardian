"""Native Operator authentication and protected Windows ACL checks."""
import ctypes as C
from ctypes import wintypes as W
import os
from pathlib import Path
import sys

OPERATOR_SID = '@HG_WINDOWS_MACHINE_SID@-1001'
# Existing protected directories can carry these retired read/execute ACEs.
# Validation never creates the accounts, resolves their names or grants access.
LEGACY_READERS = tuple(f'@HG_WINDOWS_MACHINE_SID@-{rid}'
                       for rid in (1005, 1006, 1007))


def api(dll, name, restype, *args):
    if sys.platform != 'win32':
        raise OSError('Windows identity boundary requires Windows')
    fn = getattr(C.WinDLL(dll, use_last_error=True), name)
    fn.restype, fn.argtypes = restype, args
    return fn


def checked(value):
    if not value:
        raise C.WinError(C.get_last_error())
    return value


def close(handle):
    if handle:
        api('kernel32', 'CloseHandle', W.BOOL, W.HANDLE)(handle)


def token_sid(token):
    size = W.DWORD()
    get = api('advapi32', 'GetTokenInformation', W.BOOL, W.HANDLE, C.c_int,
              C.c_void_p, W.DWORD, C.POINTER(W.DWORD))
    get(token, 1, None, 0, C.byref(size))
    if not 0 < size.value < 65536:
        raise OSError('Invalid token information size')
    buf = C.create_string_buffer(size.value)
    checked(get(token, 1, buf, size, C.byref(size)))
    text = W.LPWSTR()
    checked(api('advapi32', 'ConvertSidToStringSidW', W.BOOL, C.c_void_p,
                C.POINTER(W.LPWSTR))(C.cast(buf, C.POINTER(C.c_void_p))[0], C.byref(text)))
    try:
        return text.value
    finally:
        api('kernel32', 'LocalFree', C.c_void_p, C.c_void_p)(C.cast(text, C.c_void_p))


def process_sid(process=None):
    process = process or api('kernel32', 'GetCurrentProcess', W.HANDLE)()
    token = W.HANDLE()
    checked(api('advapi32', 'OpenProcessToken', W.BOOL, W.HANDLE, W.DWORD,
                C.POINTER(W.HANDLE))(process, 8, C.byref(token)))
    try:
        return token_sid(token)
    finally:
        close(token)


def require_operator():
    if process_sid() != OPERATOR_SID:
        raise PermissionError('Actual Windows token does not match the Operator')


class Credential:
    """Native-only credential buffers; never serialize or put them in argv/env."""
    def __init__(self, purpose):
        if not isinstance(purpose, str) or not purpose:
            raise ValueError('Explicit Operator purpose required')
        self.token = W.HANDLE()
        self.user = C.create_unicode_buffer(1024)
        self.domain = C.create_unicode_buffer(1024)
        self.password = C.create_unicode_buffer(1024)
        class Info(C.Structure):
            _fields_ = [('size', W.DWORD), ('parent', W.HWND), ('message', W.LPCWSTR),
                        ('caption', W.LPCWSTR), ('banner', W.HANDLE)]
        info = Info(C.sizeof(Info), None, purpose, 'HostsGuardian – Operator', None)
        package, output, length, save = W.ULONG(), C.c_void_p(), W.ULONG(), W.BOOL(False)
        prompt = api('credui', 'CredUIPromptForWindowsCredentialsW', W.DWORD,
                     C.POINTER(Info), W.DWORD, C.POINTER(W.ULONG), C.c_void_p, W.ULONG,
                     C.POINTER(C.c_void_p), C.POINTER(W.ULONG), C.POINTER(W.BOOL), W.DWORD)
        code = prompt(C.byref(info), 0, C.byref(package), None, 0,
                      C.byref(output), C.byref(length), C.byref(save), 0x1000)
        if code:
            raise OSError(code, 'Secure Windows authentication cancelled or failed')
        try:
            a, b, c = W.DWORD(1024), W.DWORD(1024), W.DWORD(1024)
            checked(api('credui', 'CredUnPackAuthenticationBufferW', W.BOOL,
                        W.DWORD, C.c_void_p, W.DWORD, W.LPWSTR, C.POINTER(W.DWORD),
                        W.LPWSTR, C.POINTER(W.DWORD), W.LPWSTR, C.POINTER(W.DWORD))(
                            0, output, length, self.user, C.byref(a), self.domain,
                            C.byref(b), self.password, C.byref(c)))
            account = self.user.value
            domain = self.domain.value
            if '\\' in account:
                prefix, account = account.split('\\', 1)
                if domain and domain.casefold() != prefix.casefold() and '.' not in (domain, prefix):
                    raise PermissionError('Operator: conflicting Windows account domains')
                domain = prefix
            self.user.value = account
            self.domain.value = os.environ['COMPUTERNAME'] if domain in ('', '.') else domain
            logged_on = api('advapi32', 'LogonUserW', W.BOOL, W.LPCWSTR, W.LPCWSTR,
                        W.LPCWSTR, W.DWORD, W.DWORD, C.POINTER(W.HANDLE))(
                            self.user, self.domain, self.password, 2, 0, C.byref(self.token))
            if not logged_on:
                error = C.WinError(C.get_last_error())
                raise OSError(error.winerror, 'Operator: ' + error.strerror)
            if token_sid(self.token) != OPERATOR_SID:
                raise PermissionError('Authenticated credential has the wrong SID')
        except BaseException:
            self.dispose()
            raise
        finally:
            if output:
                C.memset(output, 0, length.value)
                api('ole32', 'CoTaskMemFree', None, C.c_void_p)(output)

    def dispose(self):
        for field in ('user', 'domain', 'password'):
            buf = getattr(self, field, None)
            if buf is not None:
                C.memset(C.addressof(buf), 0, C.sizeof(buf))
        close(self.token)
        self.token = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.dispose()


def operator_owned(path, readers=(), *, owners=(OPERATOR_SID,)):
    """Require a closed Operator/System/Administrators ACL, including groups.

    Arbitrary allow ACEs (even read-only ones), object ACEs and NULL DACLs fail
    closed. Used only on the dedicated operator record/config namespace.
    """
    from .ledger import require
    owner, group, dacl, sacl, sd = (C.c_void_p() for _ in range(5))
    result = api('advapi32', 'GetNamedSecurityInfoW', W.DWORD, W.LPWSTR, C.c_int,
                 W.DWORD, C.POINTER(C.c_void_p), C.POINTER(C.c_void_p),
                 C.POINTER(C.c_void_p), C.POINTER(C.c_void_p), C.POINTER(C.c_void_p))(
                     str(path), 1, 5, C.byref(owner), C.byref(group), C.byref(dacl),
                     C.byref(sacl), C.byref(sd))
    if result:
        raise OSError(result, 'Operator ACL could not be inspected')
    def sid_text(pointer):
        text = W.LPWSTR()
        checked(api('advapi32', 'ConvertSidToStringSidW', W.BOOL, C.c_void_p,
                    C.POINTER(W.LPWSTR))(pointer, C.byref(text)))
        try:
            return text.value
        finally:
            api('kernel32', 'LocalFree', C.c_void_p, C.c_void_p)(C.cast(text, C.c_void_p))
    try:
        require(sid_text(owner) in owners, 'Operator must own protected record namespace')
        require(bool(dacl), 'NULL operator DACL forbidden')
        allowed = {OPERATOR_SID, 'S-1-5-18', 'S-1-5-32-544'}
        count = C.c_ushort.from_address(dacl.value + 4).value
        for index in range(count):
            ace = C.c_void_p()
            checked(api('advapi32', 'GetAce', W.BOOL, C.c_void_p, W.DWORD,
                        C.POINTER(C.c_void_p))(dacl, index, C.byref(ace)))
            kind = C.c_ubyte.from_address(ace.value).value
            require(kind in (0, 1), 'Unsupported operator ACE')
            if kind == 0:
                sid = sid_text(ace.value + 8)
                mask = W.DWORD.from_address(ace.value + 4).value
                require(sid in allowed or (sid in readers and not mask & ~0x1200a9),
                        'Non-Operator ACL grant forbidden')
        return True
    finally:
        api('kernel32', 'LocalFree', C.c_void_p, C.c_void_p)(sd)


def write_sealed_file(path, content):
    """Atomic Operator-owned file with a private ACL from creation."""
    require_operator()
    import uuid
    path = Path(path)
    if path.exists():
        operator_owned(path)
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.pending')
    sddl = ('O:' + OPERATOR_SID + 'D:P(A;;FA;;;SY)(A;;FA;;;BA)' +
            '(A;;FA;;;' + OPERATOR_SID + ')')
    sd = C.c_void_p()
    checked(api('advapi32', 'ConvertStringSecurityDescriptorToSecurityDescriptorW', W.BOOL,
                W.LPCWSTR, W.DWORD, C.POINTER(C.c_void_p), C.c_void_p)(sddl, 1, C.byref(sd), None))
    class Attributes(C.Structure):
        _fields_ = [('length', W.DWORD), ('descriptor', C.c_void_p), ('inherit', W.BOOL)]
    attributes = Attributes(C.sizeof(Attributes), sd, False)
    handle = None
    try:
        handle = api('kernel32', 'CreateFileW', W.HANDLE, W.LPCWSTR, W.DWORD, W.DWORD,
                     C.POINTER(Attributes), W.DWORD, W.DWORD, W.HANDLE)(
                         str(temporary), 0x40000000, 0, C.byref(attributes), 1, 0x80, None)
        if handle == C.c_void_p(-1).value:
            raise C.WinError(C.get_last_error())
        written = W.DWORD()
        checked(api('kernel32', 'WriteFile', W.BOOL, W.HANDLE, C.c_void_p, W.DWORD,
                    C.POINTER(W.DWORD), C.c_void_p)(handle, content, len(content), C.byref(written), None))
        if written.value != len(content):
            raise OSError('Partial sealed file write')
        checked(api('kernel32', 'FlushFileBuffers', W.BOOL, W.HANDLE)(handle))
        close(handle)
        handle = None
        checked(api('kernel32', 'MoveFileExW', W.BOOL, W.LPCWSTR, W.LPCWSTR, W.DWORD)(
            str(temporary), str(path), 1 | 8))
        operator_owned(path)
    finally:
        if handle and handle != C.c_void_p(-1).value:
            close(handle)
        api('kernel32', 'LocalFree', C.c_void_p, C.c_void_p)(sd)


def is_system_sandbox_service(pid):
    """Identify the inaccessible sandbox service through Windows SCM."""
    advapi = 'advapi32'
    manager = checked(api(advapi, 'OpenSCManagerW', W.HANDLE,
                          W.LPCWSTR, W.LPCWSTR, W.DWORD)(None, None, 1))
    close_service = api(advapi, 'CloseServiceHandle', W.BOOL, W.HANDLE)
    try:
        service = checked(api(advapi, 'OpenServiceW', W.HANDLE, W.HANDLE,
                              W.LPCWSTR, W.DWORD)(
                                  manager, 'CodexSandboxService.OpenAI.Codex', 5))
        try:
            status = (W.DWORD * 9)()
            needed = W.DWORD()
            checked(api(advapi, 'QueryServiceStatusEx', W.BOOL, W.HANDLE, C.c_int,
                        C.c_void_p, W.DWORD, C.POINTER(W.DWORD))(
                            service, 0, status, C.sizeof(status), C.byref(needed)))
            service_type, state, service_pid = status[0], status[1], status[7]
            if service_type != 0x210 or state != 4 or service_pid != pid:
                return False

            class Config(C.Structure):
                _fields_ = [('service_type', W.DWORD), ('start_type', W.DWORD),
                            ('error_control', W.DWORD), ('binary', W.LPWSTR),
                            ('load_group', W.LPWSTR), ('tag', W.DWORD),
                            ('dependencies', W.LPWSTR), ('account', W.LPWSTR),
                            ('display_name', W.LPWSTR)]

            query = api(advapi, 'QueryServiceConfigW', W.BOOL, W.HANDLE, C.c_void_p,
                        W.DWORD, C.POINTER(W.DWORD))
            if query(service, None, 0, C.byref(needed)) or C.get_last_error() != 122:
                return False
            if not C.sizeof(Config) <= needed.value <= 8192:
                return False
            buf = C.create_string_buffer(needed.value)
            checked(query(service, buf, len(buf), C.byref(needed)))
            config = Config.from_buffer(buf)
            return config.service_type == service_type and config.account == 'LocalSystem'
        finally:
            close_service(service)
    finally:
        close_service(manager)


def assert_no_operator_agents():
    """Do not activate while known Codex/ChatGPT processes have Operator rights.

    This is an accidental privileged-session guard, not a defence against a
    malicious local administrator or renamed arbitrary software.
    """
    class Entry(C.Structure):
        _fields_ = [('size', W.DWORD), ('usage', W.DWORD), ('pid', W.DWORD),
                    ('heap', C.c_size_t), ('module', W.DWORD), ('threads', W.DWORD),
                    ('parent', W.DWORD), ('priority', W.LONG), ('flags', W.DWORD),
                    ('name', W.WCHAR * 260)]
    snapshot = api('kernel32', 'CreateToolhelp32Snapshot', W.HANDLE, W.DWORD, W.DWORD)(2, 0)
    if snapshot == C.c_void_p(-1).value:
        raise C.WinError(C.get_last_error())
    entry = Entry()
    entry.size = C.sizeof(entry)
    try:
        operator_agent = False
        unavailable = None
        more = api('kernel32', 'Process32FirstW', W.BOOL, W.HANDLE, C.POINTER(Entry))(
            snapshot, C.byref(entry))
        while more:
            name = entry.name.casefold()
            if name.startswith(('codex', 'chatgpt')) and name.endswith('.exe'):
                process = api('kernel32', 'OpenProcess', W.HANDLE, W.DWORD, W.BOOL, W.DWORD)(
                    0x1000, False, entry.pid)
                if process:
                    try:
                        operator_agent |= process_sid(process) == OPERATOR_SID
                    except OSError as exc:
                        unavailable = exc
                    finally:
                        close(process)
                else:
                    error = C.get_last_error()
                    try:
                        known_service = (error == 5 and name == 'codex-windows-sandbox-service.exe'
                                         and is_system_sandbox_service(entry.pid))
                    except OSError:
                        known_service = False
                    if not known_service:
                        unavailable = C.WinError(error)
            more = api('kernel32', 'Process32NextW', W.BOOL, W.HANDLE, C.POINTER(Entry))(
                snapshot, C.byref(entry))
        error = C.get_last_error()
        if error not in (0, 18):
            raise OSError(error, 'Process enumeration incomplete')
        if operator_agent:
            raise PermissionError('Operator-identity AI process is still running; protected activation blocked')
        if unavailable is not None:
            raise PermissionError('Cannot verify an AI process owner; protected activation blocked') from unavailable
    finally:
        close(snapshot)
