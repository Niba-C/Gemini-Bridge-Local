"""A2-R3 private, read-only project security observations; no project mutation paths."""
from __future__ import annotations

from contextlib import contextmanager
import ctypes as C
import errno
from functools import lru_cache
import hmac
import json
import os
from secrets import token_bytes
import stat
import sys

from .local_edit_physical import MACL, PhysicalRefusal, read_fd_metadata

POLICY = "a2-native-metadata-v2"
RECORD_VERSION = 2
KEY_NAME = "proof-key-v2.bin"
PROVENANCE = b"com.apple.provenance"
PROJECT_UNAVAILABLE = "metadata_unavailable"
PROJECT_UNSUPPORTED = "metadata_unsupported"
_MAX_LIST = 512
_MAX_ATTRIBUTE = 64
_FD_FLAGS = os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_OPEN_DIR = _FD_FLAGS | os.O_DIRECTORY | os.O_RDONLY
_LOCAL = 0x00001000  # Darwin MNT_LOCAL
_MOUNT_UNSUPPORTED = 0x00000001 | 0x00200000  # MNT_RDONLY, MNT_IGNORE_OWNERSHIP


class SecurityRefusal(Exception):
    pass


def _bind(lib, name, result, *args):
    fn = getattr(lib, name)
    fn.restype, fn.argtypes = result, list(args)
    return fn


class _DarwinStatFS(C.Structure):
    """64-bit layout documented in the Darwin SDK sys/mount.h."""
    _fields_ = [
        ("bsize", C.c_uint32), ("iosize", C.c_int32),
        ("blocks", C.c_uint64), ("bfree", C.c_uint64), ("bavail", C.c_uint64),
        ("files", C.c_uint64), ("ffree", C.c_uint64), ("fsid", C.c_int32 * 2),
        ("owner", C.c_uint32), ("type", C.c_uint32), ("flags", C.c_uint32), ("subtype", C.c_uint32),
        ("fstypename", C.c_char * 16), ("mount_to", C.c_char * 1024), ("mount_from", C.c_char * 1024),
        ("flags_ext", C.c_uint32), ("reserved", C.c_uint32 * 7),
    ]


@lru_cache(maxsize=1)
def _darwin():
    if C.sizeof(_DarwinStatFS) != 2168 or os.uname().machine != "arm64":
        raise SecurityRefusal(PROJECT_UNSUPPORTED)
    lib = C.CDLL(None, use_errno=True)
    fd, ptr, size = C.c_int, C.c_void_p, C.c_size_t
    return (
        _bind(lib,"fstatfs",fd,fd,C.POINTER(_DarwinStatFS)),
        _bind(lib,"flistxattr",C.c_ssize_t,fd,ptr,size,fd),
        _bind(lib,"fgetxattr",C.c_ssize_t,fd,C.c_char_p,ptr,size,C.c_uint32,fd),
        _bind(lib,"acl_get_fd_np",ptr,fd,fd),
        _bind(lib,"acl_get_entry",fd,ptr,fd,C.POINTER(ptr)),
        _bind(lib,"acl_free",fd,ptr),
    )


def _supported_volume(fd, api):
    v = _DarwinStatFS()
    if api[0](fd, C.byref(v)) != 0:
        raise SecurityRefusal(PROJECT_UNAVAILABLE)
    if v.fstypename != b"apfs" or not v.flags & _LOCAL or v.flags & _MOUNT_UNSUPPORTED:
        raise SecurityRefusal(PROJECT_UNSUPPORTED)


def _names(fd, api):
    listing = api[1]
    n = listing(fd, None, 0, 0)
    if n < 0:
        raise SecurityRefusal(PROJECT_UNAVAILABLE)
    if n > _MAX_LIST:
        raise SecurityRefusal(PROJECT_UNSUPPORTED)
    if not n:
        return ()
    buf = C.create_string_buffer(n)
    if listing(fd, buf, n, 0) != n or not buf.raw.endswith(b"\0"):
        raise SecurityRefusal(PROJECT_UNAVAILABLE)
    out = tuple(sorted(buf.raw[:-1].split(b"\0")))
    if not all(out) or len(out) != len(set(out)):
        raise SecurityRefusal(PROJECT_UNAVAILABLE)
    return out


def _acl(fd, api):
    _, _, _, get, first, free = api
    C.set_errno(0)
    obj = get(fd, 0x100)  # ACL_TYPE_EXTENDED
    if obj is None:
        if C.get_errno() == errno.ENOENT:
            return "absent"
        raise SecurityRefusal(PROJECT_UNAVAILABLE)
    try:
        p = C.c_void_p()
        C.set_errno(0)
        rc = first(obj, 0, C.byref(p))  # ACL_FIRST_ENTRY
        if rc == 0:
            raise SecurityRefusal(PROJECT_UNSUPPORTED)
        if rc == -1 and C.get_errno() == errno.EINVAL:
            return "empty"
        raise SecurityRefusal(PROJECT_UNAVAILABLE)
    finally:
        free(obj)


def _provenance(fd, api):
    getter = api[2]
    size = getter(fd, PROVENANCE, None, 0, 0, 0)
    if size < 0:
        raise SecurityRefusal(PROJECT_UNAVAILABLE)
    if not 0 < size <= _MAX_ATTRIBUTE:
        raise SecurityRefusal(PROJECT_UNSUPPORTED)
    buf = C.create_string_buffer(size)
    try:
        if getter(fd, PROVENANCE, buf, size, 0, 0) != size:
            raise SecurityRefusal(PROJECT_UNAVAILABLE)
        return buf.raw
    finally:
        C.memset(buf, 0, size)


def _private_ok_acl(fd, *, directory=False):
    if sys.platform == "darwin":
        api = _darwin()
        _acl(fd, api)
        allowed = ((), (PROVENANCE,), (MACL,), (MACL, PROVENANCE)) if directory else ((), (PROVENANCE,))
        if _names(fd, api) not in allowed:
            raise SecurityRefusal("state_unavailable")
    elif sys.platform.startswith("linux"):
        if os.listxattr(fd):
            raise SecurityRefusal("state_unavailable")
    else:
        raise SecurityRefusal("state_unavailable")


def _id(info):
    return (info.st_dev, info.st_ino)


def _observed_stat(info):
    return (*_id(info), info.st_mode, info.st_uid, info.st_gid, info.st_nlink, info.st_size,
            getattr(info,"st_flags",0), info.st_mtime_ns, info.st_ctime_ns)


def _mode(info, directory):
    return ((stat.S_ISDIR if directory else stat.S_ISREG)(info.st_mode)
            and info.st_uid == os.getuid() and stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600)
            and getattr(info, "st_flags", 0) == 0 and (directory or (info.st_nlink == 1 and info.st_size == 32)))


@contextmanager
def _state(state, expected):
    fd = os.open(state, _OPEN_DIR)
    try:
        def verify():
            a, b = os.fstat(fd), state.lstat()
            if list(_id(a)) != expected or _id(a) != _id(b) or not _mode(a,True) or not _mode(b,True):
                raise SecurityRefusal("state_unavailable")
            _private_ok_acl(fd, directory=True)
        verify()
        yield fd
        verify()
    finally:
        os.close(fd)


def _read_key(fd):
    source = os.open(KEY_NAME, _FD_FLAGS | os.O_RDONLY, dir_fd=fd)
    try:
        before = os.fstat(source)
        if not _mode(before, False):
            raise SecurityRefusal("state_unavailable")
        _private_ok_acl(source)
        raw = os.read(source, 33)
        if (len(raw)!=32 or not any(raw)
            or _observed_stat(before)!=_observed_stat(os.fstat(source))
            or _observed_stat(before)!=_observed_stat(os.stat(KEY_NAME,dir_fd=fd,follow_symlinks=False))):
            raise SecurityRefusal("state_unavailable")
        return raw, _observed_stat(before)
    finally:
        os.close(source)


def key_for_trial(state, expected):
    with _state(state, expected) as fd:
        return _read_key(fd)


def initialize_trial_key(state, expected):
    """Only for explicit first owner registration under its management lock."""
    with _state(state, expected) as fd:
        # Do not adopt a stranded or unpinned key after an interrupted registration.
        kfd = os.open(KEY_NAME, _FD_FLAGS | os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=fd)
        try:
            key = token_bytes(32)
            if os.write(kfd, key) != len(key):
                raise SecurityRefusal("state_unavailable")
            os.fsync(kfd)
            generated = os.fstat(kfd)
            if not _mode(generated, False):
                raise SecurityRefusal("state_unavailable")
            pinned = _read_key(fd)
            if (not stable_key((key, _observed_stat(generated)), pinned)
                    or _observed_stat(generated) != _observed_stat(os.fstat(kfd))):
                raise SecurityRefusal("state_unavailable")
            os.fsync(fd)
            return pinned
        finally:
            os.close(kfd)


def key_commitment(value, installation):
    key, stamp = value
    body = json.dumps([POLICY,installation,list(stamp)], separators=(",",":")).encode("ascii")
    return hmac.new(key, b"bridge owner key v2\0"+body, "sha256").hexdigest()


def require_committed_key(state, expected, installation, commitment):
    value = key_for_trial(state, expected)
    if not hmac.compare_digest(key_commitment(value, installation),commitment):
        raise SecurityRefusal("state_unavailable")
    return value


def stable_key(a,b):
    return a[1] == b[1] and hmac.compare_digest(a[0], b[0])


def _component_body(relative_parts, role, binding, scalar, attr_class, acl):
    return json.dumps(
        [POLICY,role,list(relative_parts),binding["installation"],binding["registration"]["generation"],
         binding["registration"]["root_identity"],scalar,attr_class,acl],
         ensure_ascii=True,sort_keys=True,separators=(",",":"),
    ).encode("ascii")


_UF_HIDDEN = 0x8000


def _project_metadata_full(fd, info, *, parts, role, registration, secret):
    """Internal single-observation sample; opaque attributes stay in memory."""
    if role not in {"root", "root_parent", "ancestor", "direct_parent", "target_file"}:
        raise SecurityRefusal(PROJECT_UNSUPPORTED)
    directory = role != "target_file"
    personal = bool(registration.get("registration", {}).get("editable"))
    check = stat.S_ISDIR if directory else stat.S_ISREG
    required = 0o700 if directory else 0o600
    forbidden_mode = 0o7002 if personal else (0o7022 | (0 if directory else 0o111))
    raw_flags = getattr(info, "st_flags", 0)
    bad_flags = (raw_flags & ~_UF_HIDDEN) if personal else raw_flags
    if (not check(info.st_mode) or info.st_uid != os.getuid()
            or info.st_dev != registration["registration"]["root_identity"][0]
            or (info.st_mode & required) != required or info.st_mode & forbidden_mode
            or bad_flags or (not directory and info.st_nlink != 1)):
        raise SecurityRefusal(PROJECT_UNSUPPORTED)
    try:
        attr_class, acl, prv, attrs = read_fd_metadata(
            fd, info, darwin=_darwin, supported_volume=_supported_volume, names=_names,
            acl=_acl, provenance=_provenance, observed_stat=_observed_stat,
            attribute=PROVENANCE, directory=directory, personal=personal,
        )
    except PhysicalRefusal as exc:
        code = PROJECT_UNSUPPORTED if exc.args[0] == "unsupported" else PROJECT_UNAVAILABLE
        raise SecurityRefusal(code) from None
    scalar = [info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, raw_flags]
    if not directory:
        scalar.append(info.st_nlink)
    body = _component_body(parts, role, registration, scalar, attr_class, acl)
    # Stored only in the owner-private authenticated record, never returned.
    tag = hmac.new(secret, b"bridge metadata v2\0" + body + b"\0" + prv, "sha256").hexdigest()
    return tag, attr_class, acl, prv, attrs


def _project_metadata_parts(fd, info, *, parts, role, registration, secret):
    tag, attr_class, acl, prv, _ = _project_metadata_full(
        fd, info, parts=parts, role=role, registration=registration, secret=secret,
    )
    return tag, attr_class, acl, prv


def project_metadata(fd, info, *, parts, role, registration, secret):
    return _project_metadata_full(fd, info, parts=parts, role=role,
                                  registration=registration, secret=secret)[0]
