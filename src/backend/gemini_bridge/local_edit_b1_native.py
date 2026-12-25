"""Supported Mac APFS native clone + atomic swap primitives."""
from contextlib import contextmanager
import ctypes as C
import os
import sys

from .local_edit_plan import DraftFailure, MAX_FILE, leaf_fact, parent_fact
from .local_edit_security import (
    _darwin, _supported_volume, _names, _provenance, _acl,
    _observed_stat, PROVENANCE, _project_metadata_full,
)
from .local_edit_trial import _NOFOLLOW
from .local_edit_physical import PhysicalRefusal, read_fd_content


class Native:
    def __init__(self):
        if sys.platform != "darwin" or os.uname().machine != "arm64":
            raise DraftFailure("native_b1_unavailable")
        self.api = _darwin()
        lib = C.CDLL(None, use_errno=True)
        integer = C.c_int
        self.clone = lib.fclonefileat
        self.clone.argtypes = (integer, integer, C.c_char_p, C.c_int)
        self.clone.restype = integer
        self.exchange = lib.renameatx_np
        self.exchange.argtypes = (integer, C.c_char_p, integer, C.c_char_p, C.c_uint)
        self.exchange.restype = integer

    def native_clone(self, src, directory, leaf):
        if self.clone(src, directory, os.fsencode(leaf), 0x0004):  # CLONE_ACL
            raise DraftFailure("clone_unavailable")

    def native_swap(self, directory, target, staged):
        if self.exchange(directory, os.fsencode(target), directory, os.fsencode(staged), 0x00000002):  # RENAME_SWAP
            raise DraftFailure("exchange_not_verified")

    def private_swap_available(self, state_dir, parent):
        from .local_edit_c1_native import RENAME_SWAP_CAP, require_volume_capability, volume_attr_reader
        from .local_edit_security import SecurityRefusal
        reason = "native_private_stage_unavailable"
        try:
            if os.fstat(state_dir).st_dev != os.fstat(parent).st_dev:
                raise DraftFailure(reason)
            query = volume_attr_reader(C.CDLL(None, use_errno=True))
            for fd in (state_dir, parent):
                require_volume_capability(fd, self.api, query, RENAME_SWAP_CAP, reason=reason)
        except (AttributeError, OSError, SecurityRefusal):
            raise DraftFailure(reason) from None

    def native_swap_private(self, state_dir, staged, parent, target):
        if self.exchange(state_dir, os.fsencode(staged), parent, os.fsencode(target), 0x00000012):  # SWAP | NOFOLLOW_ANY
            raise DraftFailure("exchange_not_verified")

    def observe(self, fd, bound, key, *, parts=("fixture.txt",)):
        info = os.fstat(fd)
        tag, role_class, acl, opaque, attrs = _project_metadata_full(
            fd, info, parts=parts, role="target_file", registration=bound, secret=key)
        try:
            raw = read_fd_content(
                fd, info, api=self.api, role_class=role_class, acl_class=acl, opaque=opaque,
                attribute=PROVENANCE, max_file=MAX_FILE, supported_volume=_supported_volume,
                names=_names, acl=_acl, provenance=_provenance, observed_stat=_observed_stat,
                expected_attrs=attrs)
        except PhysicalRefusal as exc:
            raise DraftFailure(exc.args[0]) from None
        return {
            "fact": leaf_fact(info),
            "tag": tag,
            "class": (*parent_fact(info)[2:], info.st_nlink, acl),
            "attrs": attrs,
            "opaque": opaque,
            "bytes": raw,
        }

    @contextmanager
    def file(self, directory, name, *, writable=False):
        fd = os.open(name, (os.O_RDWR if writable else os.O_RDONLY) | _NOFOLLOW, dir_fd=directory)
        try:
            yield fd
        finally:
            os.close(fd)

    @staticmethod
    def fill(fd, raw):
        at = 0
        while at < len(raw):
            n = os.pwrite(fd, raw[at:], at)
            if not n:
                raise DraftFailure("staging_unavailable")
            at += n
        os.ftruncate(fd, len(raw))
        os.fsync(fd)
