"""Shared FD read choreography and physical comparisons for macOS APFS and Linux."""
from __future__ import annotations

import os
import sys
from hmac import compare_digest

PROVENANCE = b"com.apple.provenance"
MACL = b"com.apple.macl"
SAFE_PERSONAL_XATTRS = frozenset({
    PROVENANCE,
    MACL,
    b"com.apple.FinderInfo",
    b"com.apple.TextEncoding",
    b"com.apple.lastuseddate#PS",
    b"com.apple.metadata:_kMDItemUserTags",
})
_CLONE_EPHEMERAL_XATTRS = frozenset({PROVENANCE, MACL})

_FILE_ATTR_SETS = frozenset({
    (),
    (PROVENANCE,),
})

_DIR_ATTR_SETS = frozenset({
    (),
    (PROVENANCE,),
    (MACL,),
    (MACL, PROVENANCE),
})


class PhysicalRefusal(Exception):
    """A local read/consistency failure, never a product/QA receipt."""


def _attr_class(attrs: tuple[bytes, ...], *, directory: bool, personal: bool = False) -> str:
    allowed = _DIR_ATTR_SETS if directory else _FILE_ATTR_SETS
    if attrs in allowed:
        if not attrs:
            return "darwin_plain"
        if attrs == (PROVENANCE,):
            return "darwin_provenance_only"
        if attrs == (MACL,):
            return "darwin_dir_macl"
        return "darwin_dir_macl_provenance"
    if personal and all(a in SAFE_PERSONAL_XATTRS for a in attrs):
        label = ",".join(a.decode("ascii") for a in attrs)
        return f"darwin_personal:{label}"
    raise PhysicalRefusal("unsupported")


def read_fd_metadata(fd, info, *, darwin, supported_volume, names, acl,
                     provenance, observed_stat, attribute=PROVENANCE, directory=False,
                     personal=False):
    """Read an already role/device-qualified FD. Bindings only query the FD."""
    try:
        if sys.platform == "darwin":
            api = darwin()
            supported_volume(fd, api)
            attrs = names(fd, api)
            attr_class = _attr_class(attrs, directory=directory, personal=personal)
            acl_class = acl(fd, api)
            opaque = provenance(fd, api) if attribute in attrs else b""
            if (names(fd, api) != attrs
                    or (attribute in attrs and not compare_digest(opaque, provenance(fd, api)))):
                raise PhysicalRefusal("unavailable")
        elif sys.platform.startswith("linux"):
            if os.listxattr(fd):
                raise PhysicalRefusal("unsupported")
            attrs, attr_class, acl_class, opaque = (), "linux_plain", "absent", b""
        else:
            raise PhysicalRefusal("unsupported")
    except (AttributeError, OSError):
        raise PhysicalRefusal("unavailable") from None
    if observed_stat(os.fstat(fd)) != observed_stat(info):
        raise PhysicalRefusal("unavailable")
    return attr_class, acl_class, opaque, attrs


def read_fd_content(fd, info, *, api, role_class, acl_class, opaque,
                    attribute, max_file, supported_volume, names, acl,
                    provenance, observed_stat, expected_attrs=None):
    """Read original bytes and recheck the same FD and prior attributes."""
    supported_volume(fd, api)
    if expected_attrs is None:
        if role_class not in {"darwin_plain", "darwin_provenance_only"}:
            raise PhysicalRefusal("metadata_unsupported")
        expected_attrs = (attribute,) if role_class == "darwin_provenance_only" else ()
    elif not all(a in SAFE_PERSONAL_XATTRS for a in expected_attrs):
        raise PhysicalRefusal("metadata_unsupported")
    if names(fd, api) != expected_attrs:
        raise PhysicalRefusal("metadata_unsupported")
    if info.st_size > max_file:
        raise PhysicalRefusal("file_too_large")
    raw = os.pread(fd, max_file + 1, 0)
    has_attr = attribute in expected_attrs
    if (len(raw) != info.st_size
            or names(fd, api) != expected_attrs
            or (has_attr and not compare_digest(opaque, provenance(fd, api)))
            or acl(fd, api) != acl_class
            or names(fd, api) != expected_attrs
            or observed_stat(info) != observed_stat(os.fstat(fd))):
        raise PhysicalRefusal("metadata_unavailable")
    return raw


def clone_compatible(origin, first):
    """Allow cross-object provenance/macl differences on APFS clones while keeping
    device, distinct inode, base security class (mode/uid/gid/flags/nlink/acl),
    non-ephemeral safe xattrs, and initial file bytes identical."""
    origin_attrs = origin.get("attrs", ())
    first_attrs = first.get("attrs", ())
    origin_core = tuple(a for a in origin_attrs if a not in _CLONE_EPHEMERAL_XATTRS)
    first_core = tuple(a for a in first_attrs if a not in _CLONE_EPHEMERAL_XATTRS)
    return (first["fact"][0] == origin["fact"][0]
            and first["fact"][1] != origin["fact"][1]
            and first["class"] == origin["class"]
            and all(a in SAFE_PERSONAL_XATTRS for a in origin_attrs)
            and all(a in SAFE_PERSONAL_XATTRS for a in first_attrs)
            and first_core == origin_core
            and first["bytes"] == origin["bytes"])


def same_physical_metadata(baseline, sample, *, same_stamp=False):
    upto = len(baseline["fact"]) if same_stamp else 7
    return (sample["fact"][:upto] == baseline["fact"][:upto]
            and sample["class"] == baseline["class"]
            and sample.get("attrs", ()) == baseline.get("attrs", ())
            and compare_digest(sample["opaque"], baseline["opaque"]))


def matches_expected_bytes(sample, expected_bytes):
    return sample["bytes"] == expected_bytes
