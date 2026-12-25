"""C1 new-object publication: no overwrite, fallback, cleanup or recovery."""
from contextlib import contextmanager
import ctypes as C
import errno
import os
import stat
import sys

from .local_edit_b2_store import Ledger,initialize as timeline_init
from .local_edit_plan import DraftFailure,digest,parent_fact,MAX_FILE
from .local_edit_security import _darwin,_state,_supported_volume,_private_ok_acl,_observed_stat,project_metadata

NAMESPACE=("c1-private","c1_directory_identity","c1_file_identity",b"C1 private timeline v1\0")
STAGING="c1-stage"
_NO=os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC
_DIR=os.O_RDONLY|os.O_DIRECTORY|_NO


class C1Ledger(Ledger):
    namespace=NAMESPACE


def _id(info):
    return [info.st_dev,info.st_ino]


def _private_directory(fd,parent,name,wanted):
    s=os.fstat(fd)
    if (not stat.S_ISDIR(s.st_mode) or stat.S_IMODE(s.st_mode)!=0o700 or s.st_uid!=os.getuid()
            or getattr(s,"st_flags",0) or _id(s)!=wanted
            or _id(os.stat(name,dir_fd=parent,follow_symlinks=False))!=wanted):
        raise DraftFailure("private_stage_unavailable")
    _private_ok_acl(fd, directory=True)


def initialize(state,state_id,key,installation,generation,*,namespace=NAMESPACE,staging=STAGING):
    with _state(state,state_id) as sd:
        os.mkdir(staging,0o700,dir_fd=sd)
        fd=os.open(staging,_DIR,dir_fd=sd)
        try:
            ident=_id(os.fstat(fd))
            _private_directory(fd,sd,staging,ident)
            os.fsync(fd);os.fsync(sd)
        finally:
            os.close(fd)
    d,f=timeline_init(state,state_id,key,installation,generation,namespace)
    return d,f,ident


@contextmanager
def stage_root(state,bound,*,staging=STAGING,identity_key="c1_stage_identity"):
    with _state(state,bound["state_identity"]) as sd:
        fd=os.open(staging,_DIR,dir_fd=sd)
        try:
            def verify():
                _private_directory(fd,sd,staging,bound["registration"][identity_key])
            verify()
            yield fd,verify
            verify()
        finally:
            os.close(fd)


class AttrList(C.Structure):
    _fields_=[("count",C.c_uint16),("reserved",C.c_uint16),
              ("common",C.c_uint32),("volume",C.c_uint32),("directory",C.c_uint32),
              ("file",C.c_uint32),("fork",C.c_uint32)]


RENAME_SWAP_CAP=0x00040000
RENAME_EXCL_CAP=0x00080000


def volume_attr_reader(lib):
    query=lib.fgetattrlist
    query.argtypes=(C.c_int,C.POINTER(AttrList),C.c_void_p,C.c_size_t,C.c_ulong)
    query.restype=C.c_int
    return query


def volume_bit_supported(buf,cap):
    return bool(buf[0]==C.sizeof(buf) and (buf[2]&buf[6]&cap))


def require_volume_capability(fd,api,query,cap,*,reason):
    _supported_volume(fd,api)
    attrs=AttrList(5,0,0,0x80020000,0,0,0) # ATTR_VOL_INFO | ATTR_VOL_CAPABILITIES
    buf=(C.c_uint32*9)() # length, capabilities[4], valid[4]; INTERFACES index 1
    if C.sizeof(AttrList)!=24 or query(fd,C.byref(attrs),buf,C.sizeof(buf),0) or not volume_bit_supported(buf,cap):
        raise DraftFailure(reason)


class Native:
    def __init__(self):
        if sys.platform!="darwin" or os.uname().machine!="arm64":
            raise DraftFailure("native_c1_unavailable")
        self.api=_darwin()
        lib=C.CDLL(None,use_errno=True)
        self.rename=lib.renameatx_np
        self.rename.argtypes=(C.c_int,C.c_char_p,C.c_int,C.c_char_p,C.c_uint)
        self.rename.restype=C.c_int
        self.attr=volume_attr_reader(lib)

    def available(self,source,dest):
        if C.sizeof(AttrList)!=24 or os.fstat(source).st_dev!=os.fstat(dest).st_dev:
            raise DraftFailure("native_c1_unavailable")
        for fd in (source,dest):
            require_volume_capability(fd,self.api,self.attr,RENAME_EXCL_CAP,reason="native_c1_unavailable")

    def publish(self,source,name,target,leaf):
        # Exactly two fixed simple basenames relative to verified directory FDs.
        # Unsupported flags are fatal, never retried with an ordinary rename.
        if self.rename(source,os.fsencode(name),target,os.fsencode(leaf),0x00000014):
            if C.get_errno()==errno.EEXIST:
                raise DraftFailure("exclusive_target_exists")
            raise DraftFailure("exclusive_publish_unverified")


def observation(fd,bound,key,parts,*,directory,need_empty=True,expected_mode=None):
    info=os.fstat(fd)
    want=(0o700 if directory else 0o600) if expected_mode is None else expected_mode
    if stat.S_IMODE(info.st_mode)!=want:
        raise DraftFailure("metadata_unsupported")
    role="direct_parent" if directory else "target_file"
    tag=project_metadata(fd,info,parts=parts,role=role,registration=bound,secret=key)
    if directory:
        with os.scandir(fd) as entries:
            if need_empty and next(entries,None) is not None:
                raise DraftFailure("directory_not_empty")
        number=None
    else:
        raw=os.pread(fd,MAX_FILE+1,0)
        if len(raw)!=info.st_size or len(raw)>MAX_FILE:
            raise DraftFailure("file_changed")
        number=digest(raw)
    if _observed_stat(info)!=_observed_stat(os.fstat(fd)):
        raise DraftFailure("workspace_changed")
    return {"fact":parent_fact(info),"tag":tag,"sha256":number}


@contextmanager
def opened(parent,name,*,directory):
    fd=os.open(name,_DIR if directory else os.O_RDONLY|_NO,dir_fd=parent)
    try:
        def named():
            if _observed_stat(os.fstat(fd))!=_observed_stat(os.stat(name,dir_fd=parent,follow_symlinks=False)):
                raise DraftFailure("workspace_changed")
        named()
        yield fd
        named()
    finally:
        os.close(fd)


def materialize(private,name,raw,*,file_mode=0o600,dir_mode=0o700):
    if raw is None:
        os.mkdir(name,dir_mode,dir_fd=private)
        with opened(private,name,directory=True) as fd:
            if stat.S_IMODE(os.fstat(fd).st_mode)!=dir_mode:
                os.fchmod(fd,dir_mode)
            os.fsync(fd)
    else:
        fd=os.open(name,os.O_WRONLY|os.O_EXCL|os.O_CREAT|_NO,file_mode,dir_fd=private)
        try:
            if stat.S_IMODE(os.fstat(fd).st_mode)!=file_mode:
                os.fchmod(fd,file_mode)
            pending=memoryview(raw)
            while pending:
                n=os.write(fd,pending)
                if not n: raise DraftFailure("private_stage_unavailable")
                pending=pending[n:]
            os.fsync(fd)
        finally: os.close(fd)
    os.fsync(private)
