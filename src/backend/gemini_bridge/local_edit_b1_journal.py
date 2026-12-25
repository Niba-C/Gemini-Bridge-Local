"""Single-attempt, local B1 evidence. No replay, restore, or project calls."""
from contextlib import contextmanager
from hashlib import sha256
import hmac
import json
import os
import re
import stat
from uuid import uuid4

from .local_edit_plan import DraftFailure, exact_json
from .local_edit_security import _private_ok_acl, _state
from .local_edit_store import DIRECTORY as DRAFTS, MAX_TOTAL, _private_dir, _identity

DIRECTORY = "edit-trial-attempts"
CLAIM = "b1-claim.v1"
FILES = ("intent.json", "publishing.json", "terminal.json", "verified.json")
CLEAR = "0"*32
_TOKEN = re.compile(r"[0-9a-f]{32}")
MAX = 160 * 1024
MAX_DRAFT_COUNT = 20
NOFOLLOW = os.O_NOFOLLOW | os.O_NONBLOCK
OUTCOMES = {"rejected", "conflict", "written_verified", "unknown"}

def private(info):
    return (stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and
            stat.S_IMODE(info.st_mode) == 0o600 and info.st_nlink == 1 and
            getattr(info, "st_flags", 0) == 0 and 0 < info.st_size <= MAX)

def stable(info):
    return (_identity(info),info.st_size,info.st_mtime_ns,info.st_ctime_ns,
            info.st_mode,info.st_uid,info.st_gid,info.st_nlink,getattr(info,"st_flags",0))

def claim_bytes(key, binding, attempt):
    payload=attempt.encode("ascii")
    signing=b"bridge B1 used guard v1\0"+binding["installation"].encode("ascii")+b"\0"+binding["generation"].encode("ascii")
    return b"GBLB1C1:"+payload+b":"+hmac.new(key,signing+payload,sha256).hexdigest().encode("ascii")+b"\n"


def _claim_read(fd, key, binding):
    info=os.fstat(fd)
    if not private(info):
        raise DraftFailure("evidence_unavailable")
    _private_ok_acl(fd)
    raw=os.pread(fd,128,0)
    if len(raw)!=info.st_size or len(raw)!=106 or stable(info)!=stable(os.fstat(fd)):
        raise DraftFailure("evidence_unavailable")
    attempt=raw[8:40].decode("ascii")
    if not _TOKEN.fullmatch(attempt) or not hmac.compare_digest(raw,claim_bytes(key,binding,attempt)):
        raise DraftFailure("evidence_unavailable")
    return attempt,info


def initialize(state, state_identity, key, installation, generation):
    """Provision and pin both private areas only in explicit first B1 registration."""
    binding={"installation":installation,"generation":generation}
    with _state(state,state_identity) as fd:
        os.mkdir(DIRECTORY,0o700,dir_fd=fd)
        evidence=os.open(DIRECTORY,os.O_DIRECTORY|os.O_RDONLY|NOFOLLOW,dir_fd=fd)
        try:
            info=os.fstat(evidence)
            if not _private_dir(info):
                raise DraftFailure("evidence_unavailable")
            _private_ok_acl(evidence)
            os.fsync(evidence)
            expected_dir=_identity(info)
            if _identity(os.stat(DIRECTORY,dir_fd=fd,follow_symlinks=False))!=expected_dir:
                raise DraftFailure("evidence_unavailable")
        finally:
            os.close(evidence)
        claim=os.open(CLAIM,os.O_RDWR|os.O_CREAT|os.O_EXCL|NOFOLLOW,0o600,dir_fd=fd)
        try:
            raw=claim_bytes(key,binding,CLEAR)
            if os.write(claim,raw)!=len(raw):
                raise DraftFailure("evidence_unavailable")
            os.fsync(claim)
            claimed,stamp=_claim_read(claim,key,binding)
            if claimed!=CLEAR or stable(stamp)!=stable(os.stat(CLAIM,dir_fd=fd,follow_symlinks=False)):
                raise DraftFailure("evidence_unavailable")
            expected_claim=_identity(stamp)
        finally:
            os.close(claim)
        os.fsync(fd)
        return expected_dir,expected_claim


class Journal:
    def __init__(self, store):
        self.store = store

    @contextmanager
    def opened(self):
        state = self.store.state
        statefd = os.open(state, os.O_DIRECTORY | os.O_RDONLY | NOFOLLOW)
        fd = None
        try:
            def proof():
                self.store._prove(statefd)
                self.store.verify_key()
                live=os.fstat(fd)
                named=os.stat(DIRECTORY,dir_fd=statefd,follow_symlinks=False)
                if (not _private_dir(live) or not _private_dir(named)
                        or getattr(live,"st_flags",0) or _identity(live)!=_identity(named)
                        or _identity(live)!=self.store.bound["registration"]["b1_evidence_identity"]):
                    raise DraftFailure("evidence_unavailable")
                _private_ok_acl(fd)
            fd=os.open(DIRECTORY,os.O_DIRECTORY|os.O_RDONLY|NOFOLLOW,dir_fd=statefd)
            proof()
            yield statefd,fd,proof
            proof()
        finally:
            if fd is not None:
                os.close(fd)
            os.close(statefd)

    def signature(self, entry):
        return hmac.new(self.store.observation_key,b"bridge B1 local evidence v1\0"+exact_json(entry),sha256).hexdigest()

    def decode(self, fd, name):
        try:
            leaf=os.open(name,os.O_RDONLY|NOFOLLOW,dir_fd=fd)
        except FileNotFoundError:
            return None
        with os.fdopen(leaf,"rb") as src:
            info=os.fstat(leaf)
            if not private(info):
                raise DraftFailure("evidence_unavailable")
            _private_ok_acl(leaf)
            raw=src.read(MAX+1)
            if (len(raw)!=info.st_size or stable(info)!=stable(os.fstat(leaf))
                    or stable(info)!=stable(os.stat(name,dir_fd=fd,follow_symlinks=False))):
                raise DraftFailure("evidence_unavailable")
        item=json.loads(raw.decode("ascii"))
        if (type(item) is not dict or set(item)!={"fact","mac"} or type(item["mac"]) is not str
                or not hmac.compare_digest(item["mac"],self.signature(item["fact"]))):
            raise DraftFailure("evidence_unavailable")
        fact=item["fact"]
        if (type(fact) is not dict or set(fact)!={"format","phase","install","generation","attempt","directory","body"}
                or fact["format"]!=1 or fact["phase"]!=name[:-5]
                or fact["install"]!=self.store.bound["installation"]
                or fact["generation"]!=self.store.bound["registration"]["generation"]
                or fact["directory"]!=_identity(os.fstat(fd))
                or type(fact["body"]) is not dict or type(fact["attempt"]) is not str
                or not re.fullmatch(r"[0-9a-f]{32}",fact["attempt"])):
            raise DraftFailure("evidence_unavailable")
        return fact

    def _claim(self, statefd, fd):
        key=self.store.observation_key
        bound=self.store.bound
        binding={"installation":bound["installation"],"generation":bound["registration"]["generation"]}
        attempt,info=_claim_read(fd,key,binding)
        named=os.stat(CLAIM,dir_fd=statefd,follow_symlinks=False)
        if (stable(info)!=stable(named) or _identity(info)!=bound["registration"]["b1_claim_identity"]):
            raise DraftFailure("evidence_unavailable")
        return attempt,binding

    def claim(self, attempt):
        if not _TOKEN.fullmatch(attempt) or attempt==CLEAR:
            raise DraftFailure("evidence_unavailable")
        with self.opened() as (statefd,fd,proof):
            with os.scandir(fd) as entries:
                if next(entries,None) is not None:
                    raise DraftFailure("evidence_unavailable")
            claimfd=os.open(CLAIM,os.O_RDWR|NOFOLLOW,dir_fd=statefd)
            try:
                old,binding=self._claim(statefd,claimfd)
                if old!=CLEAR:
                    raise DraftFailure("evidence_unavailable")
                raw=claim_bytes(self.store.observation_key,binding,attempt)
                if os.pwrite(claimfd,raw,0)!=len(raw):
                    raise DraftFailure("evidence_unavailable")
                os.fsync(claimfd)
                reopened=os.open(CLAIM,os.O_RDONLY|NOFOLLOW,dir_fd=statefd)
                try:
                    if self._claim(statefd,reopened)[0]!=attempt or self._claim(statefd,claimfd)[0]!=attempt:
                        raise DraftFailure("evidence_unavailable")
                finally:
                    os.close(reopened)
                proof()
            finally:
                os.close(claimfd)

    def snapshot(self):
        with self.opened() as (statefd,fd,_):
            claimfd=os.open(CLAIM,os.O_RDONLY|NOFOLLOW,dir_fd=statefd)
            try:
                claim=self._claim(statefd,claimfd)[0]
                found=[self.decode(fd,n) for n in FILES]
                if self._claim(statefd,claimfd)[0]!=claim:
                    raise DraftFailure("evidence_unavailable")
            finally:
                os.close(claimfd)
        i,p,t,v=found
        if ((i is None and (p is not None or t is not None or v is not None))
                or any(x and x["attempt"]!=claim for x in found)
                or (t and t["body"].get("status") not in OUTCOMES)
                or (t and t["body"]["status"]=="written_verified" and not p)
                or (v and (not t or t["body"]["status"]!="written_verified"
                           or v["body"]!={"durable_terminal_sha":sha256(exact_json(t)).hexdigest()}))):
            raise DraftFailure("evidence_unavailable")
        return [None if claim==CLEAR else claim,*found]

    def _capacity(self, statefd, fd, added, *, first=False):
        total=0
        # Both installation arenas count toward the existing private content quota.
        for entry in os.scandir(fd):
            if entry.name not in FILES or not private(meta:=entry.stat(follow_symlinks=False)):
                raise DraftFailure("evidence_unavailable")
            total+=meta.st_size
        drafts=os.open(DRAFTS,os.O_DIRECTORY|os.O_RDONLY|NOFOLLOW,dir_fd=statefd)
        try:
            self.store._prove(statefd,drafts)
            count=0
            for entry in os.scandir(drafts):
                meta=entry.stat(follow_symlinks=False)
                if (count>=MAX_DRAFT_COUNT or not re.fullmatch(r"draft-[0-9a-f]{32}\.json",entry.name)
                        or not stat.S_ISREG(meta.st_mode) or meta.st_nlink!=1 or not 0<meta.st_size<=384*1024):
                    raise DraftFailure("evidence_unavailable")
                total+=meta.st_size
                count+=1
        finally:
            os.close(drafts)
        # Reserve both subsequent records before project staging is permitted.
        reserve=16*1024 if first else 0
        if total+added+reserve>MAX_TOTAL:
            raise DraftFailure("evidence_capacity")

    def commit(self, name, attempt, body, verify=lambda: None):
        if name not in FILES:
            raise DraftFailure("evidence_unavailable")
        with self.opened() as (statefd,fd,proof):
            claimfd=os.open(CLAIM,os.O_RDONLY|NOFOLLOW,dir_fd=statefd)
            try:
                if self._claim(statefd,claimfd)[0]!=attempt or self.decode(fd,name) is not None:
                    raise DraftFailure("evidence_unavailable")
            finally:
                os.close(claimfd)
            fact={"format":1,"phase":name[:-5],"install":self.store.bound["installation"],
                  "generation":self.store.bound["registration"]["generation"],
                  "attempt":attempt,"directory":_identity(os.fstat(fd)),"body":body}
            raw=exact_json({"fact":fact,"mac":self.signature(fact)})
            if len(raw)>MAX:
                raise DraftFailure("evidence_capacity")
            self._capacity(statefd,fd,len(raw),first=name=="intent.json")
            staged=".writing-"+uuid4().hex
            leaf=os.open(staged,os.O_WRONLY|os.O_CREAT|os.O_EXCL|NOFOLLOW,0o600,dir_fd=fd)
            # Never remove unverified staging; if any stage fails, marker is preserved.
            with os.fdopen(leaf,"wb") as out:
                out.write(raw)
                out.flush()
                os.fsync(leaf)
                _private_ok_acl(leaf)
                info=os.fstat(leaf)
                if not private(info):
                    raise DraftFailure("evidence_unavailable")
                proof()
                verify()
                proof()
                if stable(info)!=stable(os.stat(staged,dir_fd=fd,follow_symlinks=False)):
                    raise DraftFailure("evidence_unavailable")
                os.link(staged,name,src_dir_fd=fd,dst_dir_fd=fd,follow_symlinks=False)
                marker=os.stat(staged,dir_fd=fd,follow_symlinks=False)
                linked=os.stat(name,dir_fd=fd,follow_symlinks=False)
                if (_identity(marker)!=_identity(info) or _identity(linked)!=_identity(info)
                        or marker.st_nlink!=2 or linked.st_nlink!=2):
                    raise DraftFailure("evidence_unavailable")
                os.unlink(staged,dir_fd=fd)
                os.fsync(fd)
                if self.decode(fd,name)!=fact:
                    raise DraftFailure("evidence_unavailable")
        return fact
