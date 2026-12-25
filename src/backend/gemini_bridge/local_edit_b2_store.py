"""Private B2 history only. Never opens project files or exposes records to MCP."""
from contextlib import contextmanager, closing
from hashlib import sha256
import hmac
import json
import os
import re
import sqlite3
import stat

from .local_edit_plan import DraftFailure, exact_json
from .local_edit_security import _private_ok_acl, require_committed_key, _state, stable_key

DIRECTORY="b2-private"
DATABASE="sequence.sqlite"
B2_NAMESPACE=(DIRECTORY,"b2_directory_identity","b2_file_identity",b"B2 private timeline v1\0")
NO=os.O_NOFOLLOW|os.O_NONBLOCK
MAX_SIZE=128*1024*1024
MAX_PAGES=MAX_SIZE//4096
MAX_ROW=2*1024*1024
MAX_PLANS=200
MAX_STEPS=8
MAX_ROWS=1+MAX_PLANS*(1+MAX_STEPS*5+2)
PHASES={"draft","claimed","intent","publishing","terminal","witness","stopped","close_requested","closed"}
HEX=re.compile(r"[a-f0-9]{48}")

def _id(info):
    return [info.st_dev,info.st_ino]

def _private(info,kind):
    return (info.st_uid==os.getuid() and getattr(info,"st_flags",0)==0 and
            ((stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode)==0o700) if kind=="directory"
             else (stat.S_ISREG(info.st_mode) and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1
                   and 0<=info.st_size<=MAX_SIZE)))

def _open(path,*,writable=False):
    db=sqlite3.connect(path.as_uri()+"?mode="+("rw" if writable else "ro"),uri=True,timeout=.1,isolation_level=None)
    db.execute("PRAGMA trusted_schema=OFF")
    if writable:
        db.execute("PRAGMA synchronous=FULL")
    else:
        db.execute("PRAGMA query_only=ON")
    return db

def _auth(key,installation,generation,kind,payload,domain=B2_NAMESPACE[3]):
    return hmac.new(key,domain+exact_json([installation,generation,kind,payload]),sha256).hexdigest()

def initialize(state,expected,key,installation,generation,namespace=B2_NAMESPACE):
    directory,_,_,domain=namespace
    with _state(state,expected) as sfd:
        os.mkdir(directory,0o700,dir_fd=sfd)
        dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|NO,dir_fd=sfd)
        try:
            d=os.fstat(dfd)
            if not _private(d,"directory"): raise DraftFailure("sequence_unavailable")
            _private_ok_acl(dfd, directory=True)
            fd=os.open(DATABASE,os.O_WRONLY|os.O_CREAT|os.O_EXCL|NO,0o600,dir_fd=dfd)
            try:
                expected_file=_id(os.fstat(fd))
                with closing(_open(state/directory/DATABASE,writable=True)) as db:
                    if db.execute("PRAGMA journal_mode=DELETE").fetchone()!=("delete",):
                        raise DraftFailure("sequence_unavailable")
                    db.execute("PRAGMA page_size=4096")
                    db.execute(f"PRAGMA max_page_count={MAX_PAGES}")
                    db.execute("BEGIN IMMEDIATE")
                    db.execute("CREATE TABLE head (singleton INTEGER PRIMARY KEY CHECK(singleton=1), count INTEGER NOT NULL, tail TEXT NOT NULL, mac TEXT NOT NULL)")
                    db.execute("CREATE TABLE facts (number INTEGER PRIMARY KEY, plan TEXT NOT NULL, step INTEGER NOT NULL, phase TEXT NOT NULL, body BLOB NOT NULL, mac TEXT NOT NULL, UNIQUE(plan,step,phase))")
                    tail="0"*64
                    db.execute("INSERT INTO head VALUES (1,0,?,?)",(tail,_auth(key,installation,generation,"head",[0,tail],domain)))
                    db.execute("COMMIT")
                if (_id(os.stat(DATABASE,dir_fd=dfd,follow_symlinks=False))!=expected_file
                        or _id(os.stat(directory,dir_fd=sfd,follow_symlinks=False))!=_id(d)
                        or not _private(os.fstat(fd),"file")):
                    raise DraftFailure("sequence_unavailable")
                _private_ok_acl(fd)
                os.fsync(fd);os.fsync(dfd);os.fsync(sfd)
                return _id(d),expected_file
            finally: os.close(fd)
        finally: os.close(dfd)

class Ledger:
    namespace=B2_NAMESPACE

    def __init__(self,state,binding):
        self.state=state
        self.bound=binding
        self.reg=binding["registration"]
        self.key=self.current_key()

    def current_key(self):
        return require_committed_key(self.state,self.bound["state_identity"],self.bound["installation"],self.bound["proof_key_v2"])

    def signed(self,kind,value):
        return _auth(self.key[0],self.bound["installation"],self.reg["generation"],kind,value,self.namespace[3])

    @contextmanager
    def open(self,*,write=False):
        directory,dir_key,file_key,_=self.namespace
        with _state(self.state,self.bound["state_identity"]) as sfd:
            dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|NO,dir_fd=sfd)
            fd=None
            try:
                fd=os.open(DATABASE,os.O_RDONLY|NO,dir_fd=dfd)
                def proof():
                    d,f=os.fstat(dfd),os.fstat(fd)
                    if (not _private(d,"directory") or not _private(f,"file")
                            or _id(d)!=self.reg[dir_key] or _id(f)!=self.reg[file_key]
                            or _id(os.stat(directory,dir_fd=sfd,follow_symlinks=False))!=_id(d)
                            or _id(os.stat(DATABASE,dir_fd=dfd,follow_symlinks=False))!=_id(f)
                            or not stable_key(self.key,self.current_key())):
                        raise DraftFailure("sequence_unavailable")
                    _private_ok_acl(dfd, directory=True);_private_ok_acl(fd)
                    # No WAL/extra state. Do not remove, sign or follow an
                    # unexpected object, including recovery state on this path.
                    if set(os.listdir(dfd))!={DATABASE}:
                        raise DraftFailure("sequence_unavailable")
                proof()
                with closing(_open(self.state/directory/DATABASE,writable=write)) as db:
                    if (db.execute("PRAGMA journal_mode").fetchone()!=("delete",)
                            or db.execute("PRAGMA page_size").fetchone()!=(4096,)
                            or db.execute("PRAGMA page_count").fetchone()[0]>MAX_PAGES):
                        raise DraftFailure("sequence_unavailable")
                    if write: db.execute(f"PRAGMA max_page_count={MAX_PAGES}")
                    proof()
                    yield db
                    proof()
                if write: os.fsync(dfd)
            finally:
                if fd is not None: os.close(fd)
                os.close(dfd)

    def scan(self,db):
        tail,last="0"*64,0
        head=db.execute("SELECT count,tail,mac FROM head").fetchall()
        if len(head)!=1:
            raise DraftFailure("sequence_unavailable")
        count,digest,signature=head[0]
        if (type(count) is not int or not 0<=count<=MAX_ROWS or not isinstance(digest,str)
                or not isinstance(signature,str) or not hmac.compare_digest(self.signed("head",[count,digest]),signature)):
            raise DraftFailure("sequence_unavailable")
        records=[];size=0
        for seq,plan,step,phase,raw,mac in db.execute("SELECT number,plan,step,phase,body,mac FROM facts ORDER BY number"):
            if (seq!=last+1 or seq>count or type(plan) is not str or not HEX.fullmatch(plan)
                    or type(step) is not int or not -1<=step<MAX_STEPS or phase not in PHASES
                    or (phase in {"draft","close_requested","closed"})!=(step==-1) or type(raw) is not bytes or len(raw)>MAX_ROW
                    or type(mac) is not str):
                raise DraftFailure("sequence_unavailable")
            size+=len(raw)
            if size>MAX_SIZE: raise DraftFailure("sequence_capacity")
            last=seq
            body=json.loads(raw)
            if type(body) is not dict or not hmac.compare_digest(self.signed("fact",[seq,tail,plan,step,phase,body]),mac):
                raise DraftFailure("sequence_unavailable")
            records.append((plan,step,phase,body,mac))
            tail=mac
        if last!=count or tail!=digest:
            raise DraftFailure("sequence_unavailable")
        return records,last,tail,size

    def snapshot(self):
        with self.open() as db:
            db.execute("BEGIN")
            rows,_,_,_=self.scan(db)
            db.execute("COMMIT")
            return rows

    def append(self,plan,step,phase,body,guard):
        raw=exact_json(body)
        if len(raw)>MAX_ROW: raise DraftFailure("sequence_capacity")
        with self.open(write=True) as db:
            db.execute("BEGIN IMMEDIATE")
            rows,last,tail,size=self.scan(db)
            guard(rows)
            # Reserve the complete original backup and all remaining receipts
            # conservatively before letting any project staging occur.
            if last>=MAX_ROWS or size+len(raw)>MAX_SIZE-128*1024:
                raise DraftFailure("sequence_capacity")
            n=last+1
            sig=self.signed("fact",[n,tail,plan,step,phase,body])
            db.execute("INSERT INTO facts VALUES (?,?,?,?,?,?)",(n,plan,step,phase,raw,sig))
            db.execute("UPDATE head SET count=?,tail=?,mac=? WHERE singleton=1",(n,sig,self.signed("head",[n,sig])))
            db.execute("COMMIT")
        if self.snapshot()[-1]!=(plan,step,phase,body,sig):
            raise DraftFailure("sequence_unavailable")
        return sig
