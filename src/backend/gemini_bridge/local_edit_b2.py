"""Offline synthetic B2 sequence; distinct from ordinary Local and B1."""
from base64 import b64encode, b64decode
from contextlib import nullcontext
import hmac
import os
import sqlite3
import sys
from hmac import compare_digest
from secrets import token_hex

from . import local_edit_trial as trial
from .local_edit_b1_native import Native
from .local_edit_b2_store import Ledger,MAX_PLANS
from .local_edit_physical import clone_compatible, matches_expected_bytes, same_physical_metadata
from .local_edit_plan import DraftFailure,ProjectProof,build_items,digest,proof_again,MAX_FILE
from .local_edit_security import SecurityRefusal,POLICY,RECORD_VERSION
from .local_edit_service import rejected,_response_budget
from .local_edit_store import clock_state,new_clock,_valid_record
from .local_inspection import Boundary,Budget,_inspection

PROJECT="b2fixture"
PATHS=frozenset(("api/policy.py","api/routes.py","web/policy.ts"))
FAIL=(OSError,ValueError,TypeError,RuntimeError,KeyError,IndexError,sqlite3.Error,SecurityRefusal,Boundary,DraftFailure)
_STEPS=("claimed","intent","publishing","terminal","witness")
_VALID_TERMINAL={"written_verified"}

class Halt(DraftFailure):
    pass

def require_fixture(projects):
    b=projects.edit_trial_binding()
    if b["registration"]["project"]!=PROJECT or not trial.is_b2_fixture(b["registration"]):
        raise DraftFailure("registration_unavailable")
    return b

def registered(projects,bound,stop):
    if require_fixture(projects)!=bound: raise DraftFailure("registration_unavailable")
    if stop is not None and stop.is_set(): raise DraftFailure("cancelled")

def clock(record):
    status,remainder=clock_state(record["clock"])
    if status!="draft": raise DraftFailure(status)
    return remainder

def numbered(rows,bound):
    plans={}
    active=None
    for pid,idx,phase,body,mac in rows:
        if phase=="draft":
            if (pid in plans or len(plans)>=MAX_PLANS or
                    (active is not None and not finished(plans[active]))):
                raise DraftFailure("sequence_unavailable")
            if (not _valid_record(body,bound,bound["registration"]["b2_file_identity"])
                    or body["plan_id"]!=pid or len(body["items"])>3
                    or any(i["kind"]!="patch" or i["path"] not in PATHS for i in body["items"])):
                raise DraftFailure("sequence_unavailable")
            active=pid
            plans[pid]=(body,[[] for _ in body["items"]],None)
            continue
        if pid!=active or pid not in plans:
            raise DraftFailure("sequence_unavailable")
        record,progress,close=plans[pid]
        if phase=="close_requested":
            try:
                expected_close=close_body(plans[pid])
            except DraftFailure:
                raise DraftFailure("sequence_unavailable") from None
            if body!=expected_close:
                raise DraftFailure("sequence_unavailable")
            plans[pid]=(record,progress,("pending",mac))
            continue
        if phase=="closed":
            if close is None or close[0]!="pending" or body!={"close_mac":close[1]}:
                raise DraftFailure("sequence_unavailable")
            plans[pid]=(record,progress,("closed",mac))
            continue
        if close is not None or not 0<=idx<len(progress):
            raise DraftFailure("sequence_unavailable")
        if record["items"][idx]["status"]=="no_change":
            raise DraftFailure("sequence_unavailable")
        current=progress[idx]
        if any(st not in {"no_change","written_verified"} for st in stages(plans[pid])[:idx]):
            raise DraftFailure("sequence_unavailable")
        if phase=="stopped":
            if current or body!={"status":"conflict","reason":"preflight_conflict"}:
                raise DraftFailure("sequence_unavailable")
        elif len(current)>=len(_STEPS) or _STEPS[len(current)]!=phase:
            raise DraftFailure("sequence_unavailable")
        if phase=="claimed" and body!={"step_sha256":record["items"][idx]["step_sha256"]}:
            raise DraftFailure("sequence_unavailable")
        if phase=="intent":
            item=record["items"][idx]
            if (body["before"]!=item["before_sha256"] or body["after"]!=item["after_sha256"]
                    or digest(b64decode(body["original"],validate=True))!=item["before_sha256"]):
                raise DraftFailure("sequence_unavailable")
        if phase=="terminal" and (body["status"] not in _VALID_TERMINAL or
                                   body["observed_sha256"]!=record["items"][idx]["after_sha256"]):
            raise DraftFailure("sequence_unavailable")
        if phase=="witness" and body!={"terminal_mac":current[-1][2]}:
            raise DraftFailure("sequence_unavailable")
        current.append((phase,body,mac))
    return plans,active

def stages(plan):
    result=[]
    for item,log in zip(plan[0]["items"],plan[1]):
        if item["status"]=="no_change": result.append("no_change")
        elif not log: result.append("closed_unattempted" if closed(plan) else "unattempted")
        elif log[-1][0]=="witness": result.append("written_verified")
        elif log[-1][0]=="stopped": result.append("conflict")
        else: result.append("unknown")
    return result

def closed(plan):
    return plan[2] is not None and plan[2][0]=="closed"

def frozen(plan):
    return (plan[2] is not None and plan[2][0]=="pending") or "unknown" in stages(plan)

def finished(plan):
    return closed(plan) or all(s in {"no_change","written_verified"} for s in stages(plan))

def close_body(plan):
    if plan[2] is not None or frozen(plan):
        raise DraftFailure("attempt_frozen")
    if finished(plan):
        raise DraftFailure("not_closable")
    return {"unattempted":[i for i,s in enumerate(stages(plan)) if s=="unattempted"]}

def plan_state(plan):
    timing,remain=clock_state(plan[0]["clock"])
    rows=stages(plan)
    if frozen(plan):
        return "unknown",remain
    if closed(plan):
        return "closed",None
    if "conflict" in rows:
        return "conflict",remain
    if finished(plan):
        return "written_verified",remain
    return (timing if timing!="draft" else "partial" if "written_verified" in rows else "draft"),remain

def _available(plans,active):
    if active is not None and not finished(plans[active]):
        raise DraftFailure("sequence_active")
    if len(plans)>=MAX_PLANS: raise DraftFailure("sequence_capacity")

def candidate_view(plan,*,index):
    rows=stages(plan)
    first=next((i for i,v in enumerate(rows) if v not in {"written_verified","no_change"}),None)
    return not frozen(plan) and not closed(plan) and first==index and rows[index]=="unattempted"

def prepare(projects,state,project,request,*,stop):
    if project!=PROJECT or any(c.kind!="patch" or c.path not in PATHS for c in request.changes):
        return rejected("b2_patch_scope_only")
    try:
        bound=require_fixture(projects)
        with trial.project_mutex(state,bound["registration"],verified_busy=True):
            registered(projects,bound,stop)
            db=Ledger(state,bound)
            _available(*numbered(db.snapshot(),bound))
            with _inspection(projects,project) as p:
                walk=ProjectProof(p,registration=bound,secret=db.key[0],stop=stop)
                rows,raw=build_items(walk,request.changes,bound)
                changed=sum(i["status"]!="no_change" for i in rows)
                result={"status":"draft" if changed else "no_change","project":PROJECT,
                        "step_count":len(rows),"change_count":changed,"items":rows}
                if not changed:
                    return result if _response_budget(result) else rejected("preview_budget")
                pid=token_hex(24)
                timing=new_clock()
                result.update(plan_id=pid,expires_in_seconds=600)
                if not _response_budget(result): return rejected("preview_budget")
                items=[{**m,"after_bytes":b64encode(data).decode("ascii") if data is not None else None} for m,data in raw]
                record={"format":RECORD_VERSION,"policy":POLICY,"plan_id":pid,
                        "binding":bound,"store_identity":bound["registration"]["b2_file_identity"],
                        "clock":timing,"items":items}
                if not _valid_record(record,bound,record["store_identity"]):
                    raise DraftFailure("sequence_unavailable")
                def guard(events):
                    _available(*numbered(events,bound))
                    registered(projects,bound,stop);clock(record)
                    proof_again(walk,[entry for entry,_ in raw])
                db.append(pid,-1,"draft",record,guard)
                return result
    except trial.VerifiedProjectBusy: return rejected("edit_trial_busy")
    except DraftFailure as exc: return rejected(exc.reason,exc.index)
    except FAIL: return rejected("sequence_unavailable")

def _danger():
    return {"status":"unknown","effect":"unknown","verified":False,"reason":"sequence_unavailable","next_index":None}

def _receipt(record,index,status,*,reason=None,observed_sha=None,next_index=None,retained=False,project=PROJECT):
    i=record["items"][index]
    verified=status=="written_verified"
    out={"status":status,"effect":"published_verified" if verified else "unknown" if status=="unknown" else "not_published",
         "project":project,"plan_id":record["plan_id"],"kind":"patch","index":index,"path":i["path"],
         "before_sha256":i["before_sha256"],"after_sha256":i["after_sha256"],"observed_sha256":observed_sha,
         "verified":verified,"next_index":next_index,"recovery_evidence":"retained" if retained else "unknown" if status=="unknown" else "unavailable"}
    if reason is not None: out["reason"]=reason
    return out

def _read(selected,bound,secret,stop,item):
    walk=ProjectProof(selected,registration=bound,secret=secret,stop=stop)
    seen,raw=walk.existing(item["path"],Budget(MAX_FILE))
    return seen,raw

def _same_bound(seen,raw,item,verified):
    if verified is None:
        return (seen==item["observation"] and digest(raw)==item["before_sha256"])
    return (seen["chain"]==item["observation"]["chain"] and seen["leaf"][:2]==verified["identity"]
            and seen["leaf_tag"]==verified["tag"] and digest(raw)==item["after_sha256"])

def compatible_clone(origin, first):
    return clone_compatible(origin, first)


def same_object(baseline, sample, expected_bytes, *, same_stamp=False):
    return (same_physical_metadata(baseline, sample, same_stamp=same_stamp)
            and compare_digest(sample["tag"], baseline["tag"])
            and matches_expected_bytes(sample, expected_bytes))


class OnePatch:
    def __init__(self,projects,db,bound,plan,index,stop,engine=None):
        self.engine=engine or sys.modules[__name__]
        self.project=self.engine.PROJECT
        self.projects=projects;self.db=db;self.bound=bound;self.plan=plan;self.index=index;self.stop=stop
        self.record,self.log=plan[:2];self.item=self.record["items"][index]
        self.key=db.key[0];self.pid=self.record["plan_id"]
        self.parts=tuple(self.item["path"].split("/"));self.leaf=self.parts[-1]
        self.stage=".gbl-b1-"+token_hex(16)+".swap"
        self.claimed=False;self.called=False

    def checking(self):
        self.engine.registered(self.projects,self.bound,self.stop);clock(self.record)

    def parent_ok(self,selected,fd):
        expected=self.item["observation"]["chain"][-1]
        proof=ProjectProof(selected,registration=self.bound,secret=self.key,stop=self.stop)
        if proof._strong_components(self.parts[:-1],fd,expected["role"])!=expected:
            raise Halt("preflight_conflict")

    def start_guard(self,rows):
        plans,active=self.engine.numbered(rows,self.bound)
        if active!=self.pid or not candidate_view(plans[self.pid],index=self.index):
            raise DraftFailure("sequence_active")

    def commit(self,phase,data,verify=lambda:None):
        def guard(rows):
            plans,active=self.engine.numbered(rows,self.bound)
            if active!=self.pid: raise DraftFailure("sequence_unavailable")
            prev=plans[self.pid][1][self.index]
            wanted=("claimed","intent","publishing","terminal","witness")
            if len(prev)>=len(wanted) or phase!=wanted[len(prev)]:
                raise DraftFailure("sequence_unavailable")
            verify()
        return self.db.append(self.pid,self.index,phase,data,guard)

    def live_or_conflict(self):
        self.checking()
        try:
            with _inspection(self.projects,self.project) as selected:
                for i,item in enumerate(self.record["items"]):
                    terminal=self.log[i][-2][1] if self.log[i] and self.log[i][-1][0]=="witness" else None
                    seen,raw=_read(selected,self.bound,self.key,self.stop,item)
                    if not _same_bound(seen,raw,item,terminal):
                        raise Halt("preflight_conflict")
        except Halt: raise
        except (Boundary,DraftFailure,OSError):
            self.checking()
            raise Halt("preflight_conflict") from None

    def run(self):
        self.checking()
        native=Native()
        self.live_or_conflict()
        after=b64decode(self.item["after_bytes"],validate=True)
        expected=self.item["observation"]
        private_stage=getattr(self.engine,"patch_stage",None)
        def sample(fd):
            return native.observe(fd,self.bound,self.key,parts=self.parts)
        with _inspection(self.projects,self.project) as p, p.directory(self.parts[:-1]) as parent, (
                private_stage(self.db.state,self.bound) if private_stage else nullcontext((parent,lambda:None))
        ) as (stage_fd,verify_stage):
            self.parent_ok(p,parent)
            if private_stage:
                native.private_swap_available(stage_fd,parent)
                self.engine.patch_capacity(self.db.state,stage_fd,self.bound)
            with native.file(parent,self.leaf) as old_fd:
                before=sample(old_fd)
                if before["fact"]!=expected["leaf"] or before["tag"]!=expected["leaf_tag"] or digest(before["bytes"])!=self.item["before_sha256"]:
                    raise Halt("preflight_conflict")
                def still_old():
                    self.live_or_conflict()
                    self.parent_ok(p,parent);verify_stage()
                    if not same_object(before,sample(old_fd),before["bytes"],same_stamp=True):
                        raise Halt("preflight_conflict")
                still_old()
                self.commit("claimed",{"step_sha256":self.item["step_sha256"]},still_old)
                self.claimed=True
                self.commit("intent",{"original":b64encode(before["bytes"]).decode("ascii"),
                    "before":self.item["before_sha256"],"after":self.item["after_sha256"],
                    "original_scope":expected,"temporary":self.stage},still_old)
                still_old()
                native.native_clone(old_fd,stage_fd,self.stage)
                with native.file(stage_fd,self.stage) as first:
                    staged=sample(first)
                if not compatible_clone(before,staged):
                    raise DraftFailure("staging_unavailable")
                with native.file(stage_fd,self.stage,writable=True) as fill:
                    if not same_object(staged,sample(fill),before["bytes"],same_stamp=True):
                        raise DraftFailure("staging_unavailable")
                    native.fill(fill,after);new=sample(fill)
                if not same_object(staged,new,after):
                    raise DraftFailure("staging_unavailable")
                os.fsync(stage_fd)
                def before_swap():
                    still_old()
                    if private_stage: native.private_swap_available(stage_fd,parent)
                    with native.file(stage_fd,self.stage) as panel:
                        if not same_object(staged,sample(panel),after):
                            raise DraftFailure("staging_unavailable")
                self.commit("publishing",{"identity":new["fact"][:2],"tag":new["tag"]},before_swap)
                before_swap()
                self.parent_ok(p,parent)
                self.checking()
                if self.stop is not None and self.stop.is_set(): raise DraftFailure("cancelled")
                self.called=True
                if private_stage:
                    native.native_swap_private(stage_fd,self.stage,parent,self.leaf)
                else:
                    native.native_swap(parent,self.leaf,self.stage)
                os.fsync(parent)
                if private_stage: os.fsync(stage_fd)
            terminal={"status":"written_verified","observed_sha256":digest(after),"identity":new["fact"][:2],"tag":new["tag"]}
            def readback():
                self.engine.registered(self.projects,self.bound,self.stop)
                with _inspection(self.projects,self.project) as reopened:
                    seen,raw=_read(reopened,self.bound,self.key,self.stop,self.item)
                    if not _same_bound(seen,raw,self.item,terminal):
                        raise DraftFailure("readback_unavailable")
                    with reopened.directory(self.parts[:-1]) as fresh, (
                            private_stage(self.db.state,self.bound) if private_stage else nullcontext((fresh,lambda:None))
                    ) as (private_fresh,verify_fresh):
                        self.parent_ok(reopened,fresh);verify_fresh()
                        if private_stage:
                            x,y=os.fstat(stage_fd),os.fstat(private_fresh)
                            if (x.st_dev,x.st_ino)!=(y.st_dev,y.st_ino):
                                raise DraftFailure("readback_unavailable")
                            native.private_swap_available(private_fresh,fresh)
                        with native.file(fresh,self.leaf) as in_fd,native.file(private_fresh,self.stage) as out_fd:
                            incoming,outgoing=sample(in_fd),sample(out_fd)
                        if (not same_object(staged,incoming,after)
                                or not same_object(before,outgoing,before["bytes"])):
                            raise DraftFailure("readback_unavailable")
                        os.fsync(fresh)
                        if private_stage: os.fsync(private_fresh)
                        self.parent_ok(reopened,fresh);verify_fresh()
            readback()
            sig=self.commit("terminal",terminal,readback)
            self.commit("witness",{"terminal_mac":sig})
        plans,_=self.engine.numbered(self.db.snapshot(),self.bound)
        rows=stages(plans[self.pid])
        return _receipt(self.record,self.index,"written_verified",observed_sha=terminal["observed_sha256"],
                        next_index=next((j for j,x in enumerate(rows) if x=="unattempted"),None),retained=True,project=self.project)

    def failure(self,exc):
        if isinstance(exc,Halt) and not self.claimed:
            try:
                self.db.append(self.pid,self.index,"stopped",{"status":"conflict","reason":"preflight_conflict"},self.start_guard)
            except FAIL:
                return _danger()
            return _receipt(self.record,self.index,"conflict",reason="preflight_conflict",project=self.project)
        if self.claimed or self.called: return _danger()
        if isinstance(exc,DraftFailure) and exc.reason in {"expired","clock_unavailable","cancelled","native_b1_unavailable","native_private_stage_unavailable","sequence_capacity"}:
            return _receipt(self.record,self.index,"rejected",reason=exc.reason,project=self.project)
        return _danger()

def apply(projects,state,request,*,stop,engine=None):
    policy=engine or sys.modules[__name__]
    owner=policy.PROJECT
    if request.project!=owner or request.path not in policy.PATHS or request.kind!="patch":
        return rejected("b2_patch_scope_only")
    try:
        bound=policy.require_fixture(projects)
        with trial.project_mutex(state,bound["registration"],verified_busy=True):
            db=policy.Ledger(state,bound)
            plans,active=policy.numbered(db.snapshot(),bound)
            plan=plans.get(request.plan_id)
            if plan is None: return rejected("draft_not_found")
            record,logs=plan[:2]
            if not 0<=request.index<len(record["items"]): return rejected("wrong_step")
            i=request.index;item=record["items"][i]
            if request.path!=item["path"] or item["step_sha256"] is None or not hmac.compare_digest(item["step_sha256"],request.step_sha256):
                return rejected("step_mismatch")
            known=stages(plan)[i]
            if known=="written_verified":
                return _receipt(record,i,known,observed_sha=logs[i][-2][1]["observed_sha256"],retained=True,project=owner)
            if plan[2] is not None and not closed(plan) and known=="unattempted":
                return _receipt(record,i,"unknown",reason="attempt_frozen",project=owner)
            if known=="closed_unattempted":
                return _receipt(record,i,known,reason="plan_closed",project=owner)
            if known in {"unknown","conflict"}:
                return _receipt(record,i,known,reason="attempt_frozen" if known=="unknown" else "preflight_conflict",project=owner)
            if active!=request.plan_id or not candidate_view(plan,index=i):
                return rejected("wrong_step")
            x=OnePatch(projects,db,bound,plan,i,stop,policy)
            try: return x.run()
            except FAIL as exc: return x.failure(exc)
    except trial.VerifiedProjectBusy: return rejected("edit_trial_busy")
    except FAIL: return _danger()

def inspect(projects,state,project,plan_id,*,stop):
    if project!=PROJECT: return rejected("project_not_registered")
    try:
        bound=require_fixture(projects)
        # If the bound lock owner is still active, a missing witness is not
        # evidence of completion or uncertain termination. Report only busy.
        with trial.project_mutex(state,bound["registration"],verified_busy=True):
            return _inspect_locked(projects,state,project,plan_id,stop,bound)
    except trial.VerifiedProjectBusy:
        return {"status":"busy","reason":"edit_trial_busy","next_index":None}
    except FAIL:
        return _danger()


def _inspect_locked(projects,state,project,plan_id,stop,bound):
    try:
        db=Ledger(state,bound)
        plans,active=numbered(db.snapshot(),bound)
        plan=plans.get(plan_id)
        if plan is None: return rejected("draft_not_found")
        record,logs=plan[:2];state_rows=stages(plan);result=[]
        with _inspection(projects,PROJECT) as selected:
            for i,item in enumerate(record["items"]):
                outcome=state_rows[i]
                terminal=logs[i][-2][1] if outcome=="written_verified" else None
                observed=None
                try:
                    seen,raw=_read(selected,bound,db.key[0],stop,item)
                    observed=digest(raw)
                    current="matches_after" if terminal else "matches_before"
                    if not _same_bound(seen,raw,item,terminal): current="changed"
                except FAIL:
                    current="unavailable"
                result.append({"index":i,"kind":"patch","path":item["path"],"status":outcome,
                               "verified":outcome=="written_verified","current":current,
                               "observed_sha256":observed,"before_sha256":item["before_sha256"],"after_sha256":item["after_sha256"]})
        state_name,remain=plan_state(plan)
        count=state_rows.count("written_verified")
        next_idx=None
        if active==plan_id and state_name in {"draft","partial"}:
            next_idx=next((i for i,v in enumerate(state_rows) if v=="unattempted"),None)
        if require_fixture(projects)!=bound: return _danger()
        return {"status":"ok","project":PROJECT,"plan_id":plan_id,"plan_state":state_name,
                "expires_in_seconds":remain,"verified_count":count,"next_index":next_idx,"items":result}
    except FAIL: return _danger()
