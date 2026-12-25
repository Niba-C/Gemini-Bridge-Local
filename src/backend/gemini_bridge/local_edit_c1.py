"""Separate offline C1 candidate for explicitly ordered new synthetic objects."""
from base64 import b64encode,b64decode
import hmac
import os
import sys
from pathlib import Path
from secrets import token_hex

from . import local_edit_trial as trial
from .local_edit_b2 import FAIL,_danger,clock
from .local_edit_c1_native import C1Ledger,Native,stage_root,materialize,observation,opened
from .local_edit_plan import DraftFailure,ProjectProof,build_items,proof_again,digest,fold
from .local_edit_security import POLICY,RECORD_VERSION
from .local_edit_service import rejected,_response_budget
from .local_edit_store import clock_state,new_clock,_valid_record
from .local_inspection import Boundary,_inspection

PROJECT=trial.C1_PROJECT
PLANS=((("create","summary.txt"),),(("mkdir","reports"),("create","reports/summary.json")))
PHASES=("claimed","intent","publishing","terminal","witness")


def require_fixture(projects):
    b=projects.edit_trial_binding()
    reg=b["registration"]
    if (not trial.is_c1_fixture(reg) or
            trial.c1_fixture_kind(Path(reg["root"]),reg["root_identity"])!=reg["c1_fixture_kind"]):
        raise DraftFailure("registration_unavailable")
    return b


def expected_plan(bound):
    return PLANS[0 if bound["registration"]["c1_fixture_kind"]=="plain" else 1]


def registered(projects,bound,stop):
    if require_fixture(projects)!=bound:
        raise DraftFailure("registration_unavailable")
    if stop is not None and stop.is_set():
        raise DraftFailure("cancelled")


def _validate_observed(value,item):
    return (type(value) is dict and set(value)=={"fact","tag","sha256"}
            and type(value["fact"]) is list and len(value["fact"])==6
            and all(type(i) is int for i in value["fact"])
            and type(value["tag"]) is str and len(value["tag"])==64
            and value["sha256"]==item["after_sha256"])


def state_of(rows,bound):
    if not rows: return None,None
    pid,index,phase,record,_=rows[0]
    if (index!=-1 or phase!="draft" or not _valid_record(record,bound,bound["registration"]["c1_file_identity"])
            or record["plan_id"]!=pid or tuple((i["kind"],i["path"]) for i in record["items"])!=expected_plan(bound)):
        raise DraftFailure("sequence_unavailable")
    logs=[[] for _ in record["items"]]
    for plan,i,phase,body,mac in rows[1:]:
        if plan!=pid or not 0<=i<len(logs) or any(not word or word[-1][0]!="witness" for word in logs[:i]):
            raise DraftFailure("sequence_unavailable")
        log=logs[i]
        item=record["items"][i]
        if phase=="stopped":
            if log or body!={"reason":"preflight_conflict"}:
                raise DraftFailure("sequence_unavailable")
        elif len(log)>=len(PHASES) or phase!=PHASES[len(log)] or (log and log[-1][0]=="stopped"):
            raise DraftFailure("sequence_unavailable")
        if phase=="claimed" and body!={"step_sha256":item["step_sha256"]}:
            raise DraftFailure("sequence_unavailable")
        if phase=="intent" and body!={"stage":f"object-{i}","expected_absent":True,"after_sha256":item["after_sha256"]}:
            raise DraftFailure("sequence_unavailable")
        if phase=="publishing" and not _validate_observed(body,item):
            raise DraftFailure("sequence_unavailable")
        if phase=="terminal" and body!=log[-1][1]:
            raise DraftFailure("sequence_unavailable")
        if phase=="witness" and body!={"terminal_mac":log[-1][2]}:
            raise DraftFailure("sequence_unavailable")
        log.append((phase,body,mac))
    return record,logs


def stages(logs):
    return [("unattempted" if not log else "written_verified" if log[-1][0]=="witness"
             else "conflict" if log[-1][0]=="stopped" else "unknown") for log in logs]


def prepare(projects,state,project,request,*,stop):
    specs=tuple((c.kind,c.path) for c in request.changes)
    if project!=PROJECT or specs not in PLANS:
        return rejected("c1_create_scope_only")
    if any(c.content is not None and any((ord(ch)<32 and ch not in "\r\n\t") or 127<=ord(ch)<160
                                        for ch in c.content) for c in request.changes):
        return rejected("invalid_text")
    try:
        bound=require_fixture(projects)
        if specs!=expected_plan(bound):
            return rejected("c1_create_scope_only")
        with trial.project_mutex(state,bound["registration"],verified_busy=True):
            registered(projects,bound,stop)
            db=C1Ledger(state,bound)
            if db.snapshot(): return rejected("sequence_active")
            with _inspection(projects,PROJECT) as selected:
                walk=ProjectProof(selected,registration=bound,secret=db.key[0],stop=stop)
                rows,raw=build_items(walk,request.changes,bound)
                pid=token_hex(24)
                result={"status":"draft","project":PROJECT,"plan_id":pid,"expires_in_seconds":600,
                        "step_count":len(rows),"change_count":len(rows),"items":rows}
                if not _response_budget(result): return rejected("preview_budget")
                record={"format":RECORD_VERSION,"policy":POLICY,"plan_id":pid,"binding":bound,
                        "store_identity":bound["registration"]["c1_file_identity"],"clock":new_clock(),
                        "items":[{**m,"after_bytes":b64encode(data).decode("ascii") if data is not None else None}
                                 for m,data in raw]}
                if not _valid_record(record,bound,record["store_identity"]):
                    raise DraftFailure("sequence_unavailable")
                def guard(events):
                    if events: raise DraftFailure("sequence_active")
                    registered(projects,bound,stop)
                    clock(record);proof_again(walk,[item for item,_ in raw])
                db.append(pid,-1,"draft",record,guard)
                return result
    except trial.VerifiedProjectBusy: return rejected("edit_trial_busy")
    except DraftFailure as exc: return rejected(exc.reason,exc.index)
    except FAIL: return _danger()


class Conflict(DraftFailure):
    pass


def _scope(projects,bound,key,stop,item,prior,actual_parent,*,absent):
    path=item["path"];parts=tuple(path.split("/"))
    with _inspection(projects,bound["registration"]["project"]) as selected:
        walk=ProjectProof(selected,registration=bound,secret=key,stop=stop)
        orig=item["observation"]["chain"][0]
        with selected.directory(()) as root:
            if walk._strong_components((),root,orig["role"])!=orig:
                raise Conflict("preflight_conflict")
        if prior is None:
            if walk._strong_components((),actual_parent,orig["role"])!=orig:
                raise Conflict("preflight_conflict")
            if absent:
                if walk.absent(path,item["kind"],{})!=item["observation"]:
                    raise Conflict("preflight_conflict")
                if item["kind"]=="mkdir":
                    walk.absent("reports/summary.json","create",{path:(0,item["observation"])})
        else:
            # Observe the actual held destination parent, then the current
            # named parent independently; a substituted dir never authorizes.
            held=observation(actual_parent,bound,key,parts[:-1],directory=True,need_empty=absent)
            with selected.directory(parts[:-1]) as fresh:
                named=observation(fresh,bound,key,parts[:-1],directory=True,need_empty=absent)
            if held!=prior or named!=prior:
                raise Conflict("preflight_conflict")
            if absent:
                found=walk.absent(path,item["kind"],{})
                if found["parent"]!=prior["fact"] or found["chain"][-1]["tag"]!=prior["tag"]:
                    raise Conflict("preflight_conflict")
        if not absent:
            if item["kind"]=="mkdir": walk.scope(path)
            else: walk.check_file(path)
        spelled=walk._entry_names(parts[:-1],actual_parent)
        if ({name for name in spelled if fold(name)==fold(parts[-1])}!=(
                set() if absent else {parts[-1]}) or
                (prior is not None and set(spelled)!=(set() if absent else {parts[-1]}))):
            raise Conflict("preflight_conflict")


def _visible(projects,bound,key,stop,item,prior,actual_parent,*,proof):
    parts=tuple(item["path"].split("/"));directory=item["kind"]=="mkdir"
    _scope(projects,bound,key,stop,item,prior,actual_parent,absent=False)
    with opened(actual_parent,parts[-1],directory=directory) as fd:
        if observation(fd,bound,key,parts,directory=directory)!=proof:
            raise DraftFailure("readback_unavailable")


def _receipt(record,index,status,*,reason=None,next_index=None,project=PROJECT):
    item=record["items"][index]
    verified=status=="written_verified"
    result={"status":status,"project":project,"plan_id":record["plan_id"],"index":index,
            "kind":item["kind"],"path":item["path"],"before_sha256":None,
            "after_sha256":item["after_sha256"],"observed_sha256":item["after_sha256"] if verified else None,
            "verified":verified,"next_index":next_index,"effect":"published_verified" if verified else
            "unknown" if status=="unknown" else "not_published"}
    if reason is not None: result["reason"]=reason
    return result


def apply(projects,state,request,*,stop,engine=None):
    policy=engine or sys.modules[__name__]
    owner=policy.PROJECT
    if request.project!=owner or not any((request.kind,request.path) in plan for plan in PLANS):
        return rejected("c1_create_scope_only")
    claimed=False;called=False;started=False
    try:
        bound=policy.require_fixture(projects)
        with trial.project_mutex(state,bound["registration"],verified_busy=True):
            policy.registered(projects,bound,stop)
            db=policy.C1Ledger(state,bound)
            def scan(rows):
                if engine is None:
                    r,logs=state_of(rows,bound)
                    return r,logs,False
                return policy.select_create(rows,bound,request.plan_id)
            r,logs,blocked=scan(db.snapshot())
            if r is None or r["plan_id"]!=request.plan_id: return rejected("draft_not_found")
            i=request.index
            if not 0<=i<len(logs): return rejected("wrong_step")
            item=r["items"][i]
            if (request.kind,request.path)!=(item["kind"],item["path"]) or not hmac.compare_digest(
                    request.step_sha256,item["step_sha256"]):
                return rejected("step_mismatch")
            marks=stages(logs)
            if marks[i]!="unattempted":
                return _receipt(r,i,marks[i],reason="attempt_frozen" if marks[i]=="unknown" else None,project=owner)
            if blocked: return rejected("sequence_active")
            if any(mark!="written_verified" for mark in marks[:i]):
                return rejected("wrong_step")
            clock(r)
            if stop is not None and stop.is_set(): return rejected("cancelled")
            native=Native()
            prior=logs[0][-2][1] if i else None
            stage_guard=policy.stage_root
            parts=tuple(item["path"].split("/"));directory=item["kind"]=="mkdir"
            raw=None if directory else b64decode(item["after_bytes"],validate=True)
            stage=f"object-{i}"
            def ensure():
                policy.registered(projects,bound,stop);clock(r)
                if stop is not None and stop.is_set(): raise DraftFailure("cancelled")
            def append(which,body,verify,expected):
                def guard(rows):
                    again,progress,closed=scan(rows)
                    if closed or again!=r or tuple(o[0] for o in progress[i])!=expected:
                        raise DraftFailure("sequence_unavailable")
                    verify()
                return db.append(r["plan_id"],i,which,body,guard)
            def preflight(parent):
                ensure()
                try:
                    _scope(projects,bound,db.key[0],stop,item,prior,parent,absent=True)
                except FAIL:
                    ensure()
                    raise Conflict("preflight_conflict") from None
            try:
                with _inspection(projects,owner) as selected, selected.directory(parts[:-1]) as parent:
                    preflight(parent)
                    with stage_guard(state,bound) as (private,verify_stage):
                        native.available(private,parent)
                        # Mark the attempt before invoking commit; a commit error
                        # cannot turn a readable claim into another opportunity.
                        started=True
                        append("claimed",{"step_sha256":item["step_sha256"]},lambda:preflight(parent),())
                        claimed=True
                        append("intent",{"stage":stage,"expected_absent":True,"after_sha256":item["after_sha256"]},
                               lambda:preflight(parent),PHASES[:1])
                        materialize(private,stage,raw)
                        with opened(private,stage,directory=directory) as fd:
                            proof=observation(fd,bound,db.key[0],parts,directory=directory)
                        if proof["sha256"]!=item["after_sha256"]: raise DraftFailure("private_stage_unavailable")
                        def ready():
                            verify_stage();preflight(parent);native.available(private,parent)
                            with opened(private,stage,directory=directory) as fd:
                                if observation(fd,bound,db.key[0],parts,directory=directory)!=proof:
                                    raise DraftFailure("private_stage_unavailable")
                        append("publishing",proof,ready,PHASES[:2])
                        ready()
                        ensure()
                        called=True
                        native.publish(private,stage,parent,parts[-1])
                        os.fsync(parent);os.fsync(private)
                        def readback():
                            policy.registered(projects,bound,stop);verify_stage()
                            try: os.stat(stage,dir_fd=private,follow_symlinks=False)
                            except FileNotFoundError: pass
                            else: raise DraftFailure("readback_unavailable")
                            # The proof is reopened from an independent fresh root.
                            with _inspection(projects,owner) as read,read.directory(parts[:-1]) as actual:
                                _visible(projects,bound,db.key[0],stop,item,prior,actual,proof=proof)
                                if os.fstat(actual).st_ino!=os.fstat(parent).st_ino:
                                    raise DraftFailure("readback_unavailable")
                        readback()
                        sig=append("terminal",proof,readback,PHASES[:3])
                        append("witness",{"terminal_mac":sig},readback,PHASES[:4])
                rr,ll,_=scan(db.snapshot())
                if rr!=r or stages(ll)[i]!="written_verified":
                    return _danger()
                return _receipt(r,i,"written_verified",next_index=i+1 if i+1<len(logs) else None,project=owner)
            except (Boundary,Conflict,FileNotFoundError):
                if started:
                    return _danger()
                policy.registered(projects,bound,stop);clock(r)
                append("stopped",{"reason":"preflight_conflict"},lambda:policy.registered(projects,bound,stop),())
                return _receipt(r,i,"conflict",reason="preflight_conflict",project=owner)
    except trial.VerifiedProjectBusy: return rejected("edit_trial_busy")
    except DraftFailure as exc:
        if not (started or claimed or called) and exc.reason in {"expired","clock_unavailable","cancelled","native_c1_unavailable"}:
            return rejected(exc.reason)
        return _danger()
    except FAIL: return _danger()


def inspect(projects,state,project,plan_id,*,stop):
    if project!=PROJECT: return rejected("project_not_registered")
    try:
        bound=require_fixture(projects)
        with trial.project_mutex(state,bound["registration"],verified_busy=True):
            db=C1Ledger(state,bound);record,logs=state_of(db.snapshot(),bound)
            if not record or record["plan_id"]!=plan_id: return rejected("draft_not_found")
            current=stages(logs);rows=[]
            with _inspection(projects,PROJECT) as selected:
                for i,(mark,item) in enumerate(zip(current,record["items"])):
                    parts=tuple(item["path"].split("/")); prior=logs[0][-2][1] if i and current[0]=="written_verified" else None
                    view="unconfirmed";observed=None
                    if mark=="written_verified":
                        try:
                            with selected.directory(parts[:-1]) as parent:
                                _scope(projects,bound,db.key[0],stop,item,prior,parent,absent=False)
                                with opened(parent,parts[-1],directory=item["kind"]=="mkdir") as fd:
                                    got=observation(fd,bound,db.key[0],parts,directory=item["kind"]=="mkdir",need_empty=False)
                            observed=got["sha256"]
                            view="matches_after" if got==logs[i][-2][1] else "changed"
                        except FAIL: view="changed_or_unavailable"
                    elif mark=="unattempted":
                        view="not_verified"
                    rows.append({"index":i,"kind":item["kind"],"path":item["path"],"status":mark,
                                 "verified":mark=="written_verified","current":view,
                                 "observed_sha256":observed,"before_sha256":None,"after_sha256":item["after_sha256"]})
            when,remain=clock_state(record["clock"])
            count=current.count("written_verified")
            status=("unknown" if "unknown" in current else "conflict" if "conflict" in current else
                    "written_verified" if count==len(logs) else when if when!="draft" else "partial" if count else "draft")
            registered(projects,bound,stop)
            return {"status":"ok","project":PROJECT,"plan_id":plan_id,"plan_state":status,"expires_in_seconds":remain,
                    "verified_count":count,"next_index":count if status in {"draft","partial"} else None,"items":rows}
    except trial.VerifiedProjectBusy:
        return {"status":"busy","reason":"edit_trial_busy","next_index":None}
    except FAIL: return _danger()
