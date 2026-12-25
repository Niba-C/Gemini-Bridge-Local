"""Offline-only integrated Forge edits in one authenticated lifetime sequence."""
from base64 import b64encode,b64decode
from secrets import token_hex
from itertools import islice
import json
import os
import re
import stat
import sys

from . import local_edit_trial as trial, local_edit_b2 as b2, local_edit_c1 as c1
from .local_edit_b2_store import Ledger as Timeline,MAX_PLANS
from .local_edit_c1_native import opened,observation,stage_root as _stage_root
from .local_edit_plan import DraftFailure,ProjectProof,build_items,proof_again,digest,parse_text
from .local_edit_security import POLICY,RECORD_VERSION
from .local_edit_service import rejected,_response_budget
from .local_edit_store import clock_state,new_clock,_valid_record
from .local_inspection import _inspection

PROJECT="forge050"
NAMESPACE=("d-private","d_directory_identity","d_file_identity",b"D private timeline v1\0")
STAGING="d-stage"
PATCH_GROUPS=(
    ("api/policy.py","api/routes.py","web/policy.ts"),
    ("flags/alpha.json","flags/beta.json","flags/gamma.json"),
)
PATHS=frozenset(p for group in PATCH_GROUPS for p in group)
PHASES=("claimed","intent","publishing","terminal","witness")
SHAPES=tuple(tuple(("patch",p) for p in group) for group in PATCH_GROUPS)+(c1.PLANS[1],)
FAIL=b2.FAIL


class Ledger(Timeline):
    namespace=NAMESPACE


C1Ledger=Ledger


def stage_root(state,bound):
    return _stage_root(state,bound,staging=STAGING,identity_key="d_stage_identity")


def patch_stage(state,bound):
    return stage_root(state,bound)


def patch_capacity(state,stage,bound):
    from .local_edit_b2_store import DATABASE,MAX_ROWS,MAX_SIZE
    directory=state/NAMESPACE[0]
    seen=directory.joinpath(DATABASE).lstat()
    if [seen.st_dev,seen.st_ino]!=bound["registration"]["d_file_identity"]:
        raise DraftFailure("sequence_unavailable")
    tally=seen.st_size
    with os.scandir(stage) as entries:
        for i,e in enumerate(islice(entries,MAX_ROWS+1)):
            item=e.stat(follow_symlinks=False)
            if (i>=MAX_ROWS or not re.fullmatch(r"\.gbl-b1-[a-f0-9]{32}\.swap",e.name)
                    or not stat.S_ISREG(item.st_mode) or item.st_nlink!=1 or item.st_uid!=os.getuid()
                    or item.st_dev!=seen.st_dev or item.st_size>65536):
                raise DraftFailure("private_stage_unavailable")
            tally+=item.st_size
    # Reserve the new clone, before-byte intent, terminal/witness and possible
    # SQLite page growth. Never remove any earlier retained object for space.
    if tally+512*1024>MAX_SIZE:
        raise DraftFailure("sequence_capacity")


def require_fixture(projects):
    from pathlib import Path
    b=projects.edit_trial_binding()
    r=b["registration"]
    if (not trial.is_d_fixture(r)
            or trial.c1_fixture_kind(Path(r["root"]),r["root_identity"])!="forge_f2"):
        raise DraftFailure("registration_unavailable")
    return b


def registered(projects,bound,stop):
    if require_fixture(projects)!=bound:
        raise DraftFailure("registration_unavailable")
    if stop is not None and stop.is_set():
        raise DraftFailure("cancelled")


def _shape(items):
    return tuple((i["kind"],i["path"]) for i in items)


def numbered(rows,bound):
    plans={};active=None
    for pid,index,phase,body,mac in rows:
        if phase=="draft":
            if (pid in plans or len(plans)>=MAX_PLANS or (active is not None and not b2.finished(plans[active]))
                    or not _valid_record(body,bound,bound["registration"]["d_file_identity"])
                    or body["plan_id"]!=pid or _shape(body["items"]) not in SHAPES):
                raise DraftFailure("sequence_unavailable")
            plans[pid]=(body,[[] for _ in body["items"]],None);active=pid
            continue
        if pid!=active or pid not in plans:
            raise DraftFailure("sequence_unavailable")
        record,logs,close=plans[pid]
        if phase=="close_requested":
            try:
                required=b2.close_body(plans[pid])
            except DraftFailure:
                raise DraftFailure("sequence_unavailable") from None
            if body!=required: raise DraftFailure("sequence_unavailable")
            plans[pid]=(record,logs,("pending",mac));continue
        if phase=="closed":
            if close is None or close[0]!="pending" or body!={"close_mac":close[1]}:
                raise DraftFailure("sequence_unavailable")
            plans[pid]=(record,logs,("closed",mac));continue
        if close is not None or not 0<=index<len(logs):
            raise DraftFailure("sequence_unavailable")
        log=logs[index];item=record["items"][index]
        patch=item["kind"]=="patch"
        if (item["status"]=="no_change" or
                any(v not in {"no_change","written_verified"} for v in b2.stages(plans[pid])[:index])):
            raise DraftFailure("sequence_unavailable")
        if phase=="stopped":
            expected={"status":"conflict","reason":"preflight_conflict"} if patch else {"reason":"preflight_conflict"}
            if log or body!=expected: raise DraftFailure("sequence_unavailable")
        elif len(log)>=len(PHASES) or phase!=PHASES[len(log)] or (log and log[-1][0]=="stopped"):
            raise DraftFailure("sequence_unavailable")
        if phase=="claimed" and body!={"step_sha256":item["step_sha256"]}:
            raise DraftFailure("sequence_unavailable")
        if phase=="intent":
            if patch:
                if (body["before"]!=item["before_sha256"] or body["after"]!=item["after_sha256"]
                        or digest(b64decode(body["original"],validate=True))!=item["before_sha256"]):
                    raise DraftFailure("sequence_unavailable")
            elif body!={"stage":f"object-{index}","expected_absent":True,"after_sha256":item["after_sha256"]}:
                raise DraftFailure("sequence_unavailable")
        if phase=="publishing" and not patch and not c1._validate_observed(body,item):
            raise DraftFailure("sequence_unavailable")
        if phase=="terminal":
            if patch:
                if body["status"]!="written_verified" or body["observed_sha256"]!=item["after_sha256"]:
                    raise DraftFailure("sequence_unavailable")
            elif body!=log[-1][1]:
                raise DraftFailure("sequence_unavailable")
        if phase=="witness" and body!={"terminal_mac":log[-1][2]}:
            raise DraftFailure("sequence_unavailable")
        log.append((phase,body,mac))
    return plans,active


def select_create(rows,bound,pid):
    plans,active=numbered(rows,bound)
    plan=plans.get(pid)
    if plan is None or _shape(plan[0]["items"])!=c1.PLANS[1]:
        return None,None,True
    blocked=(pid!=active or plan[2] is not None)
    return plan[0],plan[1],blocked


def _unique_dict(pairs):
    result={}
    for key,value in pairs:
        if key in result: raise ValueError
        result[key]=value
    return result


def _content_scope(specs,raw):
    # F3 only edits the mode value, preserving all other exact bytes and
    # leaving approval over each index with the actual local owner.
    if specs==c1.PLANS[1]:
        item,after=raw[1]
        try:
            data=json.loads(after,object_pairs_hook=_unique_dict)
            if (type(data) is not dict or list(data)!=["warning","limit"]
                    or any(type(v) is not int for v in data.values())
                    or (json.dumps(data,separators=(",",":"))+"\n").encode("utf-8")!=after):
                raise ValueError
        except (TypeError,ValueError,UnicodeError):
            raise DraftFailure("report_shape_only",item["index"]) from None
        return
    if tuple(p for _,p in specs)!=PATCH_GROUPS[1]: return
    for item,after in raw:
        if item["status"]=="no_change":
            continue
        if after is None:
            raise DraftFailure("flags_mode_only")
        # Decoding never executes config; exact old/new substitution is
        # checked by reconstructing the original from the exact raw result.
        parse_text(after)
        old=b'"mode":"old"';new=b'"mode":"new"'
        try:
            before=after.replace(new,old,1)
            item_after=json.loads(after,object_pairs_hook=_unique_dict)
            item_before=json.loads(before,object_pairs_hook=_unique_dict)
            if (after.count(new)!=1 or digest(before)!=item["before_sha256"]
                    or type(item_after) is not dict or type(item_before) is not dict
                    or item_after.get("mode")!="new" or item_before.get("mode")!="old"
                    or {**item_before,"mode":"new"}!=item_after):
                raise ValueError
        except (TypeError,ValueError,UnicodeError):
            raise DraftFailure("flags_mode_only",item["index"]) from None


def prepare(projects,state,project,request,*,stop):
    specs=tuple((c.kind,c.path) for c in request.changes)
    if project!=PROJECT or specs not in SHAPES:
        return rejected("forge_scope_only")
    if any(c.content is not None and any((ord(ch)<32 and ch not in "\r\n\t") or 127<=ord(ch)<160
                                        for ch in c.content) for c in request.changes):
        return rejected("invalid_text")
    try:
        bound=require_fixture(projects)
        with trial.project_mutex(state,bound["registration"],verified_busy=True):
            registered(projects,bound,stop);db=Ledger(state,bound)
            b2._available(*numbered(db.snapshot(),bound))
            with _inspection(projects,PROJECT) as selected:
                walk=ProjectProof(selected,registration=bound,secret=db.key[0],stop=stop)
                rows,raw=build_items(walk,request.changes,bound)
                _content_scope(specs,raw)
                changed=sum(i["status"]!="no_change" for i in rows)
                result={"status":"draft" if changed else "no_change","project":PROJECT,"step_count":len(rows),
                        "change_count":changed,"items":rows}
                if not changed: return result if _response_budget(result) else rejected("preview_budget")
                pid=token_hex(24);result.update(plan_id=pid,expires_in_seconds=600)
                if not _response_budget(result): return rejected("preview_budget")
                record={"format":RECORD_VERSION,"policy":POLICY,"plan_id":pid,"binding":bound,
                    "store_identity":bound["registration"]["d_file_identity"],"clock":new_clock(),
                    "items":[{**m,"after_bytes":b64encode(data).decode("ascii") if data is not None else None}
                             for m,data in raw]}
                if not _valid_record(record,bound,record["store_identity"]):
                    raise DraftFailure("sequence_unavailable")
                def guard(events):
                    b2._available(*numbered(events,bound))
                    registered(projects,bound,stop);b2.clock(record)
                    proof_again(walk,[item for item,_ in raw])
                db.append(pid,-1,"draft",record,guard)
                return result
    except trial.VerifiedProjectBusy: return rejected("edit_trial_busy")
    except DraftFailure as exc: return rejected(exc.reason,exc.index)
    except FAIL: return b2._danger()


def apply(projects,state,request,*,stop):
    engine=sys.modules[__name__]
    if request.kind=="patch":
        return b2.apply(projects,state,request,stop=stop,engine=engine)
    return c1.apply(projects,state,request,stop=stop,engine=engine)


def inspect(projects,state,project,plan_id,*,stop):
    if project!=PROJECT: return rejected("project_not_registered")
    try:
        bound=require_fixture(projects)
        with trial.project_mutex(state,bound["registration"],verified_busy=True):
            return _inspect_locked(projects,state,project,plan_id,stop,bound)
    except trial.VerifiedProjectBusy:
        return {"status":"busy","reason":"edit_trial_busy","next_index":None}
    except FAIL: return b2._danger()


def _inspect_locked(projects,state,project,plan_id,stop,bound):
    try:
        db=Ledger(state,bound);plans,active=numbered(db.snapshot(),bound)
        plan=plans.get(plan_id)
        if plan is None: return rejected("draft_not_found")
        record,logs=plan[:2];state_rows=b2.stages(plan);result=[]
        key=db.key[0]
        with _inspection(projects,PROJECT) as selected:
            for i,item in enumerate(record["items"]):
                kind=item["kind"];outcome=state_rows[i]
                verified=outcome=="written_verified"
                terminal=logs[i][-2][1] if verified else None
                observed=None;current="not_verified"
                if kind=="patch":
                    try:
                        seen,raw=b2._read(selected,bound,key,stop,item)
                        observed=digest(raw)
                        current=("matches_after" if terminal else "matches_before") if b2._same_bound(seen,raw,item,terminal) else "changed"
                    except FAIL: current="unavailable"
                elif verified:
                    parts=tuple(item["path"].split("/"));prior=logs[0][-2][1] if i and state_rows[0]=="written_verified" else None
                    try:
                        with selected.directory(parts[:-1]) as parent:
                            c1._scope(projects,bound,key,stop,item,prior,parent,absent=False)
                            with opened(parent,parts[-1],directory=kind=="mkdir") as fd:
                                got=observation(fd,bound,key,parts,directory=kind=="mkdir",need_empty=False)
                        observed=got["sha256"];current="matches_after" if got==terminal else "changed"
                    except FAIL: current="changed_or_unavailable"
                result.append({"index":i,"kind":kind,"path":item["path"],"status":outcome,"verified":verified,
                    "current":current,"before_sha256":item["before_sha256"],"after_sha256":item["after_sha256"],
                    "observed_sha256":observed})
        plan_state,remaining=b2.plan_state(plan)
        next_index=None
        if active==plan_id and plan_state in {"draft","partial"}:
            next_index=next((i for i,v in enumerate(state_rows) if v=="unattempted"),None)
        registered(projects,bound,stop)
        return {"status":"ok","project":PROJECT,"plan_id":plan_id,"plan_state":plan_state,
            "expires_in_seconds":remaining,"verified_count":state_rows.count("written_verified"),
            "next_index":next_index,"items":result}
    except FAIL:
        return b2._danger()
