"""Explicit disconnected owner-only B2 history management; never writes project data."""
from base64 import b64decode
import re

from . import local_edit_trial as trial
from . import local_edit_b2 as b2
from .local_edit_b2_store import HEX,Ledger
from .local_edit_plan import DraftFailure,_full_diff,digest,parse_text
from .local_edit_service import rejected
from .local_inspection import _inspection


def _reverse(path,current,original):
    # Preserve BOM/EOL/trailing newline through reported layouts; unified diff
    # represents logical lines. One deterministic anchored span, no unbounded
    # search on repetitive project text. Reject when the complete diff won't fit.
    a,b=parse_text(current),parse_text(original)
    x,y=a.body,b.body
    start=0
    while start<min(len(x),len(y)) and x[start]==y[start]:
        start+=1
    end=0
    while end<min(len(x)-start,len(y)-start) and x[len(x)-1-end]==y[len(y)-1-end]:
        end+=1
    high=len(x)-end
    piece=y[start:len(y)-end]
    if x[:start]+piece+x[high:]!=y or b.encode(y)!=original or a.encode(x)!=current:
        raise DraftFailure("unverified_diff")
    diff=_full_diff(path,x,y,created=False,edits=[(start,high,piece,0)],tick=lambda:None)
    return diff,a.layout(x),b.layout(y)


def _preview(projects,bound,db,plan,index,engine=b2):
    if not 0<=index<len(plan[0]["items"]):
        return rejected("wrong_step")
    record,logs=plan[:2]
    if b2.stages(plan)[index]!="written_verified":
        return rejected("not_verified")
    log=logs[index]
    item=record["items"][index]
    if item["kind"]!="patch":
        return rejected("no_original_content")
    original=b64decode(log[1][1]["original"],validate=True)
    terminal=log[-2][1]
    if digest(original)!=item["before_sha256"]:
        return b2._danger()
    try:
        with _inspection(projects,engine.PROJECT) as selected:
            fact,current=b2._read(selected,bound,db.key[0],None,item)
            if not b2._same_bound(fact,current,item,terminal):
                return rejected("current_changed")
    except b2.FAIL:
        return rejected("current_unavailable")
    diff,from_layout,to_layout=_reverse(item["path"],current,original)
    return {"status":"preview","project":engine.PROJECT,"plan_id":record["plan_id"],"index":index,
            "path":item["path"],"read_only":True,"from_sha256":digest(current),
            "to_sha256":digest(original),"from_layout":from_layout,"to_layout":to_layout,"diff":diff}


def run(projects,state,mode,verify,op,plan_id,index,engine=b2):
    if op!="list" and (type(plan_id) is not str or not HEX.fullmatch(plan_id)):
        return rejected("invalid_plan_id")
    if op=="preview" and (type(index) is not str or not re.fullmatch(r"[0-2]",index)):
        return rejected("wrong_step")
    try:
        bound=engine.require_fixture(projects)
        if bound["registration"]!=mode["registration"]:
            return rejected("registration_unavailable")
        with trial.project_mutex(state,bound["registration"],verified_busy=True):
            def check():
                verify()
                engine.registered(projects,bound,None)
            check()
            db=(Ledger if engine is b2 else engine.Ledger)(state,bound)
            plans,active=engine.numbered(db.snapshot(),bound)
            if op=="list":
                items=[]
                for pid,plan in plans.items():
                    status,_=b2.plan_state(plan)
                    rows=b2.stages(plan)
                    items.append({"plan_id":pid,"plan_state":status,"step_count":len(rows),
                                  "verified_count":rows.count("written_verified")})
                result={"status":"ok","project":engine.PROJECT,"plans":items}
            elif plan_id not in plans:
                return rejected("draft_not_found")
            elif op=="show":
                result=engine._inspect_locked(projects,state,engine.PROJECT,plan_id,None,bound)
            elif op=="preview":
                result=_preview(projects,bound,db,plans[plan_id],int(index),engine)
            elif op=="close":
                plan=plans[plan_id]
                if not b2.closed(plan):
                    if active!=plan_id:
                        return rejected("not_closable")
                    body=b2.close_body(plan)
                    def guard(events):
                        check()
                        again,current=engine.numbered(events,bound)
                        if current!=plan_id or b2.close_body(again[plan_id])!=body:
                            raise DraftFailure("sequence_unavailable")
                    sig=db.append(plan_id,-1,"close_requested",body,guard)
                    def witness(events):
                        check()
                        again,current=engine.numbered(events,bound)
                        if current!=plan_id or again[plan_id][2]!=("pending",sig):
                            raise DraftFailure("sequence_unavailable")
                    db.append(plan_id,-1,"closed",{"close_mac":sig},witness)
                result=engine._inspect_locked(projects,state,engine.PROJECT,plan_id,None,bound)
                if result["status"]=="ok" and result["plan_state"]=="closed":
                    result["status"]="closed"
                else: result=b2._danger()
            else:
                return rejected("invalid_action")
            check()
            return result
    except trial.VerifiedProjectBusy:
        return {"status":"busy","reason":"edit_trial_busy"}
    except DraftFailure as exc:
        if exc.reason in {"attempt_frozen","not_closable","diff_budget"}:
            return rejected(exc.reason)
        return b2._danger()
    except b2.FAIL:
        return b2._danger()
