"""Isolated, owner-selected synthetic B1. One existing text patch and one attempt."""
from base64 import b64decode, b64encode
import hmac
import os
from uuid import uuid4

from . import local_edit_trial as trial
from .local_edit_b1_journal import Journal
from .local_edit_b1_native import Native
from .local_edit_plan import DraftFailure, ProjectProof, MAX_FILE, digest, exact_json
from .local_edit_security import SecurityRefusal
from .local_edit_service import rejected, inspect as inspect_draft
from .local_edit_store import Store, clock_state
from .local_inspection import Boundary, Budget, _inspection

PROJECT = "b1fixture"
LEAF = "fixture.txt"
_INDEX = 0
_CLEAN = (Boundary,DraftFailure,SecurityRefusal,OSError,ValueError,TypeError,KeyError,RuntimeError)
_SCOPE_FAILURES = {"file_changed","workspace_changed","snapshot_changed","scope_not_available","file_not_found",
                   "target_exists","path_conflict","registration_unavailable"}

def require_fixture(projects):
    chosen=projects.edit_trial_binding()
    if not trial.is_b1_fixture(chosen["registration"]):
        raise ValueError(trial.UNAVAILABLE)
    return chosen


def prepare(projects,state,project,request,*,stop):
    from .local_edit_service import prepare as prepare_draft
    if (project!=PROJECT or len(request.changes)!=1 or request.changes[0].kind!="patch"
            or request.changes[0].path!=LEAF):
        return rejected("b1_single_patch_only")
    try:
        require_fixture(projects)
    except _CLEAN:
        return rejected("registration_unavailable")
    return prepare_draft(projects,state,project,request,stop=stop)

def receipt(plan_id, item, status, *, observed=None, reason=None, retained=False):
    verified=status=="written_verified"
    value={"project":PROJECT,"plan_id":plan_id,"index":_INDEX,"kind":"patch","path":LEAF,
           "status":status,"effect":"published_verified" if verified else "unknown" if status in {"unknown","publishing"}
                     else "not_published",
           "before_sha256":item["before_sha256"],"after_sha256":item["after_sha256"],
           "observed_sha256":observed,"verified":verified,"next_index":None,
           "recovery_evidence":"unknown" if retained is None else "retained" if retained else "unavailable"}
    if reason is not None:
        value["reason"]=reason
    return value

def _item(record):
    rows=record["items"]
    if len(rows)!=1:
        raise DraftFailure("b1_single_patch_only")
    item=rows[0]
    if item["kind"]!="patch" or item["status"]!="unattempted" or item["index"]!=_INDEX or item["path"]!=LEAF:
        raise DraftFailure("b1_single_patch_only")
    return item

def _evidence(state, record, item):
    claim,i,p,t,v=state
    if i is None:
        return state
    body=i["body"]
    if (body["plan_id"]!=record["plan_id"] or body["step_sha256"]!=item["step_sha256"]
            or body["before_sha256"]!=item["before_sha256"] or body["after_sha256"]!=item["after_sha256"]
            or body["original"]!=item["observation"]):
        raise DraftFailure("evidence_unavailable")
    original=b64decode(body["original_bytes"],validate=True)
    if len(original)>MAX_FILE or digest(original)!=item["before_sha256"]:
        raise DraftFailure("evidence_unavailable")
    return state

def _historic(plan_id, item, state, *, busy=False):
    claim,i,p,t,v=state
    if t is not None and not busy and (t["body"]["status"]!="written_verified" or v is not None):
        body=t["body"]
        return receipt(plan_id,item,body["status"],observed=body.get("observed_sha256"),
                       reason=body.get("reason"),retained=True)
    if busy:
        if i is not None:
            return receipt(plan_id,item,"publishing",reason="edit_trial_busy",retained=True)
        return rejected("edit_trial_busy")
    if claim is not None:
        return receipt(plan_id,item,"unknown",reason="attempt_frozen",retained=True if i is not None else None)
    return rejected("draft_not_available")


def _evidence_unavailable():
    return {"status":"unknown","reason":"evidence_unavailable","effect":"unknown",
            "verified":False,"next_index":None,"recovery_evidence":"unknown"}


def _draft(store,journal,plan_id):
    try:
        return store.read(plan_id)
    except DraftFailure as exc:
        if exc.reason!="draft_not_found":
            raise
        if journal.snapshot()[0] is not None:
            raise DraftFailure("evidence_unavailable") from None
        # No claimed trial; this only rejects the requested unknown ID.
        raise


def _ensure_current(projects,bound,store,record,stop):
    if projects.edit_trial_binding()!=bound:
        raise DraftFailure("registration_unavailable")
    store.verify_key()
    if stop is not None and stop.is_set():
        raise DraftFailure("cancelled")
    state=clock_state(record["clock"])[0]
    if state!="draft":
        raise DraftFailure(state)

class Transaction:
    def __init__(self, projects, bound, store, journal, record, item, stop):
        self.projects,self.bound,self.store,self.journal=projects,bound,store,journal
        self.record,self.item,self.stop=record,item,stop
        self.attempt=uuid4().hex
        self.stage=".gbl-b1-"+self.attempt+".swap"
        self.attempt_written=False
        self.tried=False

    def walk(self, selected):
        return ProjectProof(selected,registration=self.bound,secret=self.store.observation_key,stop=self.stop)

    def prove_live(self, selected, *, reviewed=None):
        _ensure_current(self.projects,self.bound,self.store,self.record,self.stop)
        observation,data=self.walk(selected).existing(LEAF,Budget(MAX_FILE))
        want=self.item["observation"]
        if reviewed is None:
            if observation!=want or not hmac.compare_digest(digest(data),self.item["before_sha256"]):
                raise DraftFailure("file_changed")
        elif observation["chain"]!=want["chain"] or observation["leaf"][:2]!=reviewed["fact"][:2] or observation["leaf_tag"]!=reviewed["tag"]:
            raise DraftFailure("file_changed")
        return data

    def before_evidence(self, selected):
        return self.prove_live(selected)

    def drive(self):
        _ensure_current(self.projects,self.bound,self.store,self.record,self.stop)
        native=Native()
        secret=self.store.observation_key
        target=self.item["observation"]
        planned=b64decode(self.item["after_bytes"],validate=True)
        if len(planned)>MAX_FILE or digest(planned)!=self.item["after_sha256"]:
            raise DraftFailure("evidence_unavailable")
        with _inspection(self.projects,PROJECT) as selected:
            original=self.before_evidence(selected)
            with selected.directory(()) as pfd, native.file(pfd,LEAF) as original_fd:
                before=native.observe(original_fd,self.bound,secret)
                if (before["fact"]!=target["leaf"] or before["tag"]!=target["leaf_tag"]
                        or before["bytes"]!=original):
                    raise DraftFailure("file_changed")

                def pre_first_effect():
                    self.prove_live(selected)
                    if native.observe(original_fd,self.bound,secret)!=before:
                        raise DraftFailure("file_changed")

                pre_first_effect()
                self.journal.claim(self.attempt)
                self.journal.commit("intent.json",self.attempt,{
                    "plan_id":self.record["plan_id"],"step_sha256":self.item["step_sha256"],
                    "before_sha256":self.item["before_sha256"],"after_sha256":self.item["after_sha256"],
                    "original":target,"original_bytes":b64encode(original).decode("ascii"),
                    "temporary":self.stage,
                },pre_first_effect)
                self.attempt_written=True
                def original_still_secured():
                    claim,old,_,_,_=_evidence(self.journal.snapshot(),self.record,self.item)
                    if claim!=self.attempt or old is None or old["attempt"]!=self.attempt:
                        raise DraftFailure("evidence_unavailable")

                original_still_secured()
                pre_first_effect()
                native.native_clone(original_fd,pfd,self.stage)
                with native.file(pfd,self.stage) as staged_fd:
                    clone=native.observe(staged_fd,self.bound,secret)
                if (clone["fact"][0]!=before["fact"][0] or clone["fact"][1]==before["fact"][1]
                        or clone["class"]!=before["class"] or clone["bytes"]!=before["bytes"]):
                    raise DraftFailure("staging_unavailable")
                with native.file(pfd,self.stage,writable=True) as staged_fd:
                    if native.observe(staged_fd,self.bound,secret)!=clone:
                        raise DraftFailure("staging_unavailable")
                    native.fill(staged_fd,planned)
                    observed=native.observe(staged_fd,self.bound,secret)
                if (observed["fact"][:7]!=clone["fact"][:7] or observed["class"]!=clone["class"]
                        or observed["bytes"]!=planned):
                    raise DraftFailure("staging_unavailable")
                os.fsync(pfd)

                def final_check():
                    original_still_secured()
                    pre_first_effect()
                    with native.file(pfd,self.stage) as pin:
                        if native.observe(pin,self.bound,secret)!=observed:
                            raise DraftFailure("staging_unavailable")

                self.journal.commit("publishing.json",self.attempt,
                                    {"candidate_identity":observed["fact"][:2],"candidate_tag":observed["tag"]},
                                    final_check)
                final_check()
                # No more project reads before the one intended operation.
                # Stop and monotonic deadline are checked after the last
                # independently verified staged-file read.
                last_clock=clock_state(self.record["clock"])[0]
                if last_clock!="draft":
                    raise DraftFailure(last_clock)
                if self.stop is not None and self.stop.is_set():
                    raise DraftFailure("cancelled")
                self.tried=True
                native.native_swap(pfd,LEAF,self.stage)
                os.fsync(pfd)

                def independent_readback():
                    self.store.verify_key()
                    if self.projects.edit_trial_binding()!=self.bound:
                        raise DraftFailure("registration_unavailable")
                    # Never depend on previously opened handles as post-publish evidence.
                    # A fresh A2 scope check reopens and proves the live path; the
                    # fixed parent FD separately reopens both sides and compares roles.
                    with _inspection(self.projects,PROJECT) as current:
                        seen,data=self.walk(current).existing(LEAF,Budget(MAX_FILE))
                        if (seen["chain"]!=target["chain"] or seen["leaf"][:2]!=observed["fact"][:2]
                                or seen["leaf_tag"]!=observed["tag"] or data!=planned):
                            raise DraftFailure("exchange_not_verified")
                        with current.directory(()) as current_pfd:
                            with native.file(current_pfd,LEAF) as came_in, native.file(current_pfd,self.stage) as came_out:
                                new=native.observe(came_in,self.bound,secret)
                                old=native.observe(came_out,self.bound,secret)
                            if (new["fact"][:7]!=observed["fact"][:7] or new["tag"]!=observed["tag"]
                                    or new["class"]!=before["class"] or new["bytes"]!=planned
                                    or old["fact"][:7]!=before["fact"][:7] or old["tag"]!=before["tag"]
                                    or old["class"]!=before["class"] or old["bytes"]!=original):
                                raise DraftFailure("exchange_not_verified")
                            os.fsync(current_pfd)
                    original_still_secured()

                independent_readback()
                terminal={"status":"written_verified","observed_sha256":digest(planned),
                          "candidate_identity":observed["fact"][:2],"candidate_tag":observed["tag"]}
                durable_terminal=self.journal.commit("terminal.json",self.attempt,terminal,independent_readback)
                saved=_evidence(self.journal.snapshot(),self.record,self.item)
                if saved[3]!=durable_terminal or durable_terminal["body"]!=terminal:
                    raise DraftFailure("evidence_unavailable")
                # This marker can be written only by the original writer, after
                # terminal's durability and reopen were confirmed. Query and
                # retry never create it; a merely readable terminal is unknown.
                self.journal.commit("verified.json",self.attempt,
                                    {"durable_terminal_sha":digest(exact_json(durable_terminal))})
                saved=_evidence(self.journal.snapshot(),self.record,self.item)
                if saved[3]!=durable_terminal or saved[4] is None:
                    raise DraftFailure("evidence_unavailable")
                return _historic(self.record["plan_id"],self.item,saved)

    def fail(self, exc):
        why=exc.reason if isinstance(exc,DraftFailure) else "evidence_unavailable"
        status="unknown" if self.tried else "conflict" if why in _SCOPE_FAILURES else "rejected"
        if self.attempt_written:
            fixed="exchange_not_verified" if self.tried else "preflight_conflict" if status=="conflict" else (
                why if why in {"cancelled","expired","clock_unavailable","clone_unavailable","staging_unavailable",
                               "evidence_capacity","evidence_unavailable"} else "evidence_unavailable")
            try:
                self.journal.commit("terminal.json",self.attempt,
                                    {"status":status,"reason":fixed,"observed_sha256":None})
            except _CLEAN:
                # Never overwrite a terminal record or incomplete/uncertain evidence.
                pass
        else:
            fixed="preflight_conflict" if status=="conflict" else why if why in {
                "expired","clock_unavailable","native_b1_unavailable","cancelled","evidence_capacity"} else "evidence_unavailable"
        retained=False
        if self.attempt_written:
            try:
                proof=_evidence(self.journal.snapshot(),self.record,self.item)
                retained=True if proof[1] and proof[1]["attempt"]==self.attempt else None
            except _CLEAN:
                retained=None
        return receipt(self.record["plan_id"],self.item,status,reason=fixed,retained=retained)

def apply(projects,state,request,*,stop):
    if request.project!=PROJECT or request.path!=LEAF or request.index!=_INDEX or request.kind!="patch":
        return rejected("b1_single_patch_only")
    try:
        bound=require_fixture(projects)
        store=Store(state,bound)
        journal=Journal(store)
        record=_draft(store,journal,request.plan_id)
        item=_item(record)
        if not hmac.compare_digest(item["step_sha256"],request.step_sha256):
            return rejected("step_mismatch")
        try:
            with trial.project_mutex(state,bound["registration"]):
                # One attempt is consumed by a retained intent. Even an
                # interrupted initial write cannot make a second attempt safe.
                seen=_evidence(journal.snapshot(),record,item)
                if seen[0] is not None:
                    return _historic(request.plan_id,item,seen)
                tx=Transaction(projects,bound,store,journal,record,item,stop)
                try:
                    return tx.drive()
                except _CLEAN as exc:
                    return tx.fail(exc)
        except BlockingIOError:
            try:
                seen=_evidence(journal.snapshot(),record,item)
            except _CLEAN:
                return rejected("edit_trial_busy")
            return _historic(request.plan_id,item,seen,busy=True)
    except DraftFailure as exc:
        return rejected(exc.reason) if exc.reason in {"b1_single_patch_only","draft_not_found"} else _evidence_unavailable()
    except _CLEAN:
        return _evidence_unavailable()

def inspect(projects,state,project,plan_id,*,stop):
    if project!=PROJECT:
        return rejected("project_not_registered")
    try:
        bound=require_fixture(projects)
        store=Store(state,bound)
        journal=Journal(store)
        record=_draft(store,journal,plan_id)
        if (len(record["items"])!=1 or record["items"][0]["kind"]!="patch"
                or record["items"][0]["path"]!=LEAF or record["items"][0]["status"]!="unattempted"):
            return inspect_draft(projects,state,project,plan_id,stop=stop)
        item=record["items"][0]
        try:
            with trial.project_mutex(state,bound["registration"]):
                found=_evidence(journal.snapshot(),record,item)
                value=inspect_draft(projects,state,project,plan_id,stop=stop)
                if found[0] is None or value.get("status")!="ok":
                    return value
                v=_historic(plan_id,item,found)
                row=value["items"][0]
                now=row.get("current")
                if v["verified"]:
                    try:
                        with _inspection(projects,project) as selected:
                            walk=ProjectProof(selected,registration=bound,secret=store.observation_key,stop=stop)
                            seen,raw=walk.existing(LEAF,Budget(MAX_FILE))
                        final=found[2]["body"]
                        observed=digest(raw)
                        row["observed_sha256"]=observed
                        now="matches_after" if (seen["leaf"][:2]==final["candidate_identity"]
                                                and seen["leaf_tag"]==final["candidate_tag"]
                                                and seen["chain"]==item["observation"]["chain"]
                                                and observed==item["after_sha256"]) else "changed"
                    except _CLEAN:
                        now="unavailable"
                        row["observed_sha256"]=None
                row.update({k:v[k] for k in ("status","effect","verified","recovery_evidence")})
                row["current"]=now
                value.update(plan_state=v["status"],verified_count=int(v["verified"]))
                return value
        except BlockingIOError:
            try:
                found=_evidence(journal.snapshot(),record,item)
            except _CLEAN:
                return rejected("edit_trial_busy")
            if found[1] is None:
                return rejected("edit_trial_busy")
            return {"status":"ok","project":project,"plan_id":plan_id,"plan_state":"publishing",
                    "expires_in_seconds":0,"verified_count":0,"next_index":None,
                    "items":[{**_historic(plan_id,item,found,busy=True),"current":"unavailable"}]}
    except DraftFailure as exc:
        return rejected(exc.reason) if exc.reason=="draft_not_found" else _evidence_unavailable()
    except _CLEAN:
        return _evidence_unavailable()
