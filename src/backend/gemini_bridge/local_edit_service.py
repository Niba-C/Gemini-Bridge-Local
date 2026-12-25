"""A2 prepare/inspect glue. Publishing project changes is intentionally absent."""
from __future__ import annotations

import hmac
import json
from secrets import token_hex

from . import local_edit_trial as trial
from .local_edit_plan import (
    DraftFailure, MAX_FILE, ProjectProof, build_items, digest, proof_again, scope_reason,
)
from .local_edit_security import SecurityRefusal
from .local_edit_store import LIFETIME, Store, clock_state, new_clock
from .local_inspection import Boundary, Budget, MAX_RESULT_BYTES, _inspection, _json_bytes

# Bound SDK text + structured mirror separately from the ASCII JSON evidence
# budget. The caller's JSON-RPC ID and transport framing are not part of this value.
_MAX_MIRRORED = 44 * 1024


def rejected(reason, index=None):
    result = {"status": "rejected", "reason": reason}
    if index is not None:
        result["items"] = [{"index": index, "reason": reason}]
    return result


def _response_budget(result):
    formatted = json.dumps(result, ensure_ascii=False, indent=2)
    mirrored = {"content": [{"type": "text", "text": formatted}],
                "structuredContent": result, "isError": False}
    if _json_bytes(result) > MAX_RESULT_BYTES or _json_bytes(mirrored) > _MAX_MIRRORED:
        return False
    return True


def prepare(projects, state, project, request, *, stop):
    try:
        binding = projects.edit_trial_binding()
        if project != binding["registration"]["project"]:
            return rejected("project_not_registered")
        with trial.project_mutex(state, binding["registration"]):
            if projects.edit_trial_binding() != binding:
                return rejected("registration_unavailable")
            store = Store(state, binding)
            store.available()
            with _inspection(projects, project) as selected:
                walk = ProjectProof(selected, registration=binding, secret=store.observation_key, stop=stop)
                rows, private = build_items(walk, request.changes, binding)
                change_count = sum(row["status"] != "no_change" for row in rows)
                value = {"status": "draft" if change_count else "no_change", "project": project,
                         "step_count": len(rows), "change_count": change_count, "items": rows}
                if change_count:
                    # Budget the exact shape before reserving a random identifier.
                    value.update(plan_id="0" * 48, expires_in_seconds=LIFETIME)
                if not _response_budget(value):
                    return rejected("preview_budget")
                if not change_count:
                    return value
                value["plan_id"] = token_hex(24)
                timing = new_clock()

                def final_proof():
                    store.verify_key()
                    if projects.edit_trial_binding() != binding:
                        raise DraftFailure("registration_unavailable")
                    proof_again(walk, [metadata for metadata, _ in private])
                    if clock_state(timing)[0] != "draft":
                        raise DraftFailure("clock_unavailable")

                final_proof()
                store.publish(value["plan_id"], timing, private, final_proof)
                # No project publication or approval lives behind this receipt.
                # A transport failure after private publication never retries.
                return value
    except BlockingIOError:
        return rejected("edit_trial_busy")
    except DraftFailure as exc:
        return rejected(exc.reason, exc.index)
    except Boundary as exc:
        return rejected(scope_reason(exc))
    except (OSError, TypeError, KeyError, RuntimeError, ValueError, SecurityRefusal):
        return rejected("state_unavailable")


def _observe(walk, items):
    proposed = {}
    data_budget = Budget(MAX_FILE * 4)
    output = []
    for item in items:
        project_path, kind = item["path"], item["kind"]
        observed = None
        try:
            walk.tick()
            if kind == "patch":
                finding, contents = walk.existing(project_path, data_budget)
                observed = digest(contents)
                current = ("matches_before" if finding == item["observation"]
                           and hmac.compare_digest(observed, item["before_sha256"]) else "changed")
            else:
                finding = walk.absent(project_path, kind, proposed)
                current = "matches_before" if finding == item["observation"] else "changed"
                if kind == "mkdir" and current == "matches_before":
                    proposed[project_path] = item["index"], finding
        except (Boundary, OSError, DraftFailure) as exc:
            reason = scope_reason(exc)
            current = "changed" if reason == "target_exists" else "unavailable"
        output.append({
            "index": item["index"], "kind": kind, "path": project_path,
            "status": item["status"], "before_sha256": item["before_sha256"],
            "after_sha256": item["after_sha256"], "observed_sha256": observed,
            "verified": False, "current": current, "expected_absent": item["expected_absent"],
        })
    return output


def inspect(projects, state, project, plan_id, *, stop):
    try:
        binding = projects.edit_trial_binding()
        if project != binding["registration"]["project"]:
            return rejected("project_not_registered")
        store = Store(state, binding)
        record = store.read(plan_id)
        with _inspection(projects, project) as selected:
            walk = ProjectProof(selected, registration=binding, secret=store.observation_key, stop=stop)
            rows = _observe(walk, record["items"])
        if projects.edit_trial_binding() != binding:
            return rejected("registration_unavailable")
        store.verify_key()
        plan_state, seconds = clock_state(record["clock"])
        value = {"status": "ok", "project": project, "plan_id": plan_id, "plan_state": plan_state,
                 "expires_in_seconds": seconds, "verified_count": 0, "next_index": None, "items": rows}
        return value if _response_budget(value) else rejected("preview_budget")
    except DraftFailure as exc:
        return rejected(exc.reason, exc.index)
    except Boundary as exc:
        return rejected(scope_reason(exc))
    except (OSError, TypeError, KeyError, RuntimeError, ValueError, SecurityRefusal):
        return rejected("state_unavailable")

