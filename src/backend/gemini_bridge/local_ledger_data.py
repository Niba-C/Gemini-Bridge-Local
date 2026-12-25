"""Read-only, bridge-owned validation for one synthetic Local ledger demo.

No project loaders, subprocesses, editable rules, or user-provided paths.
"""
from __future__ import annotations

import json
import os
import stat
from dataclasses import dataclass, field
from hashlib import sha256

from mcp.types import CallToolRequest, CallToolResult, ServerResult, TextContent

from .local_inspection import Boundary, Budget, Inspection, READ_ONLY, _open_root, _reason
from .local_syntax import _admit

PROJECT = "ledgerdata030"
CHECK_ID = "ledger_data_v1"
TOOL = "check_ledger_data"
OPT_IN = "local_data_check"
CATEGORIES = "categories.json"
TRANSACTIONS = "transactions.json"
RULES = "rules.toml"
NOTES = "notes.txt"
FILES = (CATEGORIES, TRANSACTIONS, RULES)
EDITABLE_FILES = frozenset((CATEGORIES, TRANSACTIONS))
RULES_BYTES = b'schema_version = 1\ncurrency = "USD"\n'
CATEGORY_LIMITS = {"groceries": 5000, "transit": 3000}
TRANSACTION_RULES = {
    "txn_001": {"category": "groceries", "amount_cents": 1200, "status": "posted"},
    "txn_002": {"category": "transit", "amount_cents": 350, "status": "posted"},
    "txn_003": {"category": "groceries", "amount_cents": 420, "status": "pending"},
}
STATUSES = ("posted", "pending", "void")
MAX_BYTES = 4096
MAX_ROWS = 8
MAX_CENTS = 100_000
MAX_ERRORS = 16


@dataclass
class Findings:
    errors: list[dict] = field(default_factory=list)
    count: int = 0

    def add(self, code, path=None, **context):
        self.count += 1
        if len(self.errors) < MAX_ERRORS:
            self.errors.append({"code": code, **({"path": path} if path else {}), **context})

    def result(self, state=None, snapshot=None):
        state = state or ("failed" if self.count else "passed")
        return {
            "project": PROJECT, "check_id": CHECK_ID, "state": state, "ok": state == "passed",
            "files": [{"path": path, "sha256": sha256(snapshot[path][0]).hexdigest()}
                      for path in FILES] if snapshot is not None else [],
            "errors": self.errors, "error_count": self.count,
            "errors_truncated": self.count > len(self.errors),
        }


class InputUnavailable(Exception):
    """Fixed relative name and fixed reason only."""

    def __init__(self, path, code):
        self.path = path
        self.code = code


def _root_mode(info):
    if info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) & 0o022:
        raise Boundary("project_directory_not_owner_controlled")


def _capture(selected):
    """Two bounded passes over the same root handle; no partial results."""
    def read_once():
        budget = Budget(len(FILES) * MAX_BYTES)
        captured = {}
        for path in FILES:
            try:
                captured[path] = selected.read_checked(selected.check_path(path), budget, MAX_BYTES)
            except (Boundary, OSError, ValueError) as exc:
                raise InputUnavailable(path, _reason(exc)) from None
        return captured

    _root_mode(os.fstat(selected.fd))
    first = read_once()
    second = read_once()
    selected.unchanged()
    _root_mode(os.fstat(selected.fd))
    if first != second:
        raise Boundary("inputs_changed")
    return second


def _check_inventory(fd):
    # Only the fresh public demo is eligible at registration. Abort on the
    # first extra entry; do not crawl directories, parse or read the note.
    expected = set(FILES) | {NOTES}
    with os.scandir(fd) as entries:
        for entry in entries:
            if entry.name not in expected:
                raise Boundary("unexpected_fixture_entry")
            info = entry.stat(follow_symlinks=False)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise Boundary("unexpected_fixture_entry")
            expected.remove(entry.name)
    if expected:
        raise Boundary("incomplete_fixture")


def verify_registration(checkout, protected):
    """Owner CLI only: admit a separate fresh copy of the public four-file demo."""
    try:
        with _open_root(checkout) as fd:
            inspection = Inspection(PROJECT, checkout, fd, protected)
            _check_inventory(fd)
            captured = _capture(inspection)
            _check_inventory(fd)
            inspection.unchanged()
        if captured[RULES][0] != RULES_BYTES:
            raise ValueError
        dev, ino = inspection.root_id
        return {"kind": CHECK_ID, "device": dev, "inode": ino}
    except (Boundary, InputUnavailable, OSError, RuntimeError, ValueError):
        raise ValueError("Copy the public ledger-data demo into an owner-controlled directory.") from None


class BadJSON(ValueError):
    pass


class DuplicateKey(BadJSON):
    pass


def _reject_number(_):
    raise BadJSON


def _small_int(value):
    # Bound integer conversion independently of Python's runtime settings.
    if len(value) > 7:
        raise BadJSON
    return int(value)


def _object(pairs):
    parsed = {}
    for key, value in pairs:
        if key in parsed:
            raise DuplicateKey
        parsed[key] = value
    return parsed


def _rows(raw, name, path, findings):
    try:
        _admit(raw, "json")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_object, parse_int=_small_int,
                          parse_float=_reject_number, parse_constant=_reject_number)
    except DuplicateKey:
        findings.add("duplicate_json_key", path)
        return None
    except Boundary:
        findings.add("json_complexity_limit", path)
        return None
    except (UnicodeError, ValueError, RecursionError, OverflowError):
        findings.add("invalid_json_data", path)
        return None
    if (type(data) is not dict or set(data) != {name} or type(data[name]) is not list
            or len(data[name]) > MAX_ROWS):
        findings.add("invalid_collection", path)
        return None
    return data[name]


def _index(rows, known, required_keys, path, findings):
    result = {}
    # Bounded row indices are safe evidence; arbitrary row identifiers are not.
    for number, row in enumerate(rows, start=1):
        if type(row) is not dict or set(row) != required_keys or type(row["id"]) is not str:
            findings.add("invalid_record", path, row=number)
            continue
        record = row["id"]
        if record not in known:
            findings.add("unexpected_id", path, row=number)
        elif record in result:
            findings.add("duplicate_id", path, id=record)
        else:
            result[record] = row
    for record in sorted(set(known) - set(result)):
        findings.add("missing_id", path, id=record)
    return result


def _cents(value):
    return type(value) is int and 0 <= value <= MAX_CENTS


def _category_checks(snapshot, findings):
    rows = _rows(snapshot[CATEGORIES][0], "categories", CATEGORIES, findings)
    if rows is None:
        return None, {}
    index = _index(rows, CATEGORY_LIMITS, {"id", "monthly_limit_cents"}, CATEGORIES, findings)
    limits = {}
    for record, row in sorted(index.items()):
        observed, expected = row["monthly_limit_cents"], CATEGORY_LIMITS[record]
        if _cents(observed):
            limits[record] = observed
        if not _cents(observed) or observed != expected:
            findings.add("category_limit_mismatch", CATEGORIES, id=record,
                         field="monthly_limit_cents", expected=expected,
                         observed=observed if _cents(observed) else "<unexpected>")
    return index, limits


def _transaction_checks(snapshot, categories, limits, findings):
    rows = _rows(snapshot[TRANSACTIONS][0], "transactions", TRANSACTIONS, findings)
    if rows is None:
        return
    index = _index(rows, TRANSACTION_RULES, {"id", "category", "amount_cents", "status"},
                   TRANSACTIONS, findings)
    totals = {record: 0 for record in limits}
    for record, row in sorted(index.items()):
        expected = TRANSACTION_RULES[record]
        category, amount, status = row["category"], row["amount_cents"], row["status"]
        known_category = type(category) is str and category in CATEGORY_LIMITS
        known_status = type(status) is str and status in STATUSES
        for field_name, code, observed, valid in (
            ("category", "transaction_category_mismatch", category, known_category),
            ("amount_cents", "transaction_amount_mismatch", amount, _cents(amount)),
            ("status", "transaction_status_mismatch", status, known_status),
        ):
            if not valid or observed != expected[field_name]:
                findings.add(code, TRANSACTIONS, id=record, field=field_name,
                             expected=expected[field_name],
                             observed=observed if valid else "<unexpected>")
        if categories is not None and (not known_category or category not in categories):
            findings.add("unknown_transaction_category", TRANSACTIONS, id=record, field="category",
                         observed=category if known_category else "<unexpected>")
        if known_category and category in totals and known_status and status == "posted" and _cents(amount):
            totals[category] += amount
    for category, posted in sorted(totals.items()):
        if posted > limits[category]:
            findings.add("category_budget_exceeded", CATEGORIES, id=category,
                         field="monthly_limit_cents", observed=posted, expected=limits[category])


def _detect(snapshot, findings):
    if snapshot[RULES][0] != RULES_BYTES:
        findings.add("immutable_rules_changed", RULES)
    categories, limits = _category_checks(snapshot, findings)
    _transaction_checks(snapshot, categories, limits, findings)


def check(projects, project):
    findings = Findings()
    if project != PROJECT:
        findings.add("ledger_opt_in_required")
        return findings.result("disabled")
    try:
        registration = projects.ledger_data_checkout()
        if registration is None:
            findings.add("ledger_opt_in_required")
            return findings.result("disabled")
        checkout, registered_id = registration
        with _open_root(checkout) as fd:
            inspection = Inspection(PROJECT, checkout, fd, projects.protected)
            if inspection.root_id != registered_id:
                raise Boundary("workspace_changed")
            captured = _capture(inspection)
        if projects.ledger_data_checkout() != registration:
            findings.add("registration_changed")
            return findings.result("unavailable")
        _detect(captured, findings)
        return findings.result(snapshot=captured)
    except InputUnavailable as exc:
        findings.add(exc.code, exc.path)
    except Boundary as exc:
        findings.add(_reason(exc))
    except (OSError, RuntimeError, TypeError, ValueError):
        findings.add("workspace_unavailable")
    return findings.result("unavailable")


def register(mcp, projects):
    @mcp.tool(
        name=TOOL,
        description=("Check the opt-in synthetic ledger fixture against fixed bridge-owned rules. "
                     "Read-only business-data diagnostics; no project code or commands are run."),
        annotations=READ_ONLY,
    )
    def check_ledger_data(project: str) -> dict:
        return check(projects, project)

    # The pinned SDK's JSONSchema errors include repr of invalid inputs and
    # unknown key names. Scope the preflight to this new tool before that
    # validation; all preexisting methods and tools use the same old handler.
    tool = mcp._tool_manager.get_tool(TOOL)
    tool.parameters["additionalProperties"] = False
    handlers = mcp._mcp_server.request_handlers
    existing = handlers[CallToolRequest]

    async def handle(req):
        if req.params.name == TOOL:
            args = req.params.arguments
            if (type(args) is not dict or set(args) != {"project"}
                    or type(args["project"]) is not str):
                return ServerResult(CallToolResult(
                    content=[TextContent(type="text", text="Invalid ledger check request.")],
                    isError=True,
                ))
        return await existing(req)

    handlers[CallToolRequest] = handle
