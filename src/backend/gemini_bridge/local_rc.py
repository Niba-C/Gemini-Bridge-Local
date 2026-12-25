"""Owner-only Local launcher for the fixed AWK demo and read-only ledger data check."""
from __future__ import annotations

import argparse
from contextlib import ExitStack, contextmanager
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import uuid

from . import __version__, cli, local_diagnostics, local_edit_personal as personal, local_edit_trial as trial, local_git, local_ledger_data, local_personal_tasks as ptasks
from .files import build_path_guard
from .platform_files import read_project_bytes_safe
from .project_registry import Projects
from .sensitive_files import is_sensitive_relpath
from .settings import state_lock
from .workspace_admin import workspace_root

ROOT = Path(sys.prefix).parent
STATE = ROOT / "state"
ENABLED = STATE / "enabled"
LOCAL_VERSION = "0.8.1"
MARKER = f"gemini-bridge-local/{LOCAL_VERSION}/1\n"
AWK = (
    'NR==1{bad+=($0!="scenario=demo")} NR==2{bad+=($0!="units=minutes")} '
    'NR==3{bad+=($0!="limit=60")} NR==4{w=$0} '
    'END{if(NR!=4||bad){print "6E-R BLOCKED: unexpected fixture";exit 2} '
    'if(w=="warning=75"){print "6E-R RED: warning 75 must be 45, before limit 60";exit 1} '
    'if(w=="warning=45"){print "6E-R GREEN: warning 45 precedes limit 60";exit 0} '
    'print "6E-R BLOCKED: unexpected warning";exit 2}'
)


def private(path, directory=False):
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError("Expected a private owner-only local installation and state.")


def check_install():
    for folder in (ROOT, ROOT / "runtime", STATE):
        private(folder, directory=True)
    private(ROOT / ".local-rc")
    if (Path(sys.prefix) != ROOT / "runtime" or ROOT.resolve() != ROOT
            or (ROOT / ".local-rc").read_text() != MARKER):
        raise ValueError("Unrecognized installation.")
    private(STATE / "projects.json")
    install_mode()
    for name in ("logs", ".runs", "task-history", "bridge.lock", ".recovery.lock",
                 "personal-tasks.json", "personal-tasks.lock",
                 "audit.sqlite3", "audit.sqlite3-shm", "audit.sqlite3-wal", "audit.sqlite3-journal",
                 "logs/stdio.log", "logs/supervisor.log"):
        if os.path.lexists(STATE / name):
            private(STATE / name, directory=name in {"logs", ".runs", "task-history"})


def install_mode():
    return trial.load_mode(ROOT, STATE, LOCAL_VERSION)


def activation_marker(mode):
    if mode["mode"] == personal.MODE_PERSONAL:
        return MARKER + "personal-edit\n"
    if mode["mode"] != trial.TRIAL:
        return MARKER
    reg = mode["registration"]
    if reg is None:
        raise ValueError(trial.UNAVAILABLE)
    return MARKER + "edit-trial:" + reg["generation"] + "\n"


def enabled(mode=None):
    if not os.path.lexists(ENABLED):
        return False
    private(ENABLED)
    if ENABLED.read_text() != activation_marker(install_mode() if mode is None else mode):
        raise ValueError("Invalid activation marker.")
    return True


def recipe(profile):
    if profile is None:
        return {}
    if profile == "schedule":
        argv = ["/usr/bin/awk", AWK, "schedule.txt"]
    else:
        raise ValueError("Unsupported task profile.")
    return {profile: {"argv": argv, "timeout": 8, "worktree_policy": "main_only",
                      "lifecycle": "connection_bound", "artifacts": "outputs/{tag}",
                      "allowed_env": [], "destructive_hint": True, "open_world_hint": False}}


def overlap(a, b):
    # Conservative for case-insensitive Mac volumes.
    a, b = Path(str(a).casefold()), Path(str(b).casefold())
    return a.is_relative_to(b) or b.is_relative_to(a)


def check_project(path, tasks):
    guard, protected = build_path_guard(Path("/"), STATE)
    project = workspace_root(str(path), guard, protected, directory=STATE)
    if (path != project or overlap(project, ROOT) or is_sensitive_relpath(project)[0]
            or overlap(project, Path(sys.executable).resolve())):
        raise ValueError("Select a separate ordinary project directory, not bridge or system files.")
    if not isinstance(tasks, dict):
        raise ValueError("Invalid task list.")
    for name, spec in tasks.items():
        expected = recipe(name)[name]
        if json.dumps(spec, sort_keys=True) != json.dumps(expected, sort_keys=True):
            raise ValueError("Fixed task settings changed. Remove and register the project again.")
        argv = expected["argv"]
        source = project / argv[-1]
        if (not os.access(argv[0], os.X_OK) or source.is_symlink()
                or not source.is_file() or not os.access(source, os.R_OK)):
            raise ValueError("Missing fixed check input or interpreter. Check schedule.txt.")


def verify_inputs(tasks, project):
    if "schedule" in tasks:
        data, _ = read_project_bytes_safe(project, "schedule.txt", max_bytes=65536)
        if len(data) > 65536:
            raise ValueError("Demo input exceeds 64 KiB.")


def _is_ledger_data_registration(value):
    return (type(value) is dict and set(value) == {"kind", "device", "inode"}
            and value["kind"] == local_ledger_data.CHECK_ID
            and type(value["device"]) is int and value["device"] >= 0
            and type(value["inode"]) is int and value["inode"] > 0)


class LocalProjects(Projects):
    """The initial profile binds file tools and fixed checks to registered main directories."""

    def __init__(self):
        super().__init__(STATE / "projects.json", Path("/"), STATE)
        cfg = self.config
        if not isinstance(cfg, dict) or set(cfg) != {"projects", "default"} or not isinstance(cfg["projects"], dict):
            raise ValueError("Invalid project registry.")
        self._install_mode = install_mode()
        if self.personal_edit_opted_in():
            if cfg != {"projects": {}, "default": None}:
                raise ValueError(trial.UNAVAILABLE)
            entries = self._install_mode["personal_projects"]
            mapped = {}
            roots = []
            for name, reg in entries.items():
                checkout = Path(reg["root"])
                if trial.root_identity(checkout, allow_group_write=True) != reg["root_identity"]:
                    raise ValueError(f"Project directory changed: {name}. Re-register it locally.")
                check_project(checkout, {})
                if any(overlap(checkout, other) for other in roots):
                    raise ValueError("Project directories must be separate.")
                roots.append(checkout)
                mapped[name] = {
                    "root": str(checkout),
                    "tasks": {},
                    "instructions": [],
                    "editable": bool(reg["editable"]),
                }
            self.config = {"projects": mapped, "default": self._install_mode["default_project"]}
            return
        if self.edit_trial_opted_in():
            if cfg != {"projects": {}, "default": None}:
                raise ValueError(trial.UNAVAILABLE)
            reg = self._install_mode["registration"]
            if reg is not None:
                checkout = trial.verify_checkout(STATE, reg)
                check_project(checkout, {})
                name = reg["project"]
                self.config = {"projects": {name: {"root": str(checkout), "tasks": {}, "instructions": []}},
                               "default": name}
            return
        if cfg["projects"] and self._install_mode["mode"] != "legacy":
            raise ValueError("Invalid project registry.")
        roots = []
        for name, spec in cfg["projects"].items():
            base_keys = {"root", "tasks", "instructions"}
            if (not cli.NAME.fullmatch(name) or not isinstance(spec, dict)
                    or set(spec) not in (base_keys, base_keys | {local_ledger_data.OPT_IN})
                    or not isinstance(spec["root"], str) or spec["instructions"] != []):
                raise ValueError("Invalid registration.")
            if local_ledger_data.OPT_IN in spec and (
                name != local_ledger_data.PROJECT
                or not _is_ledger_data_registration(spec[local_ledger_data.OPT_IN])
                or spec["tasks"] != {}
            ):
                raise ValueError("Invalid Local data check registration.")
            root = Path(spec["root"])
            check_project(root, spec["tasks"])
            verify_inputs(spec["tasks"], root)
            if any(overlap(root, other) for other in roots):
                raise ValueError("Project directories must be separate.")
            roots.append(root)
        if (roots and cfg["default"] not in cfg["projects"]) or (not roots and cfg["default"] is not None):
            raise ValueError("Invalid default project.")


    def personal_edit_opted_in(self):
        return self._install_mode["mode"] == personal.MODE_PERSONAL

    def edit_trial_opted_in(self):
        return self._install_mode["mode"] == trial.TRIAL

    def expected_inspection_root_id(self, project=None):
        if self.personal_edit_opted_in():
            entries = self._install_mode["personal_projects"]
            target = project if project is not None else self._install_mode["default_project"]
            if target is None or target not in entries:
                raise PermissionError("Project not registered.")
            return tuple(entries[target]["root_identity"])
        if not self.edit_trial_opted_in():
            return None
        reg = self._install_mode["registration"]
        if reg is None:
            raise PermissionError(trial.UNAVAILABLE)
        return tuple(reg["root_identity"])

    def personal_edit_registration(self, project):
        try:
            check_install()
            mode = install_mode()
            if mode["mode"] != personal.MODE_PERSONAL or not enabled(mode):
                raise ValueError("Personal edit mode unavailable.")
            reg = mode["personal_projects"].get(project)
            if reg is None:
                raise ValueError("Project not registered.")
            if trial.root_identity(Path(reg["root"]), allow_group_write=True) != reg["root_identity"]:
                raise ValueError("Project directory changed.")
            return mode, reg
        except (OSError, RuntimeError, TypeError, ValueError):
            raise PermissionError("Personal edit registration unavailable.") from None

    def personal_edit_binding(self, project):
        mode, reg = self.personal_edit_registration(project)
        return {
            "installation": mode["installation"],
            "version": LOCAL_VERSION,
            "state_identity": list(mode["state_identity"]),
            "registration": reg,
            "proof_key_v2": mode["proof_key_v2"],
        }

    def edit_trial_registration(self):
        try:
            check_install()
            mode = install_mode()
            reg = mode["registration"]
            if mode != self._install_mode or reg is None or not enabled(mode):
                raise ValueError(trial.UNAVAILABLE)
            # Ordinary registry must stay empty for a dedicated trial.
            with self.snapshot(refresh_from_disk=True):
                if self.config != {"projects": {}, "default": None}:
                    raise ValueError(trial.UNAVAILABLE)
            trial.verify_checkout(STATE, reg)
            return reg
        except (OSError, RuntimeError, TypeError, ValueError):
            raise PermissionError(trial.UNAVAILABLE) from None

    def edit_trial_binding(self):
        reg = self.edit_trial_registration()
        return {"installation": self._install_mode["installation"], "version": LOCAL_VERSION,
                "state_identity": list(self._install_mode["state_identity"]), "registration": reg,
                "proof_key_v2": self._install_mode["proof_key_v2"]}

    def checkouts(self, main):
        return {}  # No implicit access to Git-linked checkouts.

    def select(self, project=None, worktree=None, **kwargs):
        if self.personal_edit_opted_in():
            if worktree is not None:
                raise PermissionError("Worktrees are not supported in personal edit mode.")
            target = project if project is not None else self._install_mode["default_project"]
            if target is None or target not in self._install_mode["personal_projects"]:
                raise PermissionError("Project not registered.")
            _, reg = self.personal_edit_registration(target)
            return target, self.config["projects"][target], Path(reg["root"])
        if self.edit_trial_opted_in():
            reg = self.edit_trial_registration()
            if (project is not None and project != reg["project"]) or worktree is not None:
                raise PermissionError(trial.UNAVAILABLE)
            name = reg["project"]
            return name, self.config["projects"][name], Path(reg["root"])
        name, spec, path = super().select(project, worktree, **kwargs)
        if path != Path(spec["root"]):
            raise PermissionError("Project directory changed. Re-register it locally.")
        verify_inputs(spec["tasks"], path)
        return name, spec, path

    def ledger_data_opted_in(self):
        spec = self.config["projects"].get(local_ledger_data.PROJECT, {})
        return _is_ledger_data_registration(spec.get(local_ledger_data.OPT_IN))

    def allow_edit(self, name, path, *, create=False):
        if name == local_ledger_data.PROJECT and self.ledger_data_opted_in():
            if create or path not in local_ledger_data.EDITABLE_FILES:
                raise PermissionError("The ledger demo allows patches to categories.json and transactions.json only.")
            registration = self.ledger_data_checkout()
            if registration is None:
                raise PermissionError("Ledger demo authorization changed.")
            checkout, (dev, ino) = registration
            info = checkout.stat(follow_symlinks=False)
            if (info.st_dev, info.st_ino) != (dev, ino) or not stat.S_ISDIR(info.st_mode):
                raise PermissionError("Re-register the moved ledger demo locally.")

    def ledger_data_checkout(self):
        # Legitimate owner edits cannot race serve()'s installation lock.
        # Also fail closed on unexpected on-disk registration changes.
        if not self.ledger_data_opted_in():
            return None
        check_install()
        if not enabled():
            return None
        expected = self.config["projects"][local_ledger_data.PROJECT]
        with self.snapshot(refresh_from_disk=True):
            if self.config["projects"].get(local_ledger_data.PROJECT) != expected:
                return None
            _, _, checkout = self.select(local_ledger_data.PROJECT)
            rule = expected[local_ledger_data.OPT_IN]
            return checkout, (rule["device"], rule["inode"])

    search_git = staticmethod(local_git.search_files)

    def describe(self, project=None, worktree=None):
        # Only registered main directories, without linked worktrees or instruction files.
        try:
            name, spec, path = self.select(project, worktree)
            head, branch, changes = (None, None, []) if self.edit_trial_opted_in() else local_git.summary(path)
        except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
            raise ValueError("Workspace unavailable. Check project registration and Git locally.") from None
        if self.personal_edit_opted_in():
            projs = self.config["projects"]
            editable = [k for k, v in projs.items() if v.get("editable")]
            read_only = [k for k, v in projs.items() if not v.get("editable")]
            reg = self._install_mode["personal_projects"][name]
            task_map = ptasks.load_project_tasks(STATE, self._install_mode["installation"], name, reg["generation"])
            task_summary = {
                tid: {
                    "tier": item["tier"],
                    "title": item["title"],
                    "enabled": item["enabled"],
                    "timeout_seconds": item["timeout_seconds"],
                    "target_path_mode": item["target_path_mode"],
                }
                for tid, item in sorted(task_map.items())
            }
            return {
                "project": name,
                "editable": bool(spec.get("editable")),
                "registered_projects": list(projs),
                "editable_projects": editable,
                "read_only_projects": read_only,
                "checkout": ".",
                "default_checkout": ".",
                "branch": branch,
                "head": head,
                "changes": changes[:80],
                "change_count": len(changes),
                "worktrees": [],
                "worktree_count": 0,
                "instructions": [],
                "tasks": task_summary,
                "path_rule": (
                    "Personal edit + allowlisted tasks mode. Use relative paths. Use list_project_tasks / "
                    "run_project_check / run_project_task for registered commands. For edits, call "
                    "prepare_project_changes first, then apply_project_change one step at a time with exact apply_args."
                ),
            }
        return {"project": name, "registered_projects": list(self.config["projects"]),
                "checkout": ".", "default_checkout": ".", "branch": branch, "head": head,
                "changes": changes[:80], "change_count": len(changes),
                "worktrees": [], "worktree_count": 0, "instructions": [],
                "tasks": {k: {"timeout_seconds": v["timeout"]} for k, v in spec["tasks"].items()},
                "path_rule": ("Offline Forge only. Use relative paths and submit only the next reviewed step."
                              if self.edit_trial_opted_in() and self._install_mode["registration"]
                              and trial.is_d_fixture(self._install_mode["registration"]) else
                              "Use the registered project and relative paths. A2 prepares drafts; apply is disabled."
                              if self.edit_trial_opted_in() else
                              "Use an explicit registered project and relative paths. Omit worktree.")}


def add(args):
    projects = LocalProjects()
    if (not cli.NAME.fullmatch(args.name) or not args.name[0].isalnum()
            or args.name in projects.config["projects"]):
        raise ValueError("Choose a new ASCII project ID starting with a letter or digit.")
    original_path = args.path.expanduser().absolute()
    args.path = original_path.resolve(strict=True)
    is_personal_add = args.profile in (personal.MODE_PERSONAL, "personal_read_only")
    if is_personal_add or (projects.personal_edit_opted_in() and args.profile is None):
        if original_path != args.path:
            raise ValueError("Pass the real (non-symlink) path to the project directory.")
        check_project(args.path, {})
        updated_mode = personal.register_project(
            STATE, projects._install_mode, args.name, args.path,
            editable=(args.profile == personal.MODE_PERSONAL),
            make_default=bool(args.default),
        )
        print(args.name)
        if getattr(args, "scan_tasks", False):
            reg = updated_mode["personal_projects"][args.name]
            res = ptasks.apply_scanned_tasks(
                STATE, updated_mode["installation"], args.name, reg["generation"],
                Path(reg["root"]), editable=bool(reg["editable"]),
            )
            added_enabled = res.get("added_enabled", res["added"])
            added_disabled = res.get("added_disabled", [])
            if added_enabled or added_disabled:
                if added_enabled:
                    print(f"已自动推荐并启用 {len(added_enabled)} 条预设命令: {', '.join(added_enabled)}")
                if added_disabled:
                    print(f"已登记 {len(added_disabled)} 条默认关闭的外部/压测命令（需确认后手动开启）: {', '.join(added_disabled)}")
            else:
                print("自动体检未发现可直接启用的安全预设命令，可稍后用 bridge task add 按需登记。")
        return
    if projects.personal_edit_opted_in():
        raise ValueError("Cannot mix demo or edit-trial profiles into a personal-edit installation.")
    if args.profile in (trial.TRIAL, trial.B1_PROFILE, trial.B2_PROFILE, trial.C1_PROFILE, trial.D_PROFILE):
        if (projects.config["projects"] or os.path.lexists(ENABLED)
                or original_path != args.path):
            raise ValueError(trial.UNAVAILABLE)
        check_project(args.path, {})
        trial.register(STATE, projects._install_mode, args.name, args.path,
                       b1_offline=args.profile==trial.B1_PROFILE,b2_offline=args.profile==trial.B2_PROFILE,c1_offline=args.profile==trial.C1_PROFILE,d_offline=args.profile==trial.D_PROFILE)
        print(args.name)
        return
    if projects.edit_trial_opted_in():
        raise ValueError(trial.UNAVAILABLE)
    ledger_data = args.profile == local_ledger_data.CHECK_ID
    if ledger_data and args.name != local_ledger_data.PROJECT:
        raise ValueError("Use the fixed ledgerdata030 ID for the ledger-data demo.")
    tasks = recipe(None if ledger_data else args.profile)
    check_project(args.path, tasks)
    data_registration = (local_ledger_data.verify_registration(args.path, projects.protected)
                         if ledger_data else None)
    if any(overlap(args.path, Path(existing["root"])) for existing in projects.config["projects"].values()):
        raise ValueError("Registered projects must be separate. Remove the old registration first.")
    verify_inputs(tasks, args.path)
    # Once used for ordinary projects this prefix can never become a trial.
    trial.pin_legacy(STATE, projects._install_mode)
    # Reuse existing validation, revocation semantics and atomic registry writer.
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=STATE) as tmp:
        json.dump(tasks, tmp)
        tmp.flush()
        args.tasks_file = Path(tmp.name)
        args.replace = False
        print(cli.edit_projects(STATE, args, local_data_check=data_registration))


def doctor():
    # No configuration writes, service construction, recovery, tool invocations or DB opens.
    from importlib.metadata import version
    from . import stdio_service  # noqa: F401

    local = LocalProjects()
    projects = local.config["projects"]
    active = enabled()
    for f in ("bridge", "gemini"):
        private(ROOT / f)
        if not os.access(ROOT / f, os.X_OK):
            raise ValueError("Launcher not executable.")
    suffix = ("personal-edit" if local.personal_edit_opted_in()
              else "edit-trial" if local.edit_trial_opted_in() else "awk")
    profile = f"local-v{LOCAL_VERSION}-{suffix}"
    total_tasks = sum(len(p["tasks"]) for p in projects.values())
    if local.personal_edit_opted_in():
        mode = local._install_mode
        total_tasks = sum(
            len(ptasks.load_project_tasks(STATE, mode["installation"], name, reg["generation"]))
            for name, reg in mode["personal_projects"].items()
        )
    info = {"profile": profile, "local_version": LOCAL_VERSION,
            "backend": __version__, "mcp": version("mcp"),
            "enabled": active, "projects": len(projects),
            "tasks": total_tasks,
            "ready": bool(active and projects), "lifecycle": "connection_bound"}
    if local.personal_edit_opted_in():
        info["editable_projects"] = [k for k, v in projects.items() if v.get("editable")]
        info["read_only_projects"] = [k for k, v in projects.items() if not v.get("editable")]
    print(json.dumps(info))
    return 0 if active and projects else 1


@contextmanager
def _b2_session(*, exclusive):
    mode=install_mode()
    reg=mode["registration"]
    if mode["mode"]!=trial.TRIAL or reg is None or not (trial.is_b2_fixture(reg) or trial.is_d_fixture(reg)):
        raise ValueError(trial.UNAVAILABLE)
    with trial.b2_session_lock(STATE,reg,exclusive=exclusive) as verify:
        if install_mode()!=mode:
            raise ValueError(trial.UNAVAILABLE)
        yield mode,verify


@contextmanager
def _b2_existing_install_lock(*, exclusive):
    import fcntl

    # The normal installer/registration already made this lock. H readback
    # must not create or repair a missing state file.
    path=STATE/"bridge.lock"
    fd=os.open(path,os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        identity=trial._mutex_identity(fd,path)
        fcntl.flock(fd,(fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH)|fcntl.LOCK_NB)
        if trial._mutex_identity(fd,path)!=identity:
            raise ValueError(trial.UNAVAILABLE)
        yield
        if trial._mutex_identity(fd,path)!=identity:
            raise ValueError(trial.UNAVAILABLE)
    finally:
        os.close(fd)


@contextmanager
def _service_lock(b2_offline):
    import fcntl

    if b2_offline:
        with _b2_session(exclusive=False), _b2_existing_install_lock(exclusive=False):
            yield
    else:
        with (STATE/"bridge.lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_SH|fcntl.LOCK_NB)
            yield


@contextmanager
def _personal_sessions(projects):
    with ExitStack() as stack:
        if projects.personal_edit_opted_in():
            for reg in projects._install_mode["personal_projects"].values():
                if reg.get("editable"):
                    stack.enter_context(personal.project_session_lock(STATE, reg, exclusive=False))
        yield


def serve(*, b1_offline=False,b2_offline=False,c1_offline=False,d_offline=False):
    from .stdio_service import run_stdio_server

    # No interactive shell environment or project cwd in the supervisor's import path.
    for key in tuple(os.environ):
        if key.startswith(("PYTHON", "GEMINI_")):
            del os.environ[key]
    os.environ.update(PYTHONSAFEPATH="1", PYTHONNOUSERSITE="1", PYTHONDONTWRITEBYTECODE="1",
                      PATH="/usr/bin:/bin:/usr/sbin:/sbin")
    os.chdir(ROOT)
    with _service_lock(b2_offline or d_offline):
        check_install()
        if not enabled():
            raise ValueError("Connector disabled.")
        projects = LocalProjects()
        if not projects.config["projects"]:
            raise ValueError("Register a trusted project first.")
        if projects.personal_edit_opted_in():
            if any((b1_offline, b2_offline, c1_offline, d_offline)):
                raise ValueError(trial.UNAVAILABLE)
            with _personal_sessions(projects):
                signal.signal(signal.SIGTERM, cli.terminate)
                run_stdio_server(STATE, local_projects=projects)
            return
        if b1_offline:
            from .local_edit_b1 import require_fixture
            require_fixture(projects)
        mode=projects._install_mode
        installed_b2=mode["mode"]==trial.TRIAL and mode["registration"] is not None and trial.is_b2_fixture(mode["registration"])
        installed_c1=mode["mode"]==trial.TRIAL and mode["registration"] is not None and trial.is_c1_fixture(mode["registration"])
        installed_d=mode["mode"]==trial.TRIAL and mode["registration"] is not None and trial.is_d_fixture(mode["registration"])
        if (b2_offline!=installed_b2 or c1_offline!=installed_c1 or d_offline!=installed_d
                or sum((b1_offline,b2_offline,c1_offline,d_offline))>1):
            raise ValueError(trial.UNAVAILABLE)
        if b2_offline:
            from .local_edit_b2 import require_fixture
            require_fixture(projects)
        if c1_offline:
            from .local_edit_c1 import require_fixture
            require_fixture(projects)
        if d_offline:
            from .local_edit_d import require_fixture
            require_fixture(projects)
        signal.signal(signal.SIGTERM, cli.terminate)
        run_stdio_server(STATE, local_projects=projects, b1_offline=b1_offline,b2_offline=b2_offline,c1_offline=c1_offline,d_offline=d_offline)


def _owner_history(args):
    mode = install_mode()
    if mode["mode"] == personal.MODE_PERSONAL:
        try:
            with state_lock(STATE):
                check_install()
                mode = install_mode()
                if mode["mode"] != personal.MODE_PERSONAL:
                    raise ValueError(trial.UNAVAILABLE)
                projects = LocalProjects()
                editable = [k for k, v in mode["personal_projects"].items() if v.get("editable")]
                target = getattr(args, "project", None)
                if target is None:
                    default_p = mode.get("default_project")
                    if default_p in editable:
                        target = default_p
                    elif len(editable) == 1:
                        target = editable[0]
                    else:
                        raise ValueError("Specify --project when multiple editable projects exist.")
                op = args.history_action if args.command == "changes" else "preview"
                result = personal.run_owner_history(
                    projects, STATE, target, op, getattr(args, "plan_id", None), getattr(args, "index", None),
                    force=bool(getattr(args, "force", False)),
                )
        except BlockingIOError:
            result = {"status": "busy", "reason": "session_busy"}
        except (OSError, RuntimeError, TypeError, ValueError, KeyError):
            result = {"status": "rejected", "reason": "registration_unavailable"}
        print(json.dumps(result, ensure_ascii=True))
        return 0 if result["status"] in {"ok", "closed", "preview"} else 1

    if args.command == "changes" and args.history_action == "prune":
        print(json.dumps({"status": "rejected", "reason": "invalid_action"}, ensure_ascii=True))
        return 1

    from . import local_edit_b2_history as history
    result=None
    try:
        with _b2_session(exclusive=True) as (mode,verify):
            with _b2_existing_install_lock(exclusive=True):
                check_install()
                projects=LocalProjects()
                op=args.history_action if args.command=="changes" else "preview"
                if trial.is_d_fixture(mode["registration"]):
                    from . import local_edit_d as engine
                else:
                    from . import local_edit_b2 as engine
                result=history.run(projects,STATE,mode,verify,op,getattr(args,"plan_id",None),
                                   getattr(args,"index",None),engine=engine)
    except trial.B2SessionBusy:
        result={"status":"busy","reason":"session_busy"}
    except (OSError,RuntimeError,TypeError,ValueError,KeyError):
        if result is not None and args.command=="changes" and args.history_action=="close":
            result={"status":"unknown","reason":"sequence_unavailable","next_index":None}
        else:
            result={"status":"rejected","reason":"registration_unavailable"}
    print(json.dumps(result,ensure_ascii=True))
    return 0 if result["status"] in {"ok","closed","preview"} else 1


def _resolve_personal_project(mode, project):
    entries = mode.get("personal_projects") or {}
    target = project if project is not None else mode.get("default_project")
    if target is None or target not in entries:
        raise ValueError(f"未找到已登记项目 '{project or ''}'。请先用 bridge projects 查看。")
    return target, entries[target]


def _owner_task(argv):
    import shlex
    # Support global --json placement before subcommand (e.g. `bridge task --json list`)
    global_json = False
    if "--" in argv:
        split_at = argv.index("--")
        head, raw_cmd = argv[:split_at], argv[split_at + 1:]
    else:
        head, raw_cmd = list(argv), None
    if "--json" in head:
        global_json = True
        head = [a for a in head if a != "--json"]

    parser = argparse.ArgumentParser(prog="bridge task", description="管理白名单预设命令（支持在 Gemini 连接期间热更新）")
    sub = parser.add_subparsers(dest="task_action", required=True)

    p_scan = sub.add_parser("scan", help="只读扫描项目并推荐安全预设命令")
    p_scan.add_argument("project")
    p_scan.add_argument("--apply", action="store_true", help="直接启用所有推荐命令")
    p_scan.add_argument("--checks-only", action="store_true", help="仅启用只读检查类（check）命令")
    p_scan.add_argument("--replace", action="store_true", help="覆盖同名已有命令")
    p_scan.add_argument("--json", action="store_true", dest="as_json")

    p_list = sub.add_parser("list", help="查看已登记的白名单命令")
    p_list.add_argument("project_pos", nargs="?", default=None, metavar="project")
    p_list.add_argument("--project", default=None)
    p_list.add_argument("--json", action="store_true", dest="as_json")

    p_add = sub.add_parser("add", help="登记一条白名单命令（经内置安全保镖分级校验）")
    p_add.add_argument("project")
    p_add.add_argument("task_id")
    p_add.add_argument("--tier", choices=("auto", "check", "task"), default="auto")
    p_add.add_argument("--title", default=None)
    p_add.add_argument("--desc", default=None)
    p_add.add_argument("--allow-target", choices=("none", "file", "path"), default="none")
    p_add.add_argument("--timeout", type=int, default=ptasks.DEFAULT_TIMEOUT_SECONDS)
    p_add.add_argument("--cwd", default=".")
    p_add.add_argument("--yes", action="store_true", help="确认登记中风险（task 档）命令")
    p_add.add_argument("--replace", action="store_true")
    p_add.add_argument("--json", action="store_true", dest="as_json")

    for name, help_text in (
        ("remove", "删除一条已登记命令"),
        ("enable", "启用一条命令"),
        ("disable", "禁用一条命令"),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("project")
        p.add_argument("task_id")
        p.add_argument("--json", action="store_true", dest="as_json")

    # Friendly Chinese hint if user forgot `--` in `bridge task add demo test pytest -q`
    if head and head[0] == "add" and raw_cmd is None:
        known_add_flags = {"--tier", "--title", "--desc", "--allow-target", "--timeout", "--cwd", "--yes", "--replace", "--json", "-h", "--help"}
        pos_count = 0
        idx = 1
        while idx < len(head):
            tok = head[idx]
            if tok in ("--tier", "--title", "--desc", "--allow-target", "--timeout", "--cwd"):
                idx += 2
                continue
            if tok in known_add_flags:
                idx += 1
                continue
            pos_count += 1
            idx += 1
        if pos_count > 2:
            msg = "请在命令前加上 '--' 分隔符，例如：bridge task add demo test -- pytest -q"
            print(json.dumps({"status": "rejected", "reason": "missing_separator", "zh_message": msg}, ensure_ascii=False) if global_json else msg,
                  file=sys.stdout if global_json else sys.stderr)
            return 1

    args = parser.parse_args(head)
    as_json = bool(global_json or getattr(args, "as_json", False))

    try:
        check_install()
        mode = install_mode()
        if mode["mode"] != personal.MODE_PERSONAL:
            msg = "bridge task 仅在个人编辑模式（Personal Edit Mode）下可用。"
            print(json.dumps({"status": "rejected", "zh_message": msg}, ensure_ascii=False) if as_json else msg,
                  file=sys.stdout if as_json else sys.stderr)
            return 1
        installation = mode["installation"]

        if args.task_action == "list":
            proj_filter = args.project or args.project_pos
            targets = [proj_filter] if proj_filter else list(mode["personal_projects"])
            out = {}
            for name in targets:
                tname, reg = _resolve_personal_project(mode, name)
                out[tname] = list(ptasks.load_project_tasks(STATE, installation, tname, reg["generation"]).values())
            if as_json:
                print(json.dumps({"status": "ok", "projects": out}, ensure_ascii=False, indent=2))
            else:
                for tname, items in out.items():
                    print(f"项目 {tname}（共 {len(items)} 条命令）：")
                    if not items:
                        print(f"  （暂无）可运行：bridge task scan {tname}")
                    for item in items:
                        state_tag = "启用" if item["enabled"] else "禁用"
                        print(f"  - [{item['tier']}|{state_tag}] {item['id']}: {item['title']}  ->  {shlex.join(item['argv'])}")
            return 0

        tname, reg = _resolve_personal_project(mode, args.project)
        root = Path(reg["root"])
        if trial.root_identity(root, allow_group_write=True) != reg["root_identity"]:
            raise ValueError("项目目录已发生变化，请重新登记项目。")
        editable = bool(reg.get("editable"))
        gen = reg["generation"]

        if args.task_action == "scan":
            if args.apply:
                res = ptasks.apply_scanned_tasks(
                    STATE, installation, tname, gen, root,
                    editable=editable, checks_only=args.checks_only, replace=args.replace,
                )
                if as_json:
                    print(json.dumps(res, ensure_ascii=False, indent=2))
                else:
                    stacks = ", ".join(res["detected_stacks"]) or "未识别特定语言"
                    print(f"项目 {tname}（技术栈：{stacks}）：")
                    added_enabled = res.get("added_enabled", res["added"])
                    added_disabled = res.get("added_disabled", [])
                    if added_enabled:
                        print(f"  ✅ 已启用 {len(added_enabled)} 条命令: {', '.join(added_enabled)}")
                    if added_disabled:
                        print(f"  ⏸ 已登记但默认关闭 {len(added_disabled)} 条外部/压测命令: {', '.join(added_disabled)}")
                    if res["skipped_existing"]:
                        print(f"  ⏭ 保留已有命令: {', '.join(res['skipped_existing'])}")
                    if res["skipped_unsafe"]:
                        print(f"  🛡 自动跳过 {len(res['skipped_unsafe'])} 条不安全/常驻命令。")
                    if not res["added"] and not res["skipped_existing"]:
                        print("  未发现可直接启用的安全预设命令。")
                return 0

            scan = ptasks.scan_project_tasks(root, editable=editable)
            if args.checks_only:
                scan = {
                    **scan,
                    "recommended": [item for item in scan["recommended"] if item["tier"] == "check"],
                }
            if as_json:
                print(json.dumps({"status": "ok", "project": tname, **scan}, ensure_ascii=False, indent=2))
                return 0
            stacks = ", ".join(scan["detected_stacks"]) or "未识别特定语言"
            print(f"项目 {tname} 自动体检结果（技术栈：{stacks}）：")
            if not scan["recommended"]:
                print("  未发现可直接推荐的预设命令，可按需用 bridge task add 登记。")
                return 0
            for item in scan["recommended"]:
                default_note = " [默认关闭]" if not item.get("default_enabled", True) else ""
                print(f"  - [{item['tier']}|{item['risk_level']}]{default_note} {item['id']}: {item['title']}")
                print(f"      命令: {item['command_summary']}")
                print(f"      说明: {item['description']}")
            for item in scan["skipped"]:
                print(f"  ⚠ 已跳过 {item['id']} ({item['command']}): {item['reason']}")
            if sys.stdin.isatty():
                answer = input("是否全部应用以上推荐命令（外部/压测脚本将默认保持关闭）？[Y/n]: ").strip().lower()
                if answer in ("", "y", "yes"):
                    res = ptasks.apply_scanned_tasks(
                        STATE, installation, tname, gen, root,
                        editable=editable, checks_only=args.checks_only, replace=args.replace,
                    )
                    added_enabled = res.get("added_enabled", res["added"])
                    added_disabled = res.get("added_disabled", [])
                    print(f"✅ 已启用: {', '.join(added_enabled) or '（无新增）'}")
                    if added_disabled:
                        print(f"⏸ 已登记（默认关闭）: {', '.join(added_disabled)}")
            else:
                print(f"\n提示：加 --apply 一键应用，例如：bridge task scan {tname} --apply")
            return 0

        if args.task_action == "add":
            if not raw_cmd:
                msg = "请在 '--' 后面填写要登记的命令，例如：bridge task add demo test -- pytest -q"
                print(json.dumps({"status": "rejected", "reason": "missing_command", "zh_message": msg}, ensure_ascii=False) if as_json else msg,
                      file=sys.stdout if as_json else sys.stderr)
                return 1
            assume_yes = bool(args.yes)
            res = ptasks.register_task(
                STATE, installation, tname, gen, root,
                task_id=args.task_id,
                argv=raw_cmd,
                requested_tier=args.tier,
                title=args.title,
                description=args.desc,
                allow_target=args.allow_target,
                timeout_seconds=args.timeout,
                cwd_rel=args.cwd,
                editable=editable,
                replace=args.replace,
                assume_yes=assume_yes,
            )
            if res["status"] == "confirmation_required" and not as_json and sys.stdin.isatty():
                print(f"🟡 {res['zh_message']}")
                ans = input("确认登记该命令？[y/N]: ").strip().lower()
                if ans in ("y", "yes"):
                    res = ptasks.register_task(
                        STATE, installation, tname, gen, root,
                        task_id=args.task_id,
                        argv=raw_cmd,
                        requested_tier=args.tier,
                        title=args.title,
                        description=args.desc,
                        allow_target=args.allow_target,
                        timeout_seconds=args.timeout,
                        cwd_rel=args.cwd,
                        editable=editable,
                        replace=args.replace,
                        assume_yes=True,
                    )
            if as_json:
                print(json.dumps(res, ensure_ascii=False, indent=2))
            else:
                icon = "✅" if res["status"] == "ok" else ("🔴" if res["status"] == "blocked" else "🟡")
                print(f"{icon} {res.get('zh_message', res['status'])}")
            return 0 if res["status"] == "ok" else 1

        if args.task_action == "remove":
            res = ptasks.remove_task(STATE, installation, tname, gen, args.task_id)
        elif args.task_action == "enable":
            res = ptasks.set_task_enabled(STATE, installation, tname, gen, args.task_id, True)
        else:
            res = ptasks.set_task_enabled(STATE, installation, tname, gen, args.task_id, False)

        if as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            icon = "✅" if res["status"] == "ok" else "⚠"
            print(f"{icon} {res.get('zh_message', res['status'])}")
        return 0 if res["status"] == "ok" else 1
    except (OSError, ValueError, TypeError, KeyError, json.JSONDecodeError) as exc:
        msg = str(exc) or "任务操作失败，请检查项目登记与权限。"
        print(json.dumps({"status": "error", "zh_message": msg}, ensure_ascii=False) if as_json else f"错误：{msg}",
              file=sys.stdout if as_json else sys.stderr)
        return 1


def _owner_diagnose(args):
    local = LocalProjects()
    cfg = local.config
    project = args.project or cfg.get("default")
    if not project or project not in cfg["projects"]:
        print("请指定一个已登记的项目名，例如：bridge diagnose myproj", file=sys.stderr)
        return 1
    try:
        result = local_diagnostics.diagnose(
            local,
            project,
            paths=args.paths or None,
            categories=args.categories or None,
            max_findings=args.max_findings,
        )
    except local_diagnostics.Boundary as exc:
        code = str(exc) or "workspace_unavailable"
        if args.json:
            print(json.dumps({"ok": False, "error": code}, ensure_ascii=False))
        else:
            print(f"诊断无法完成：{code}（请确认连接器已启用且项目目录可访问）", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        s = result["summary"]
        b = result["verification_boundary"]
        print(f"项目 {result['project']} 静态诊断完成（已检查 {result['files_checked']} 个文件）")
        print(f"状态：{b['static_check_status']} | 错误：{s['errors']} | 警告：{s['warnings']} | 提示：{s['info']}")
        print("边界说明：静态诊断不代表程序已运行或功能测试已通过；如需运行测试，请使用 run_project_check。")
        for f in result["findings"]:
            loc = f":{f['line']}" if f.get("line") else ""
            detail = f" - {f['detail']}" if f.get("detail") else ""
            print(f"  [{f['severity'].upper()}] {f['path']}{loc} ({f['category']}/{f['code']}){detail}")
        if result["findings_truncated"]:
            print(f"  ...（共 {s['total']} 条，已截断；可用 --max-findings 或 --json 查看更多）")
        if result["test_reports"]:
            print("已有测试报告：")
            for rep in result["test_reports"]:
                print(f"  {rep['path']} ({rep['format']}): 总计 {rep['total']}，通过 {rep['passed']}，失败 {rep['failed']}，错误 {rep['errors']}")
    return 1 if result["summary"]["errors"] > 0 else 0


def _owner_project(args):
    as_json = bool(getattr(args, "json", False))
    try:
        with state_lock(STATE):
            check_install()
            mode = install_mode()
            if mode["mode"] != personal.MODE_PERSONAL:
                msg = "bridge project 仅在个人编辑模式（Personal Edit Mode）下可用。"
                print(json.dumps({"status": "rejected", "zh_message": msg}, ensure_ascii=False) if as_json else msg,
                      file=sys.stdout if as_json else sys.stderr)
                return 1
            if args.project_action == "default":
                res = personal.set_default_project(STATE, mode, args.name)
                if as_json:
                    print(json.dumps(res, ensure_ascii=False))
                else:
                    print(f"✅ 默认项目已设为：{args.name}")
                return 0
            editable = bool(args.editable)
            res = personal.set_project_editable(STATE, mode, args.name, editable=editable)
            if as_json:
                print(json.dumps(res, ensure_ascii=False))
            else:
                label = "允许编辑" if editable else "只读"
                extra = f"（已自动停用 {len(res['disabled_tasks'])} 条 task 档命令）" if res.get("disabled_tasks") else ""
                print(f"✅ 项目 {args.name} 已切换为：{label}{extra}")
            return 0
    except (BlockingIOError, personal.PersonalSessionBusy):
        msg = "该项目当前正在被 Gemini Mac 会话占用，请先断开连接或等待操作完成后再切换。"
        print(json.dumps({"status": "busy", "reason": "session_busy", "zh_message": msg}, ensure_ascii=False) if as_json else msg,
              file=sys.stdout if as_json else sys.stderr)
        return 1
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        if "instance lock" in str(exc):
            msg = "该项目当前正在被 Gemini Mac 会话占用，请先断开连接或等待操作完成后再切换。"
            print(json.dumps({"status": "busy", "reason": "session_busy", "zh_message": msg}, ensure_ascii=False) if as_json else msg,
                  file=sys.stdout if as_json else sys.stderr)
            return 1
        msg = str(exc) or "项目设置修改失败。"
        print(json.dumps({"status": "rejected", "zh_message": msg}, ensure_ascii=False) if as_json else f"错误：{msg}",
              file=sys.stdout if as_json else sys.stderr)
        return 1


def _owner_toolchain(args):
    from .audit import format_safe_error

    as_json = bool(getattr(args, "json", False))
    target_name = getattr(args, "project", None)
    try:
        check_install()
        local = LocalProjects()
        if target_name is not None and not local.personal_edit_opted_in():
            msg = "bridge toolchain <project> 仅在个人编辑模式下可用。"
            print(json.dumps({"status": "rejected", "zh_message": msg}, ensure_ascii=False) if as_json else msg,
                  file=sys.stdout if as_json else sys.stderr)
            return 1
        if local.personal_edit_opted_in():
            mode = local._install_mode
            chosen = target_name if target_name is not None else mode.get("default_project")
            if chosen is not None:
                if chosen not in mode["personal_projects"]:
                    msg = f"未找到已登记项目：{chosen}"
                    print(json.dumps({"status": "rejected", "reason": "project_not_registered", "zh_message": msg}, ensure_ascii=False) if as_json else msg,
                          file=sys.stdout if as_json else sys.stderr)
                    return 1
                reg = mode["personal_projects"][chosen]
                tasks_map = ptasks.load_project_tasks(STATE, mode["installation"], chosen, reg["generation"])
                reg_tasks = [
                    {
                        "id": tid,
                        "tier": entry["tier"],
                        "enabled": entry["enabled"],
                        "target_path_mode": entry["target_path_mode"],
                        "command_summary": ptasks._redact_command_summary(entry["argv"], Path(reg["root"]), STATE),
                    }
                    for tid, entry in sorted(tasks_map.items())
                ]
                result = ptasks.probe_host_toolchain(
                    Path(reg["root"]),
                    state=STATE,
                    project_name=chosen,
                    editable=bool(reg.get("editable")),
                    registered_tasks=reg_tasks,
                )
            else:
                result = ptasks.probe_host_toolchain(None, state=STATE)
        else:
            result = ptasks.probe_host_toolchain(None, state=STATE)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        msg = format_safe_error(exc, redact_path=True) or "无法探测本机工具链。"
        print(json.dumps({"status": "error", "zh_message": msg}, ensure_ascii=False) if as_json else msg,
              file=sys.stdout if as_json else sys.stderr)
        return 1

    if as_json:
        print(json.dumps(result, ensure_ascii=False))
    else:
        print(f"已探测到 {len(result['runtimes'])} 个本机工具：")
        for rt in result["runtimes"]:
            ver = f" ({rt['version']})" if rt.get("version") else ""
            print(f"  - {rt['name']}{ver} [{rt['source']}] -> {rt['path']}")
        if result.get("package_manager"):
            pm = result["package_manager"]
            print(f"包管理器：{pm['detected'] or '无'}；锁文件：{', '.join(pm['lockfiles']) or '无'}")
    return 0


def _owner_logs(args):
    import re as _re
    from .audit import redact_paths, redact_secrets
    from .local_runtime import macos_real_home

    _ANSI_RE = _re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
    _BIDI_RE = _re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
    tail = max(1, min(int(args.tail), 300))
    lines: list[str] = []
    max_read = 512 * 1024
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    raw: bytes | None = None
    truncated = False
    try:
        sfd = os.open(STATE, dir_flags)
        try:
            if not os.path.lexists(STATE / "logs"):
                raw = b""
            else:
                lfd = os.open("logs", dir_flags, dir_fd=sfd)
                try:
                    l_info = os.fstat(lfd)
                    if not stat.S_ISDIR(l_info.st_mode) or l_info.st_uid != os.getuid() or (l_info.st_mode & 0o077):
                        raise ValueError("Invalid log dir.")
                    try:
                        fd = os.open("stdio.log", file_flags, dir_fd=lfd)
                    except FileNotFoundError:
                        raw = b""
                    else:
                        try:
                            info = os.fstat(fd)
                            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                                    or info.st_nlink != 1 or (info.st_mode & 0o077)):
                                raise ValueError("Invalid log file.")
                            if info.st_size > max_read:
                                truncated = True
                                os.lseek(fd, info.st_size - max_read, os.SEEK_SET)
                            with os.fdopen(fd, "rb", closefd=False) as stream:
                                raw = stream.read(max_read)
                        finally:
                            os.close(fd)
                finally:
                    os.close(lfd)
        finally:
            os.close(sfd)
        if raw:
            if truncated:
                # Drop potential partial leading UTF-8 bytes
                while raw and (raw[0] & 0xC0) == 0x80:
                    raw = raw[1:]
            text = raw.decode("utf-8", errors="replace")
            if truncated and "\n" in text:
                text = text.split("\n", 1)[1]
            real_home = str(macos_real_home() or Path.home())
            env_home = str(Path.home())
            known = tuple(dict.fromkeys((real_home, env_home, str(ROOT))))
            for ln in text.splitlines()[-tail:]:
                cleaned = _ANSI_RE.sub("", ln)
                cleaned = _BIDI_RE.sub("", cleaned)
                cleaned = redact_paths(cleaned, known_paths=known)
                cleaned = redact_secrets(cleaned, max_chars=512)
                cleaned = redact_paths(cleaned, known_paths=known)
                lines.append(cleaned)
    except (OSError, ValueError):
        if args.json:
            print(json.dumps({"status": "error", "lines": [], "zh_message": "无法读取日志文件。"}, ensure_ascii=False))
        else:
            print("无法读取日志文件。", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps({"status": "ok", "lines": lines}, ensure_ascii=False))
    else:
        for ln in lines:
            print(ln)
    return 0


def owner(argv):
    if argv and argv[0] == "task":
        return _owner_task(argv[1:])
    parser = argparse.ArgumentParser(prog="bridge", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    register = commands.add_parser("add", help="Register a trusted project for reading AND editing")
    register.add_argument("path", type=Path)
    register.add_argument("--name", required=True)
    register.add_argument("--default", action="store_true")
    register.add_argument("--scan-tasks", action="store_true",
                          help="Auto-scan project and enable recommended safe preset tasks (Personal Edit Mode)")
    profiles = register.add_mutually_exclusive_group()
    profiles.add_argument("--edit", action="store_const", dest="profile", const=personal.MODE_PERSONAL,
                          help="Register a trusted local project in Personal Edit Mode (long-lived, with native Gemini approval)")
    profiles.add_argument("--read-only", action="store_const", dest="profile", const="personal_read_only",
                          help="Register a trusted local project in Personal Mode as read-only (never pins legacy AWK mode)")
    profiles.add_argument("--demo-schedule", action="store_const", dest="profile", const="schedule",
                          help="Check schedule.txt with the fixed AWK demo")
    profiles.add_argument("--demo-ledger-data", action="store_const", dest="profile",
                          const=local_ledger_data.CHECK_ID,
                          help="Opt ledgerdata030 in to the read-only synthetic ledger check")
    profiles.add_argument("--edit-trial", action="store_const", dest="profile", const=trial.TRIAL,
                          help="Opt a separate synthetic project into a dedicated edit trial")
    profiles.add_argument("--edit-trial-b1", action="store_const", dest="profile", const=trial.B1_PROFILE,
                          help="Opt a new separate installation into the offline synthetic B1 fixture")
    commands.add_parser("b1-offline", help="Local synthetic B1 stdio, not a Gemini association")
    profiles.add_argument("--edit-trial-b2",action="store_const",dest="profile",const=trial.B2_PROFILE,
                          help="Opt a fresh local prefix into the exclusive three-file synthetic B2 sequence")
    commands.add_parser("b2-offline",help="Owner's isolated synthetic B2 stdio; no Gemini association")
    profiles.add_argument("--edit-trial-c1",action="store_const",dest="profile",const=trial.C1_PROFILE,
                          help="Opt a fresh private prefix into the isolated new-object fixture")
    commands.add_parser("c1-offline",help="Owner's isolated synthetic create-only stdio; no Gemini association")
    profiles.add_argument("--edit-trial-d",action="store_const",dest="profile",const=trial.D_PROFILE,
                          help="Opt a fresh private prefix into the integrated offline Forge fixture")
    commands.add_parser("d-offline",help="Owner's isolated Forge stdio; no Gemini association")
    changes=commands.add_parser("changes",help="Local change history; disconnect the client before closing")
    histories=changes.add_subparsers(dest="history_action",required=True)
    ch_list = histories.add_parser("list")
    ch_list.add_argument("--project", default=None)
    ch_prune = histories.add_parser("prune", help="Clear compacted change history and old backups (Personal Edit Mode)")
    ch_prune.add_argument("--project", default=None)
    ch_prune.add_argument("--force", action="store_true", help="Also prune when an unknown/frozen plan exists")
    for action in ("show","close"):
        sub = histories.add_parser(action)
        sub.add_argument("plan_id")
        sub.add_argument("--project", default=None)
    restore=commands.add_parser("restore",help="Read-only inverse diff preview; never overwrites files")
    restore_sub=restore.add_subparsers(dest="restore_action",required=True)
    preview=restore_sub.add_parser("preview")
    preview.add_argument("plan_id")
    preview.add_argument("index")
    preview.add_argument("--project", default=None)
    commands.add_parser("task", help="管理白名单预设命令（scan / list / add / enable / disable / remove）")
    proj_cmd = commands.add_parser("project", help="管理项目默认项与编辑模式（default / mode）")
    proj_sub = proj_cmd.add_subparsers(dest="project_action", required=True)
    proj_def = proj_sub.add_parser("default", help="设置默认项目")
    proj_def.add_argument("name")
    proj_def.add_argument("--json", action="store_true")
    proj_mode = proj_sub.add_parser("mode", help="切换项目只读/可编辑模式")
    proj_mode.add_argument("name")
    mode_grp = proj_mode.add_mutually_exclusive_group(required=True)
    mode_grp.add_argument("--editable", action="store_true")
    mode_grp.add_argument("--read-only", action="store_true")
    proj_mode.add_argument("--json", action="store_true")
    toolchain_cmd = commands.add_parser("toolchain", help="只读探测本机开发工具链版本、路径与项目脚本")
    toolchain_cmd.add_argument("project", nargs="?", default=None, help="项目名（可选，默认使用 default 项目）")
    toolchain_cmd.add_argument("--json", action="store_true", help="输出 JSON 格式结果")
    logs_cmd = commands.add_parser("logs", help="查看脱敏后的最近连接日志")
    logs_cmd.add_argument("--tail", type=int, default=80, help="返回末尾行数（1-300）")
    logs_cmd.add_argument("--json", action="store_true")
    projects_cmd = commands.add_parser("projects", help="列出已登记项目")
    projects_cmd.add_argument("--detail", action="store_true", help="输出路径、模式与命令统计（Personal Edit Mode）")
    diag = commands.add_parser("diagnose", help="运行多语言静态检查与配置诊断（纯只读，不执行项目代码）")
    diag.add_argument("project", nargs="?", default=None, help="项目名（默认使用 default 项目）")
    diag.add_argument("--paths", nargs="+", default=None, help="仅检查指定的项目相对路径")
    diag.add_argument("--categories", nargs="+", choices=local_diagnostics.ALL_CATEGORIES, default=None,
                      help="限定诊断类别")
    diag.add_argument("--max-findings", type=int, default=50, help="最多返回的发现条数（1-100）")
    diag.add_argument("--json", action="store_true", help="输出 JSON 格式结果")
    commands.add_parser("remove", help="Unregister without deleting project files").add_argument("name")
    for name in ("doctor", "command", "enable", "disable", "uninstall"):
        commands.add_parser(name)
    args = parser.parse_args(argv)
    if args.command == "b1-offline":
        serve(b1_offline=True)
        return 0
    if args.command == "b2-offline":
        serve(b2_offline=True)
        return 0
    if args.command == "c1-offline":
        serve(c1_offline=True)
        return 0
    if args.command == "d-offline":
        serve(d_offline=True)
        return 0
    if args.command in {"changes","restore"}:
        return _owner_history(args)
    if args.command == "diagnose":
        return _owner_diagnose(args)
    if args.command == "project":
        return _owner_project(args)
    if args.command == "toolchain":
        return _owner_toolchain(args)
    if args.command == "logs":
        return _owner_logs(args)
    if args.command == "doctor":
        return doctor()
    if args.command == "projects":
        local = LocalProjects()
        cfg = local.config
        if local.personal_edit_opted_in():
            if getattr(args, "detail", False):
                mode = local._install_mode
                inst = mode["installation"]
                detail = {}
                for key, spec in cfg["projects"].items():
                    reg = mode["personal_projects"][key]
                    tasks = ptasks.load_project_tasks(STATE, inst, key, reg["generation"])
                    detail[key] = {
                        "mode": "editable" if spec.get("editable") else "read_only",
                        "editable": bool(spec.get("editable")),
                        "path": reg["root"],
                        "generation": reg["generation"],
                        "tasks_total": len(tasks),
                        "tasks_enabled": sum(1 for t in tasks.values() if t.get("enabled")),
                    }
                print(json.dumps({"default": cfg["default"], "projects": detail}, ensure_ascii=False))
            else:
                print(json.dumps({"default": cfg["default"], "projects": {
                    key: {"mode": "editable" if spec.get("editable") else "read_only"}
                    for key, spec in cfg["projects"].items()}}))
        else:
            print(json.dumps({"default": cfg["default"], "projects": {
                key: list(spec["tasks"]) for key, spec in cfg["projects"].items()}}))
        return 0
    if args.command == "command":
        mode=install_mode()
        if mode["registration"] and (trial.is_b2_fixture(mode["registration"]) or
                                     trial.is_c1_fixture(mode["registration"]) or trial.is_d_fixture(mode["registration"])):
            raise ValueError(trial.UNAVAILABLE)
        if not enabled() or not LocalProjects().config["projects"]:
            raise ValueError("Register a project and enable the connector first.")
        print(ROOT / "gemini")
        return 0
    with state_lock(STATE):
        check_install()
        if args.command == "add":
            add(args)
        elif args.command == "remove":
            mode = install_mode()
            if mode["mode"] == personal.MODE_PERSONAL:
                personal.unregister_project(STATE, mode, args.name)
                print(args.name)
            elif mode["mode"] == trial.TRIAL:
                trial.unregister(STATE, mode, args.name)
                print(args.name)
            else:
                print(cli.edit_projects(STATE, args))
        elif args.command == "enable":
            if not LocalProjects().config["projects"]:
                raise ValueError("Register a trusted project first.")
            if not enabled():
                with ENABLED.open("x") as stream:
                    stream.write(activation_marker(install_mode()))
        else:
            ENABLED.unlink(missing_ok=True)
            if args.command == "uninstall":
                for launcher in (ROOT / "gemini", ROOT / "bridge"):
                    private(launcher)
                retired = ROOT / ("retired-" + uuid.uuid4().hex)
                (ROOT / "runtime").rename(retired)
                for launcher in (ROOT / "gemini", ROOT / "bridge"):
                    launcher.unlink()
                print("Uninstalled; preserved state, projects and detached runtime:", retired.name)
    return 0


def main():
    os.umask(0o077)
    try:
        check_install()
        if sys.argv[1:] == ["stdio"]:
            serve()
            return 0
        if sys.argv[1:2] == ["owner"]:
            return owner(sys.argv[2:])
        return 64
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, ImportError, trial.B2SessionBusy, local_diagnostics.Boundary) as exc:
        # No raw paths/argv or malformed registry contents on either stream.
        if sys.argv[1:] == ["owner", "doctor"]:
            print('{"ready":false,"error":"check_installation_or_registry"}')
        else:
            print("Bridge unavailable. Check the local registration and permissions; "
                  "disconnect active clients before changing settings.", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
