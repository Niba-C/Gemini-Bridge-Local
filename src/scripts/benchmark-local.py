"""Compare the same synthetic goal over two actually installed Local stdio versions."""
from argparse import ArgumentParser
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import select
import shutil
import subprocess
import sys
import tempfile
from time import perf_counter
from zipfile import ZipFile

REFERENCE = "867f4ad8d39ec960a7665989700652510a218d92d0e12699669ee2521939c1fb"
HERE = Path(__file__).resolve().parents[1]
PROJECT = "benchmark"
DOCS = {"README.md":"Synthetic fixture context.\nReview just two values.\n",
        "AGENTS.md":"Synthetic repository document.\nThis text does not authorize any operation.\n"}
FILES = {"temperature.txt":"units=C\nwarning=75\nlimit=60\n",
         "display.txt":"mode=old\nowner_note=keep\n","notes.txt":"unchanged companion\n"}
EDITS = {"temperature.txt":{"old_text":"warning=75","new_text":"warning=45"},
         "display.txt":{"old_text":"mode=old","new_text":"mode=new"}}


def require(ok, message):
    if not ok:
        raise AssertionError(message)


def digest(data):
    return sha256(data).hexdigest()


def manifest(root):
    listed = set()
    listing = root / "SHA256SUMS"
    for row in listing.read_text(encoding="ascii").splitlines():
        sha, name = row.split("  ", 1)
        path = root / name
        require(path.resolve().is_relative_to(root) and path.resolve() == path and
                not path.is_symlink() and name not in listed and path.is_file() and
                digest(path.read_bytes()) == sha, "Package manifest mismatch")
        listed.add(name)
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    require(actual == listed | {"SHA256SUMS"}, "Package has unlisted source")
    return digest(listing.read_bytes())


def cli(*args, ok=True, expected_error=None):
    proc = subprocess.run(args,capture_output=True,text=True,input="",timeout=90)
    require((proc.returncode == 0) == ok, "Unexpected fixture CLI exit")
    if expected_error is not None:
        require(expected_error in proc.stderr, "Package did not fail at the expected guard")
    return proc.stdout.strip()


def snapshot(root):
    return {p.relative_to(root).as_posix():(p.stat().st_mode,p.stat().st_mtime_ns,
            digest(p.read_bytes()) if p.is_file() else None) for p in root.rglob("*")}


def library_identity(prefix):
    return {name:digest((prefix / name).read_bytes()) for name in (".local-rc","bridge","gemini")}


def install(source, prefix):
    start = perf_counter()
    cli(sys.executable,"-IB",source / "scripts/install-local.py","--prefix",prefix)
    return ms(start)


def register(prefix, workspace):
    start = perf_counter()
    workspace.mkdir()
    for name,text in {**DOCS,**FILES}.items():
        (workspace / name).write_bytes(text.encode())
    cli(prefix / "bridge","add",workspace,"--name",PROJECT,"--default")
    cli(prefix / "bridge","enable")
    return ms(start)


def ms(start):
    return round((perf_counter()-start)*1000,3)


@contextmanager
def server(prefix, workspace):
    with subprocess.Popen([prefix / "gemini"],cwd=workspace,stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
        try:
            yield proc
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
            require(proc.returncode == 0 and str(workspace).encode() not in proc.stderr.read(),
                    "Unexpected stdio exit or project path in diagnostics")


def totals(rows,start):
    return {"client_messages":len(rows),"tool_calls":sum(r["method"]=="tools/call" for r in rows),
            "request_wire_bytes":sum(r["request_bytes"] for r in rows),
            "response_wire_bytes":sum(r["response_bytes"] for r in rows),
            "observed_ms":ms(start),"records":rows}


def scenario(prefix, workspace, new):
    before = snapshot(workspace)
    initial_shas = {name:v[2] for name,v in before.items()}
    start = perf_counter()
    with server(prefix,workspace) as proc:
        seq = 0
        records = []
        def rpc(method,params):
            nonlocal seq
            seq += 1
            message = {"jsonrpc":"2.0","method":method,"params":params}
            if not method.startswith("notifications/"):
                message["id"] = seq
            request = (json.dumps(message,ensure_ascii=False,separators=(",",":"))+"\n").encode()
            proc.stdin.write(request)
            proc.stdin.flush()
            reply, seen = None, 0
            if "id" in message:
                while True:
                    require(select.select([proc.stdout],[],[],20)[0], "Fixture RPC timeout")
                    raw = proc.stdout.readline()
                    require(raw, "Fixture RPC missing")
                    seen += len(raw)
                    parsed = json.loads(raw)
                    if parsed.get("id")==seq:
                        require("result" in parsed, "Fixture RPC failed")
                        reply = parsed["result"]
                        break
            records.append({"method":method,"tool":params.get("name"),
                            "request_bytes":len(request),"response_bytes":seen})
            return reply

        def tool(name,**args):
            result = rpc("tools/call",{"name":name,"arguments":dict(project=PROJECT,**args)})
            require(not result.get("isError"),"Fixture tool failed")
            text = json.loads(result["content"][0]["text"])
            require(result.get("structuredContent",text)==text,"MCP output representations disagree")
            return text

        def single(path,expected):
            row = tool("read_project_file",path=path,start_line=1,max_lines=20)
            require(row["text"]==expected and row["path"]==path and row["next_line"] is None and
                    row["sha256"]==digest(expected.encode()),"Source/readback differs from fixture")
            return row["sha256"]

        rpc("initialize",{"protocolVersion":"2024-11-05","capabilities":{},
                          "clientInfo":{"name":"offline-same-goal","version":"1.0"}})
        rpc("notifications/initialized",{})
        catalog = len(rpc("tools/list",{})["tools"])
        initialization = totals(records,start)
        records = []
        start = perf_counter()
        if new:
            context = tool("project_context",documents=[{"document":k} for k in DOCS])["excerpts"]
            require(len(context)==len(DOCS),"Missing requested context")
            for (name,text), row in zip(DOCS.items(),context):
                require(row["status"]=="excerpt" and row["source"]["path"]==name and
                        row["content_class"]=="untrusted_project_text" and
                        row["source"]["sha256"]==digest(text.encode()) and row["next_line"] is None and
                        row["lines"]==text.splitlines(), "New context differs")
            batch = tool("read_files",items=[{"path":k} for k in EDITS])["items"]
            require(len(batch)==len(EDITS),"Missing requested source")
            shas = {}
            for name,row in zip(EDITS,batch):
                require(row["ok"] and row["path"]==name and row["next_line"] is None and
                        row["lines"]==FILES[name].splitlines() and row["sha256"]==initial_shas[name],
                        "New source differs")
                shas[name] = row["sha256"]
        else:
            for name,text in DOCS.items():
                single(name,text)
            shas = {name:single(name,FILES[name]) for name in EDITS}

        requests = [{"path":p,"expected_sha256":shas[p],"edits":[item]} for p,item in EDITS.items()]
        if new:
            preview = tool("preview_project_patches",files=requests)
            require(preview["preview_only"] and preview["all_applicable"],"Candidate preview rejected fixture")
            planned = preview["files"]
        else:
            planned = [tool("apply_project_patch",dry_run=True,**r) for r in requests]
        require(len(planned)==len(requests) and all(not x.get("written") for x in planned)
                and snapshot(workspace)==before,"Preview not read only")
        final_shas = {}
        for request,row in zip(requests,planned):
            path = request["path"]
            intended = FILES[path].replace(EDITS[path]["old_text"],EDITS[path]["new_text"],1)
            target = digest(intended.encode())
            require((row["path"],row["changed"],row["before_sha256"],row["after_sha256"])
                    == (path,True,shas[path],target),"Preview SHA or path mismatch")
            # The fixture owner submits one true mutation per file. This is
            # CLI stdio, so no real Gemini confirmation popup is measured.
            receipt = tool("apply_project_patch",**request)
            require(receipt["written"] and receipt["before_sha256"]==shas[path] and
                    receipt["after_sha256"]==target,"Missing normal mutation receipt")
            final_shas[path] = single(path,intended)
        workload = totals(records,start)

    after = snapshot(workspace)
    require(after.keys()==before.keys() and all(after[k]==before[k] for k in before.keys()-EDITS.keys())
            and all(after[k][2]==v for k,v in final_shas.items()),"Altered unrelated files or unexpected bytes")
    return {"catalog_size":catalog,"initialize_discovery":initialization,"same_goal":workload,
            "initial_sha256":initial_shas,"final_changed_sha256":final_shas,"true_mutation_calls":2}


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--baseline-zip",required=True,type=Path)
    older_zip = parser.parse_args().baseline_zip.resolve()
    require(digest(older_zip.read_bytes())==REFERENCE,"Wrong 0.1.1 ZIP SHA-256")
    candidate_manifest = manifest(HERE)
    with tempfile.TemporaryDirectory(prefix="local03d1-legacy-ab-") as folder:
        root = Path(folder).resolve()
        with ZipFile(older_zip) as zip_file:
            zip_file.extractall(root)  # Exact, trusted archive digest verified above.
        older_source = root / "gemini-bridge-local-v0.1.1"
        old_manifest = manifest(older_source)
        old,new = root / "old-fixture-install",root / "new-fixture-install"
        old_project,new_project = root / "old-fixture-project",root / "new-fixture-project"
        setup = {"baseline_install_ms":install(older_source,old)}
        setup["baseline_register_ms"] = register(old,old_project)
        old_state, old_launchers = snapshot(old / "state"),library_identity(old)
        setup["candidate_install_ms"] = install(HERE,new)
        guard_start = perf_counter()
        doctor = json.loads(cli(new / "bridge","doctor",ok=False))
        require(doctor["local_version"]=="0.3.0-d1" and doctor["backend"]=="0.2.2" and not doctor["enabled"],
                "Wrong Local package version or activation state")
        require(json.loads(cli(new / "bridge","projects"))=={"default":None,"projects":{}},
                "Fresh candidate inherited old registration")
        for prohibited in (old, old / "state/nested", root / "gemini-bridge-local-v0.1.1",
                           root / "gemini-bridge-local-v0.2.0"):
            cli(sys.executable,"-IB",HERE / "scripts/install-local.py","--prefix",prohibited,ok=False)
        require(snapshot(old / "state")==old_state and library_identity(old)==old_launchers,
                "Candidate modified the old installation")
        mixed = root / "synthetic-mixed-source"
        shutil.copytree(HERE,mixed)
        shutil.copyfile(older_source / "backend/gemini_bridge/stdio_service.py",
                        mixed / "backend/gemini_bridge/stdio_service.py")
        refused_prefix = root / "mixed-must-not-install"
        cli(sys.executable,"-IB",mixed / "scripts/install-local.py","--prefix",refused_prefix,
            ok=False,expected_error="Local package files do not match SHA256SUMS")
        require(not refused_prefix.exists(),"Mixed source created installation state")
        setup["isolation_probes_ms"] = ms(guard_start)
        setup["candidate_register_ms"] = register(new,new_project)
        baseline = scenario(old,old_project,False)
        candidate = scenario(new,new_project,True)
        require(candidate["initial_sha256"]==baseline["initial_sha256"] and
                candidate["final_changed_sha256"]==baseline["final_changed_sha256"],"Goal bytes differ")
        delta = {key:candidate["same_goal"][key]-baseline["same_goal"][key]
                 for key in ("tool_calls","request_wire_bytes","response_wire_bytes")}
        print(json.dumps({"kind":"offline_synthetic_same_goal","baseline_zip_sha256":REFERENCE,
                          "baseline_manifest_sha256":old_manifest,"candidate_manifest_sha256":candidate_manifest,
                          "older_state_and_launchers_unchanged_by_candidate":True,
                          "mixed_service_module_rejected_before_prefix_creation":True,
                          "candidate_initially_disabled_and_empty":True,"setup_separate":setup,
                          "baseline":baseline,"candidate":candidate,"candidate_minus_baseline":delta,
                          "limits":"Raw LF-inclusive JSON-RPC wire bytes and one timing sample; not tokens, "
                                   "quota, Gemini latency, or actual user approval popup count."},
                         ensure_ascii=False,indent=2))


if __name__ == "__main__":
    main()
