"""Build a reproducible owner-local source ZIP without a runtime, state or private logs."""
from argparse import ArgumentParser
import ast
from hashlib import sha256
from pathlib import Path
import stat
from zipfile import ZIP_STORED, ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
LOCAL_VERSION = "0.8.1"
PREFIX = f"gemini-bridge-local-v{LOCAL_VERSION}"
FIXED = {
    "LICENSE", "README.md", "docs/RC-D-EVIDENCE.md", "sample/notes.txt",
    "sample/schedule.txt", "scripts/install-local.py", "scripts/package-local.py",
    "scripts/requirements-local.txt", "scripts/test-local.py",
    "docs/LOCAL-020-MAC-TEST.md", "docs/LOCAL-020-REFERENCE.md", "scripts/benchmark-local.py",
    "docs/RELEASE-0.3.0.md",
    "docs/DEV-0.4.0.md",
    "docs/RELEASE-0.4.0-rc1.md",
    "docs/D-OFFLINE-050.md",
    "docs/RELEASE-0.5.0.md",
    "docs/RELEASE-0.6.0.md",
    "docs/RELEASE-0.6.1.md",
    "docs/RELEASE-0.7.0.md",
    "docs/RELEASE-0.8.0.md",
    "docs/RELEASE-0.8.1.md",
    "sample/ledger-data/categories.json", "sample/ledger-data/transactions.json",
    "sample/ledger-data/rules.toml", "sample/ledger-data/notes.txt",
}


def entry(name):
    item = ZipInfo(f"{PREFIX}/{name}", (2026, 12, 17, 0, 0, 0))
    item.create_system = 3
    item.external_attr = (stat.S_IFREG | 0o644) << 16
    return item


def build(destination):
    modules = ROOT / "backend/gemini_bridge"
    names = FIXED | {p.relative_to(ROOT).as_posix() for p in modules.rglob("*.py")}
    payload = {}
    for name in sorted(names):
        path = ROOT / name
        if path.resolve() != path or not path.is_file():
            raise ValueError(f"Expected a regular source file: {name}")
        payload[name] = path.read_bytes()
    for name in ("scripts/install-local.py", "backend/gemini_bridge/local_rc.py"):
        tree = ast.parse(payload[name].decode("utf-8"))
        versions = [n.value.value for n in tree.body if isinstance(n, ast.Assign)
                    and isinstance(n.value, ast.Constant)
                    and any(isinstance(t, ast.Name) and t.id == "LOCAL_VERSION" for t in n.targets)]
        if versions != [LOCAL_VERSION]:
            raise ValueError(f"Local release version mismatch in {name}")
    manifest = "".join(f"{sha256(data).hexdigest()}  {name}\n" for name, data in payload.items())
    with ZipFile(destination, "x", compression=ZIP_STORED) as archive:
        for name, data in payload.items():
            archive.writestr(entry(name), data)
        archive.writestr(entry("SHA256SUMS"), manifest.encode("ascii"))


def main():
    ap = ArgumentParser(description=__doc__)
    ap.add_argument("output", type=Path)
    build(ap.parse_args().output)


if __name__ == "__main__":
    main()

