from pathlib import Path


def helper_path(name: str) -> Path:
    path = Path(__file__).parent / name
    if path.name != name or path.suffix != ".py" or path.is_symlink() or not path.is_file():
        raise ValueError("unknown_helper")
    return path
