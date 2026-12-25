"""Filesystem primitives shared by project editing, transfers and search."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path, PureWindowsPath
import re
import time


def validate_windows_path(value):
    path = PureWindowsPath(value)
    if path.anchor and not re.fullmatch(r"[A-Za-z]:\\", path.anchor):
        raise PermissionError("Use a local drive path or a project-relative path.")
    parts = path.parts[1:] if path.anchor else path.parts
    for part in parts:
        device = part.split(".", 1)[0].rstrip(" ").upper()
        if (part.endswith((" ", ".")) or re.search(r'[<>:"|?*\x00-\x1f]', part)
                or re.fullmatch(r"CON|NUL|PRN|AUX|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³]", device)):
            raise PermissionError("Reserved or ambiguous Windows path.")


def check_reparse(path):
    for part in (*reversed(path.parents), path):
        try:
            info = part.lstat()
        except FileNotFoundError:
            break
        if info.st_file_attributes & 0x400:
            raise PermissionError("Links and junctions are outside the file tool boundary.")


def _open_handle(path, *, directory):
    import ctypes
    import ntsecuritycon
    import pywintypes
    import win32con
    import win32file

    access = ntsecuritycon.FILE_READ_ATTRIBUTES if directory else win32con.GENERIC_READ
    sharing = win32con.FILE_SHARE_READ
    if not directory:
        sharing |= win32con.FILE_SHARE_WRITE | win32con.FILE_SHARE_DELETE
    flags = win32file.FILE_FLAG_OPEN_REPARSE_POINT | win32con.FILE_FLAG_BACKUP_SEMANTICS
    try:
        handle = win32file.CreateFile(str(path), access, sharing, None, win32con.OPEN_EXISTING, flags, None)
    except pywintypes.error as exc:
        raise ctypes.WinError(exc.winerror) from exc
    try:
        attrs = win32file.GetFileInformationByHandle(handle)[0]
        if attrs & 0x400 or bool(attrs & 0x10) != directory:
            raise PermissionError("Expected an ordinary local directory or file.")
        return handle
    except BaseException:
        handle.Close()
        raise


@contextmanager
def pin_parents(path, *, include_leaf=False):
    with ExitStack() as stack:
        if os.name == "nt":
            validate_windows_path(path)
            folders = list(reversed(Path(path).parents))
            if include_leaf:
                folders.append(path)
            for folder in folders:
                handle = _open_handle(folder, directory=True)
                stack.callback(handle.Close)
        yield


def open_read(path):
    if os.name != "nt":
        return os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    import msvcrt
    with pin_parents(path):
        handle = _open_handle(path, directory=False)
        return msvcrt.open_osfhandle(handle.Detach(), os.O_RDONLY | os.O_BINARY)


def set_file_mode(fd, mode):
    if os.name != "nt":
        os.fchmod(fd, mode)


def windows_move(source, target, overwrite):
    # CPython implements rename and replace with MoveFileExW, flags 0 or REPLACE_EXISTING.
    with pin_parents(source), pin_parents(target):
        for attempt in range(4):
            check_reparse(Path(source))
            check_reparse(Path(target))
            try:
                (os.replace if overwrite else os.rename)(source, target)
                return
            except PermissionError as exc:
                if attempt == 3 or exc.winerror not in (5, 32, 33):
                    raise
                time.sleep(.025 * (attempt + 1))


def _relative_parts(rel_path: str | Path) -> tuple[str, ...]:
    raw = str(rel_path)
    if not raw or "\0" in raw:
        raise PermissionError("Path must be a non-empty relative path without NUL characters.")
    if raw.startswith("~"):
        raise PermissionError("Home directory expansion is not allowed in project paths.")
    path = Path(raw)
    if path.is_absolute():
        raise PermissionError("Absolute paths are not allowed; use a project-relative path.")
    parts = tuple(part for part in path.parts if part not in ("", "."))
    if any(part == ".." for part in parts):
        raise PermissionError("Parent traversal ('..') is not allowed.")
    if any(part.casefold() == ".git" for part in parts):
        raise PermissionError("Git metadata is not accessible via project file tools.")
    return parts


def open_dir_nofollow(checkout: Path, rel_path: str | Path = ".") -> int:
    """Open a project directory by walking every component with O_DIRECTORY | O_NOFOLLOW."""
    if os.name == "nt":
        raise NotImplementedError("open_dir_nofollow is POSIX-only.")
    parts = () if str(rel_path) in ("", ".") else _relative_parts(rel_path)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(checkout, flags)
    try:
        for component in parts:
            nxt = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_regular_nofollow(checkout: Path, rel_path: str | Path):
    """Open a regular project file via per-component O_NOFOLLOW dir_fds and fstat verification."""
    import stat

    parts = _relative_parts(rel_path)
    if not parts:
        raise PermissionError("Expected a file path, not the project root directory.")
    parent_rel = Path(*parts[:-1]) if len(parts) > 1 else "."
    parent_fd = open_dir_nofollow(checkout, parent_rel)
    try:
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("Only regular files are supported.")
            return fd, parent_fd, st
        except BaseException:
            os.close(fd)
            raise
    except BaseException:
        os.close(parent_fd)
        raise


@contextmanager
def open_project_file_read(checkout: Path, rel_path: str | Path):
    """Context manager yielding (binary_stream, parent_fd, stat_result) with TOCTOU protection."""
    fd, parent_fd, st = open_regular_nofollow(checkout, rel_path)
    try:
        with os.fdopen(fd, "rb") as stream:
            yield stream, parent_fd, st
    finally:
        os.close(parent_fd)


def read_project_bytes_safe(
    checkout: Path,
    rel_path: str | Path,
    *,
    max_bytes: int,
) -> tuple[bytes, os.stat_result]:
    """Read project file bytes with pre- and post-read O_NOFOLLOW ancestor verification."""
    parts = _relative_parts(rel_path)
    if not parts:
        raise PermissionError("Expected a file path, not the project root directory.")
    parent_rel = Path(*parts[:-1]) if len(parts) > 1 else Path(".")
    with open_project_file_read(checkout, rel_path) as (stream, parent_fd, st):
        raw = stream.read(max_bytes + 1)
        verify_dir_fd_unchanged(checkout, parent_rel, parent_fd)
    return raw, st


def _rename_at_no_overwrite(parent_fd: int, src_name: str, dst_name: str) -> None:
    import ctypes
    import sys

    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        fn = libc.renameatx_np
        fn.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rc = fn(parent_fd, os.fsencode(src_name), parent_fd, os.fsencode(dst_name), 0x4)  # RENAME_EXCL
    elif sys.platform.startswith("linux"):
        fn = libc.renameat2
        fn.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rc = fn(parent_fd, os.fsencode(src_name), parent_fd, os.fsencode(dst_name), 1)  # RENAME_NOREPLACE
    else:
        raise OSError("Atomic no-overwrite dir_fd rename requires macOS or Linux.")
    if rc:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), dst_name)


def _rename_at_swap(parent_fd: int, src_name: str, dst_name: str) -> bool:
    """Atomically exchange two entries in parent_fd; return False if swap is unsupported."""
    import ctypes
    import errno
    import sys

    libc = ctypes.CDLL(None, use_errno=True)
    if sys.platform == "darwin":
        fn = libc.renameatx_np
        fn.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rc = fn(parent_fd, os.fsencode(src_name), parent_fd, os.fsencode(dst_name), 0x2)  # RENAME_SWAP
    elif sys.platform.startswith("linux"):
        fn = libc.renameat2
        fn.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rc = fn(parent_fd, os.fsencode(src_name), parent_fd, os.fsencode(dst_name), 2)  # RENAME_EXCHANGE
    else:
        return False
    if rc:
        err = ctypes.get_errno()
        if err in (errno.ENOTSUP, errno.EINVAL, errno.ENOSYS):
            return False
        raise OSError(err, os.strerror(err), dst_name)
    return True


def verify_dir_fd_unchanged(checkout: Path, rel_dir: str | Path, expected_fd: int) -> None:
    """Re-walk every directory component with O_NOFOLLOW and verify dir_fd identity."""
    check_fd = open_dir_nofollow(checkout, rel_dir)
    try:
        if not os.path.samestat(os.fstat(check_fd), os.fstat(expected_fd)):
            raise PermissionError("Directory ancestor chain changed during operation.")
    finally:
        os.close(check_fd)


def _verify_existing_leaf_fd(
    parent_fd: int,
    leaf: str,
    *,
    expected_sha256: str | None = None,
    expected_stat: os.stat_result | None = None,
) -> None:
    import hashlib
    import stat

    fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Target file changed before atomic commit.")
        if expected_stat is not None and not os.path.samestat(st, expected_stat):
            raise ValueError("File identity changed while staging this operation.")
        if expected_sha256 is not None:
            with os.fdopen(fd, "rb") as stream:
                fd = -1
                actual_sha = hashlib.file_digest(stream, "sha256").hexdigest()
            if actual_sha != expected_sha256:
                raise ValueError("File changed while staging this operation.")
    finally:
        if fd != -1:
            os.close(fd)


def stage_project_bytes_posix(
    checkout: Path,
    rel_path: str | Path,
    data: bytes,
    *,
    overwrite: bool = False,
    mode: int | None = None,
) -> tuple[int, Path, str, str, os.stat_result, bool]:
    """Stage bytes into a temp file inside a pinned O_NOFOLLOW parent_fd."""
    import secrets
    import stat

    parts = _relative_parts(rel_path)
    if not parts:
        raise PermissionError("Expected a file path, not the project root directory.")
    parent_rel = Path(*parts[:-1]) if len(parts) > 1 else Path(".")
    leaf = parts[-1]
    parent_fd = open_dir_nofollow(checkout, parent_rel)
    tmp_name = f".gemini-write-{secrets.token_hex(8)}.tmp"
    tmp_created = False
    try:
        exists = False
        target_mode = 0o600 if mode is None else mode
        try:
            existing_info = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            existing_info = None
        if existing_info is not None:
            if stat.S_ISLNK(existing_info.st_mode):
                raise PermissionError("Symlinks are not allowed as write targets.")
            if not stat.S_ISREG(existing_info.st_mode):
                raise ValueError("Only regular files may be replaced.")
            if not overwrite:
                raise FileExistsError("Set overwrite=true to replace this file.")
            exists = True
            if mode is None:
                target_mode = stat.S_IMODE(existing_info.st_mode) & 0o777

        tmp_fd = os.open(
            tmp_name,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            target_mode,
            dir_fd=parent_fd,
        )
        tmp_created = True
        try:
            view = memoryview(data)
            written = 0
            while written < len(data):
                written += os.write(tmp_fd, view[written:])
            os.fchmod(tmp_fd, target_mode)
            staged_stat = os.fstat(tmp_fd)
        finally:
            os.close(tmp_fd)
        return parent_fd, parent_rel, leaf, tmp_name, staged_stat, exists
    except BaseException:
        if tmp_created:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
        os.close(parent_fd)
        raise


class SwapRollbackError(OSError):
    """Raised when an atomic swap-back fails and the original file remains in backup_name."""

    def __init__(self, message: str, *, backup_name: str, leaf_name: str):
        super().__init__(message)
        self.backup_name = backup_name
        self.leaf_name = leaf_name


class PostCommitVerificationError(PermissionError):
    """Raised when post-commit ancestor/identity verification fails after atomic replace."""

    def __init__(
        self,
        message: str,
        *,
        post_stat: os.stat_result | None = None,
        recovered: bool = False,
        recovery_error: str | None = None,
        backup_name: str | None = None,
    ):
        super().__init__(message)
        self.post_stat = post_stat
        self.recovered = recovered
        self.recovery_error = recovery_error
        self.backup_name = backup_name


def _read_sha256_fd(parent_fd: int, name: str) -> str:
    import hashlib
    import stat

    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Expected regular file for SHA-256 verification.")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            return hashlib.file_digest(stream, "sha256").hexdigest()
    finally:
        if fd != -1:
            os.close(fd)


def _inspect_leaf_fd(parent_fd: int, leaf: str) -> tuple[os.stat_result, str]:
    import hashlib
    import stat

    fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Target file changed before atomic commit.")
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            sha = hashlib.file_digest(stream, "sha256").hexdigest()
        return st, sha
    finally:
        if fd != -1:
            os.close(fd)


def _recover_failed_commit_via_fd(
    parent_fd: int,
    leaf: str,
    tmp_name: str,
    staged_stat: os.stat_result,
    staged_sha256: str,
    *,
    exists: bool,
    swapped: bool,
) -> tuple[bool, str | None, str | None]:
    import secrets

    if not exists:
        quarantine_name = f".gemini-quarantine-{secrets.token_hex(8)}.tmp"
        try:
            _rename_at_no_overwrite(parent_fd, leaf, quarantine_name)
        except OSError as exc:
            return False, f"Quarantine move failed before cleanup: {exc}", None
        try:
            _verify_existing_leaf_fd(
                parent_fd,
                quarantine_name,
                expected_sha256=staged_sha256,
                expected_stat=staged_stat,
            )
        except (OSError, ValueError) as exc:
            try:
                _rename_at_no_overwrite(parent_fd, quarantine_name, leaf)
            except OSError as restore_exc:
                return (
                    False,
                    f"Concurrent modification detected before cleanup ({exc}) and restore failed ({restore_exc}); quarantined at {quarantine_name}",
                    quarantine_name,
                )
            return False, f"Concurrent modification detected before cleanup ({exc}); external file restored", None
        try:
            os.unlink(quarantine_name, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
        return True, None, None

    try:
        _verify_existing_leaf_fd(
            parent_fd,
            leaf,
            expected_stat=staged_stat,
        )
    except (OSError, ValueError) as exc:
        backup = tmp_name if (exists and swapped) else None
        return False, f"Target file was replaced externally ({exc}); original backup preserved at {tmp_name}", backup

    if not swapped:
        return False, "Original file was replaced without RENAME_SWAP backup.", None

    try:
        leaf_stat, leaf_sha = _inspect_leaf_fd(parent_fd, leaf)
    except (OSError, PermissionError) as exc:
        return False, f"Target inspection failed during recovery ({exc}); original backup preserved at {tmp_name}", tmp_name

    if not os.path.samestat(leaf_stat, staged_stat):
        return (
            False,
            f"Target file was replaced externally (inode changed during recovery); original backup preserved at {tmp_name}",
            tmp_name,
        )

    tampered_same_inode = leaf_sha != staged_sha256
    expected_swapped_sha = leaf_sha

    try:
        if not _rename_at_swap(parent_fd, tmp_name, leaf):
            return False, f"RENAME_SWAP unsupported during post-commit recovery; original backup at {tmp_name}", tmp_name
    except OSError as exc:
        return False, f"Swap-back failed ({exc}); original backup preserved at {tmp_name}", tmp_name

    try:
        _verify_existing_leaf_fd(
            parent_fd,
            tmp_name,
            expected_sha256=expected_swapped_sha,
            expected_stat=staged_stat,
        )
    except (OSError, ValueError) as exc:
        try:
            _rename_at_swap(parent_fd, tmp_name, leaf)
        except OSError as revert_exc:
            return (
                False,
                f"Concurrent modification during recovery ({exc}) and revert failed ({revert_exc}); backup at {tmp_name}",
                tmp_name,
            )
        return (
            False,
            f"Target file modified concurrently during recovery ({exc}); original backup preserved at {tmp_name}",
            tmp_name,
        )

    if tampered_same_inode:
        return (
            True,
            f"Original file restored to {leaf}; tampered staging content preserved at {tmp_name}",
            tmp_name,
        )

    try:
        os.unlink(tmp_name, dir_fd=parent_fd)
    except FileNotFoundError:
        pass
    return True, None, None


def commit_staged_project_bytes_posix(
    checkout: Path,
    parent_fd: int,
    parent_rel: Path,
    leaf: str,
    tmp_name: str,
    staged_stat: os.stat_result,
    *,
    exists: bool,
    expected_sha256: str | None = None,
    expected_stat: os.stat_result | None = None,
    before_replace_hook=None,
    staged_sha256: str | None = None,
) -> os.stat_result:
    """Verify full ancestor chain, leaf identity, and final SHA-256 content across atomic commit."""
    import stat

    if staged_sha256 is None:
        staged_sha256 = _read_sha256_fd(parent_fd, tmp_name)

    verify_dir_fd_unchanged(checkout, parent_rel, parent_fd)
    swapped = False
    if exists:
        _verify_existing_leaf_fd(
            parent_fd,
            leaf,
            expected_sha256=expected_sha256,
            expected_stat=expected_stat,
        )
        if before_replace_hook is not None:
            before_replace_hook()
        swapped = _rename_at_swap(parent_fd, tmp_name, leaf)
        if not swapped:
            raise PermissionError(
                "Atomic RENAME_SWAP/RENAME_EXCHANGE is required to safely overwrite existing files on this filesystem."
            )
        try:
            _verify_existing_leaf_fd(
                parent_fd,
                tmp_name,
                expected_sha256=expected_sha256,
                expected_stat=expected_stat,
            )
        except BaseException as verify_exc:
            try:
                reverted = _rename_at_swap(parent_fd, tmp_name, leaf)
                if not reverted:
                    raise OSError("RENAME_SWAP unsupported on swap-back")
            except OSError as swap_exc:
                raise SwapRollbackError(
                    f"Concurrent leaf change detected ({verify_exc}) and swap-back failed ({swap_exc}); "
                    f"original file preserved at {tmp_name} (manual recovery required).",
                    backup_name=tmp_name,
                    leaf_name=leaf,
                ) from swap_exc
            raise
    else:
        if before_replace_hook is not None:
            before_replace_hook()
        _rename_at_no_overwrite(parent_fd, tmp_name, leaf)

    def _raise_post_commit_error(base_msg: str, *, post_stat=None, cause=None) -> None:
        recovered, rec_err, backup_name = _recover_failed_commit_via_fd(
            parent_fd, leaf, tmp_name, staged_stat, staged_sha256, exists=exists, swapped=swapped
        )
        full_msg = base_msg
        if rec_err:
            full_msg = f"{full_msg} ({rec_err})"
        if backup_name and backup_name not in full_msg:
            full_msg = f"{full_msg} (backup: {backup_name})"
        raise PostCommitVerificationError(
            full_msg,
            post_stat=post_stat,
            recovered=recovered,
            recovery_error=rec_err,
            backup_name=backup_name,
        ) from cause

    try:
        post_stat = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
    except OSError as exc:
        _raise_post_commit_error(f"Post-write stat failed after commit: {exc}", cause=exc)

    try:
        verify_dir_fd_unchanged(checkout, parent_rel, parent_fd)
    except OSError as exc:
        _raise_post_commit_error(str(exc), post_stat=post_stat, cause=exc)

    if (
        stat.S_ISLNK(post_stat.st_mode)
        or not stat.S_ISREG(post_stat.st_mode)
        or post_stat.st_dev != staged_stat.st_dev
        or post_stat.st_ino != staged_stat.st_ino
        or post_stat.st_size != staged_stat.st_size
    ):
        _raise_post_commit_error("Post-write file identity verification failed.", post_stat=post_stat)

    try:
        _verify_existing_leaf_fd(
            parent_fd,
            leaf,
            expected_sha256=staged_sha256,
            expected_stat=staged_stat,
        )
    except (OSError, ValueError) as exc:
        _raise_post_commit_error(
            f"Post-write content SHA-256 verification failed: {exc}",
            post_stat=post_stat,
            cause=exc,
        )

    if swapped:
        try:
            os.unlink(tmp_name, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
    return post_stat


def restore_project_bytes_via_fd(
    parent_fd: int,
    leaf: str,
    original_bytes: bytes,
    *,
    expected_sha256: str,
    expected_stat: os.stat_result | None = None,
    mode: int | None = None,
) -> None:
    """Restore a previously committed file using its pinned parent_fd without re-walking checkout."""
    import hashlib
    import secrets
    import stat

    restore_sha256 = hashlib.sha256(original_bytes).hexdigest()
    _verify_existing_leaf_fd(
        parent_fd,
        leaf,
        expected_sha256=expected_sha256,
        expected_stat=expected_stat,
    )
    target_mode = 0o600 if mode is None else mode
    if mode is None:
        info = os.stat(leaf, dir_fd=parent_fd, follow_symlinks=False)
        target_mode = stat.S_IMODE(info.st_mode) & 0o777
    tmp_name = f".gemini-restore-{secrets.token_hex(8)}.tmp"
    tmp_fd = os.open(
        tmp_name,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        target_mode,
        dir_fd=parent_fd,
    )
    try:
        view = memoryview(original_bytes)
        written = 0
        while written < len(original_bytes):
            written += os.write(tmp_fd, view[written:])
        os.fchmod(tmp_fd, target_mode)
        staged_stat = os.fstat(tmp_fd)
    finally:
        os.close(tmp_fd)

    swapped = False
    swap_back_succeeded = False
    keep_tmp = False
    try:
        swapped = _rename_at_swap(parent_fd, tmp_name, leaf)
        if not swapped:
            raise PermissionError(
                "Atomic RENAME_SWAP/RENAME_EXCHANGE is required to safely restore existing files on this filesystem."
            )
        try:
            _verify_existing_leaf_fd(
                parent_fd,
                tmp_name,
                expected_sha256=expected_sha256,
                expected_stat=expected_stat,
            )
            _verify_existing_leaf_fd(
                parent_fd,
                leaf,
                expected_sha256=restore_sha256,
                expected_stat=staged_stat,
            )
        except BaseException as verify_exc:
            try:
                reverted = _rename_at_swap(parent_fd, tmp_name, leaf)
                if not reverted:
                    raise OSError("RENAME_SWAP unsupported on swap-back")
                swap_back_succeeded = True
            except OSError as swap_exc:
                keep_tmp = True
                raise SwapRollbackError(
                    f"Concurrent modification during restore ({verify_exc}) and swap-back failed ({swap_exc}); "
                    f"previous version preserved at {tmp_name} (manual recovery required).",
                    backup_name=tmp_name,
                    leaf_name=leaf,
                ) from swap_exc
            raise
        try:
            os.unlink(tmp_name, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
    except BaseException:
        if (not swapped or swap_back_succeeded) and not keep_tmp:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
        raise


def write_project_bytes_atomic(
    checkout: Path,
    rel_path: str | Path,
    data: bytes,
    *,
    overwrite: bool = False,
    mode: int | None = None,
    expected_sha256: str | None = None,
    expected_stat: os.stat_result | None = None,
    before_replace_hook=None,
) -> tuple[int, os.stat_result]:
    """Atomically write bytes to a project-relative file via pinned dir_fd and post-write fstat."""
    import hashlib

    staged_sha256 = hashlib.sha256(data).hexdigest()
    parent_fd, parent_rel, leaf, tmp_name, staged_stat, exists = stage_project_bytes_posix(
        checkout,
        rel_path,
        data,
        overwrite=overwrite,
        mode=mode,
    )
    committed = False
    try:
        post_stat = commit_staged_project_bytes_posix(
            checkout,
            parent_fd,
            parent_rel,
            leaf,
            tmp_name,
            staged_stat,
            exists=exists,
            expected_sha256=expected_sha256,
            expected_stat=expected_stat,
            before_replace_hook=before_replace_hook,
            staged_sha256=staged_sha256,
        )
        committed = True
        return len(data), post_stat
    except (PostCommitVerificationError, SwapRollbackError):
        committed = True
        raise
    finally:
        if not committed:
            try:
                os.unlink(tmp_name, dir_fd=parent_fd)
            except FileNotFoundError:
                pass
        os.close(parent_fd)
