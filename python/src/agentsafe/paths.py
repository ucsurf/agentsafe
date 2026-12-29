"""safe_join and safe_open: keep file tools inside one directory."""

from __future__ import annotations

import errno
import os
import re
import stat
from typing import IO, Any

from .errors import UnsafePathError

_DRIVE = re.compile(r"^[A-Za-z]:")
_IS_WINDOWS = os.name == "nt"
_HAS_DIRFD = os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")


def _check_part(part: str) -> None:
    if not isinstance(part, str):
        raise TypeError("path parts must be str")
    if "\x00" in part:
        raise UnsafePathError("path contains a NUL byte")
    if "\\" in part:
        raise UnsafePathError("backslashes are not allowed in path parts")
    if part.startswith("/"):
        raise UnsafePathError("absolute paths are not allowed")
    if _DRIVE.match(part):
        raise UnsafePathError("drive-letter paths are not allowed")
    if _IS_WINDOWS and ":" in part:
        raise UnsafePathError("colons are not allowed in path parts on Windows")
    if any(comp == ".." for comp in part.split("/")):
        raise UnsafePathError("'..' is not allowed in path parts")


def _base_real(base: str | os.PathLike[str]) -> str:
    real = os.path.realpath(os.fspath(base))
    if not os.path.isdir(real):
        raise UnsafePathError(f"base is not a directory: {os.fspath(base)!r}")
    return real


def safe_join(base: str | os.PathLike[str], *parts: str) -> str:
    """Join untrusted relative parts onto base and return the resolved path.

    Rejects absolute paths, '..', NUL bytes, backslashes and drive or UNC
    prefixes, then resolves symlinks and checks that the result is base itself
    or below it. The check compares path components, not string prefixes, so
    /srv/data does not accept /srv/data-old.

    The answer is only true at the moment it is computed. Another process that
    can write inside base may swap a directory for a symlink afterwards; use
    safe_open to open files without following symlinks.
    """
    for part in parts:
        _check_part(part)
    root = _base_real(base)
    real = os.path.realpath(os.path.join(root, *parts))
    if os.path.commonpath([root, real]) != root:
        raise UnsafePathError("path resolves outside the base directory")
    return real


_MODE_FLAGS = {
    "r": os.O_RDONLY,
    "w": os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
    "a": os.O_WRONLY | os.O_CREAT | os.O_APPEND,
    "x": os.O_WRONLY | os.O_CREAT | os.O_EXCL,
}


def _flags_for(mode: str) -> int:
    kind = mode.replace("b", "").replace("t", "")
    plus = "+" in kind
    kind = kind.replace("+", "")
    if kind not in _MODE_FLAGS or len(kind) != 1:
        raise ValueError(f"unsupported mode: {mode!r}")
    flags = _MODE_FLAGS[kind]
    if plus:
        flags = (flags & ~(os.O_RDONLY | os.O_WRONLY)) | os.O_RDWR
    flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_BINARY", 0)
    return flags


def safe_open(
    base: str | os.PathLike[str],
    *parts: str,
    mode: str = "r",
    perms: int = 0o600,
    encoding: str | None = None,
    newline: str | None = None,
) -> IO[Any]:
    """Open a file below base without following symlinks.

    On systems with openat (Linux, macOS, BSD) every directory on the way is
    opened with O_NOFOLLOW relative to the previous one, so swapping a
    directory for a symlink after the check makes the open fail instead of
    escaping. Symlinks below base are refused even if they point inside it.
    Only regular files are returned. On Windows this falls back to safe_join
    followed by a normal open, which has the race described in safe_join.
    """
    flags = _flags_for(mode)
    if "b" not in mode and encoding is None:
        encoding = "utf-8"
    for part in parts:
        _check_part(part)
    root = _base_real(base)
    joined = os.path.normpath(os.path.join(root, *parts))
    if os.path.commonpath([root, joined]) != root:
        raise UnsafePathError("path resolves outside the base directory")
    rel = os.path.relpath(joined, root)
    comps = [] if rel == "." else rel.split(os.sep)
    if not comps:
        raise UnsafePathError("path refers to the base directory itself")
    if not _HAS_DIRFD:
        safe_join(root, *parts)
        fd = os.open(joined, flags, perms)
    else:
        dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        dfd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
        try:
            for comp in comps[:-1]:
                nfd = os.open(comp, dir_flags, dir_fd=dfd)
                os.close(dfd)
                dfd = nfd
            fd = os.open(comps[-1], flags | os.O_NOFOLLOW, perms, dir_fd=dfd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR, getattr(errno, "EMLINK", -1)):
                raise UnsafePathError("a symlink or non-directory is in the way") from exc
            raise
        finally:
            os.close(dfd)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise UnsafePathError("not a regular file")
        return os.fdopen(fd, mode, encoding=encoding, newline=newline)
    except BaseException:
        os.close(fd)
        raise
