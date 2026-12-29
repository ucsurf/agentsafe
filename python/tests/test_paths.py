from __future__ import annotations

import os
import sys

import pytest

from agentsafe import UnsafePathError, safe_join, safe_open
from conftest import CASES

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="symlinks need privileges on Windows")


@pytest.fixture
def base(tmp_path):
    root = tmp_path / "allowed"
    (root / "sub").mkdir(parents=True)
    (root / "sub" / "file.txt").write_text("inside")
    (root / "notes.txt").write_text("notes")
    return root


@pytest.mark.parametrize("case", CASES["paths"], ids=lambda c: repr(c["parts"]))
def test_path_cases(base, case):
    if case["ok"]:
        result = safe_join(base, *case["parts"])
        assert os.path.commonpath([os.path.realpath(base), result]) == os.path.realpath(base)
    else:
        with pytest.raises(UnsafePathError):
            safe_join(base, *case["parts"])


def test_prefix_collision(tmp_path, base):
    # GHSA-hc55-p739-j48w / CVE-2025-53110: "/tmp/allowed_evil" passed a
    # startswith("/tmp/allowed") check. Here the sibling must stay out.
    sibling = tmp_path / "allowed_evil"
    sibling.mkdir()
    (sibling / "secret.txt").write_text("x")
    with pytest.raises(UnsafePathError):
        safe_join(base, "../allowed_evil/secret.txt")


@posix_only
def test_symlink_escape(tmp_path, base):
    # GHSA-q66q-fx2p-7w4m / CVE-2025-53109: a symlink inside the allowed
    # directory pointed outside it.
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.txt").write_text("secret")
    os.symlink(outside, base / "link")
    with pytest.raises(UnsafePathError):
        safe_join(base, "link", "secret.txt")
    with pytest.raises(UnsafePathError):
        safe_open(base, "link", "secret.txt")


@posix_only
def test_dangling_symlink_to_outside_for_write(tmp_path, base):
    os.symlink(tmp_path / "created-by-attacker.txt", base / "new.txt")
    with pytest.raises(UnsafePathError):
        safe_join(base, "new.txt")
    with pytest.raises(UnsafePathError):
        safe_open(base, "new.txt", mode="w")
    assert not (tmp_path / "created-by-attacker.txt").exists()


@posix_only
def test_symlink_inside_base_is_allowed_by_join_refused_by_open(base):
    os.symlink(base / "sub", base / "alias")
    assert safe_join(base, "alias", "file.txt") == os.path.realpath(base / "sub" / "file.txt")
    with pytest.raises(UnsafePathError):
        safe_open(base, "alias", "file.txt")


def test_symlinked_base_is_resolved(tmp_path, base):
    if sys.platform == "win32":
        pytest.skip("symlinks need privileges on Windows")
    link = tmp_path / "base-link"
    os.symlink(base, link)
    assert safe_join(link, "notes.txt") == os.path.realpath(base / "notes.txt")


def test_safe_open_read_write(base):
    with safe_open(base, "sub", "file.txt") as fh:
        assert fh.read() == "inside"
    with safe_open(base, "sub", "new.txt", mode="w") as fh:
        fh.write("hello")
    assert (base / "sub" / "new.txt").read_text() == "hello"
    with safe_open(base, "sub", "new.txt", mode="rb") as fh:
        assert fh.read() == b"hello"


def test_safe_open_rejects_directory_and_base(base):
    with pytest.raises(UnsafePathError):
        safe_open(base, "sub")
    with pytest.raises(UnsafePathError):
        safe_open(base, "")


def test_safe_open_rejects_traversal(base):
    with pytest.raises(UnsafePathError):
        safe_open(base, "../x")


def test_base_must_exist(tmp_path):
    with pytest.raises(UnsafePathError):
        safe_join(tmp_path / "missing", "a")


def test_bad_mode(base):
    with pytest.raises(ValueError):
        safe_open(base, "notes.txt", mode="rw")
