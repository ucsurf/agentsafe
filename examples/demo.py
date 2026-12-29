"""Run from the repository root: python examples/demo.py (needs python/src on the path)."""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python" / "src"))

from agentsafe import (  # noqa: E402
    AgentSafeError,
    check_origin_host,
    check_url,
    new_session_id,
    safe_join,
    validate_session_id,
)

for url in [
    "http://169.254.169.254/latest/meta-data/",
    "http://2130706433/",
    "http://[::ffff:10.0.0.1]/",
    "http://[64:ff9b::a9fe:a9fe]/",
    "http://metadata.google.internal/",
    "file:///etc/passwd",
    "http://user:pw@example.com/",
]:
    try:
        check_url(url)
        print("allowed ", url)
    except AgentSafeError as exc:
        print(f"{type(exc).__name__}: {exc}")

with tempfile.TemporaryDirectory() as base:
    for part in ["notes/today.md", "../../etc/passwd", "/etc/passwd", "C:\\Windows\\win.ini"]:
        try:
            safe_join(base, part)
            print("allowed ", repr(part))
        except AgentSafeError as exc:
            print(f"{type(exc).__name__}: {part!r}: {exc}")

hosts = ["localhost:8000", "127.0.0.1:8000"]
for headers in [
    {"host": "localhost:8000"},
    {"host": "attacker.example:8000", "origin": "http://attacker.example:8000"},
    {"host": "localhost:8000", "origin": "https://evil.example"},
]:
    r = check_origin_host(headers, hosts)
    print(r.status, r.reason, headers)

sid = new_session_id()
print("new session id:", len(sid), "chars, valid =", validate_session_id(sid))
print("'../../x' valid =", validate_session_id("../../x"))
