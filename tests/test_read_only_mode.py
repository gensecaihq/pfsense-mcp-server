"""Boot tests for MCP_READ_ONLY mode.

Read-only mode filters the registered tool set in ``main()`` via
``apply_read_only_filter()``. Because that mutates the process-global ``mcp``
registry, the tests run it in fresh subprocesses so they can't pollute one
another or the rest of the suite.

Regression context, two bugs this guards against:
- The pre-FastMCP-3 code reached into the private ``mcp._tool_manager._tools``.
  FastMCP 3 removed ``_tool_manager``, so read-only mode raised ``AttributeError``.
- The replacement first ran the reduction (an ``asyncio.run``) at *import* time;
  on Python 3.11 that can deadlock against the import lock. The reduction now
  runs from ``main()`` after imports complete. These tests exercise both the
  filter result and a plain ``import pfsense_mcp_server.main`` staying trivial.
"""

import os
import subprocess
import sys
from pathlib import Path

# src-layout: the package is src/pfsense_mcp_server, so child interpreters need
# src/ on sys.path. pytest's `pythonpath = ["src"]` only patches the parent
# process — it is not inherited by `subprocess`.
_SRC_DIR = Path(__file__).resolve().parents[1] / "src"

# Env that lets pfsense_mcp_server.main import without a real pfSense (matches conftest values).
_BASE_ENV = {
    "PFSENSE_URL": "https://192.0.2.1",
    "PFSENSE_API_KEY": "test-key",
    "AUTH_METHOD": "api_key",
    "VERIFY_SSL": "false",
}

# A generous per-subprocess cap. Importing the app registers 327 tools and runs
# the read-only reduction; that takes ~1s. A hang means a real regression, and
# the timeout turns it into a fast, diagnostic failure instead of a stuck CI job.
_SUBPROC_TIMEOUT = 120


def _clean_env(read_only: bool, extra: dict | None = None) -> dict:
    """Minimal env for a hermetic child interpreter.

    Deliberately drops pytest-cov's subprocess-coverage injection
    (``COVERAGE_PROCESS_START`` / ``COV_CORE_*``): a boot test must exercise a
    plain interpreter, not one that auto-starts coverage via a ``.pth`` hook —
    that hook is the one thing that differs between a local run and CI's
    ``pytest --cov`` run, and it must not influence startup behavior.
    """
    env = {
        k: v
        for k, v in os.environ.items()
        if not (k.startswith("COV_CORE") or k == "COVERAGE_PROCESS_START")
    }
    env.update(_BASE_ENV)
    env["MCP_READ_ONLY"] = "true" if read_only else "false"
    env["PYTHONPATH"] = os.pathsep.join(
        [str(_SRC_DIR)] + ([env["PYTHONPATH"]] if env.get("PYTHONPATH") else [])
    )
    env.update(extra or {})
    return env


def _run(code: str, read_only: bool, extra: dict | None = None):
    return subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=_clean_env(read_only, extra),
        stdin=subprocess.DEVNULL,
        timeout=_SUBPROC_TIMEOUT,
    )


def test_import_is_trivial_in_read_only_mode():
    """Importing pfsense_mcp_server.main must not crash or hang even with MCP_READ_ONLY=true.

    Guards the FastMCP-3 AttributeError and the import-time asyncio deadlock:
    import now has no read-only side effect at all.
    """
    result = _run("import pfsense_mcp_server.main", read_only=True)
    assert result.returncode == 0, (
        "importing pfsense_mcp_server.main with MCP_READ_ONLY=true failed:\n" + result.stderr
    )
    assert "AttributeError" not in result.stderr


def test_filter_keeps_read_tools_and_drops_destructive():
    """apply_read_only_filter() keeps read-level tools and removes the rest."""
    code = (
        "import asyncio, pfsense_mcp_server.main\n"
        "removed = pfsense_mcp_server.main.apply_read_only_filter()\n"
        "from pfsense_mcp_server.server import mcp\n"
        "names = {t.name for t in asyncio.run(mcp.local_provider.list_tools())}\n"
        "assert 'search_firewall_rules' in names, 'read tool missing'\n"
        "assert 'delete_firewall_rule' not in names, 'destructive tool survived'\n"
        "print(removed, len(names))\n"
    )
    result = _run(code, read_only=True)
    assert result.returncode == 0, result.stderr
    removed, remaining = (int(x) for x in result.stdout.strip().splitlines()[-1].split())
    assert removed > 0
    # Read-only exposes the read subset only: fewer than the full set, non-empty.
    assert 0 < remaining < 332


def test_filter_is_noop_and_full_set_registered_without_read_only():
    """Without read-only, the filter removes nothing and all tools remain."""
    code = (
        "import asyncio, pfsense_mcp_server.main\n"
        "removed = pfsense_mcp_server.main.apply_read_only_filter()\n"
        "from pfsense_mcp_server.server import mcp\n"
        "total = len(asyncio.run(mcp.local_provider.list_tools()))\n"
        "print(removed, total)\n"
    )
    result = _run(code, read_only=False)
    assert result.returncode == 0, result.stderr
    removed, total = (int(x) for x in result.stdout.strip().splitlines()[-1].split())
    assert removed == 0
    assert total == 332


# ---------------------------------------------------------------------------
# MCP_ENABLE_LOG_FILES (removes get_log_file at startup when false)
# ---------------------------------------------------------------------------

_LOG_FILE_TOOL_CODE = (
    "import asyncio, pfsense_mcp_server.main\n"
    "pfsense_mcp_server.main.apply_read_only_filter()\n"
    "removed = pfsense_mcp_server.main.apply_log_files_filter()\n"
    "from pfsense_mcp_server.server import mcp\n"
    "names = {t.name for t in asyncio.run(mcp.local_provider.list_tools())}\n"
    "print(removed, 'get_log_file' in names)\n"
)


def test_log_files_tool_removed_when_disabled():
    result = _run(_LOG_FILE_TOOL_CODE, read_only=False, extra={"MCP_ENABLE_LOG_FILES": "false"})
    assert result.returncode == 0, result.stderr
    removed, present = result.stdout.strip().splitlines()[-1].split()
    assert removed == "1"
    assert present == "False"


def test_log_files_tool_present_by_default():
    result = _run(_LOG_FILE_TOOL_CODE, read_only=False, extra={"MCP_ENABLE_LOG_FILES": "true"})
    assert result.returncode == 0, result.stderr
    removed, present = result.stdout.strip().splitlines()[-1].split()
    assert removed == "0"
    assert present == "True"


def test_log_files_tool_survives_read_only_mode():
    """get_log_file is READ-classified: MCP_READ_ONLY=true must keep it."""
    result = _run(_LOG_FILE_TOOL_CODE, read_only=True)
    assert result.returncode == 0, result.stderr
    removed, present = result.stdout.strip().splitlines()[-1].split()
    assert removed == "0"
    assert present == "True"
