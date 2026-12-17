"""Pre-src-layout workflows keep working from a clone.

MCP client configs written for releases up to 1.1.0 run ``python -m src.main``
(or ``python -m src``) with the repo root as cwd. ``src/main.py`` and
``src/__main__.py`` are shims for them; deliberately no PYTHONPATH here, which
is exactly how those old configs launch.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

_REPO_ROOT = Path(__file__).resolve().parents[1]
_ENV = {
    "PFSENSE_URL": "https://192.0.2.1",
    "PFSENSE_API_KEY": "test-key",
    "AUTH_METHOD": "api_key",
    "VERIFY_SSL": "false",
}


@pytest.mark.parametrize("module", ["src.main", "src"])
def test_legacy_module_launch(module):
    env = {
        k: v for k, v in os.environ.items()
        if k != "PYTHONPATH" and not (k.startswith("COV_CORE") or k == "COVERAGE_PROCESS_START")
    }
    env.update(_ENV)
    proc = subprocess.run(
        [sys.executable, "-m", module, "--help"],
        cwd=_REPO_ROOT, env=env, capture_output=True, text=True, timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert "pfSense MCP Server" in proc.stdout
    assert "DEPRECATED" in proc.stderr


def test_dotenv_loaded_from_clone_root():
    """server.py moved one level deeper with the src-layout; the documented
    clone-root .env must still be the one it loads."""
    from pfsense_mcp_server import server

    assert server.env_path == _REPO_ROOT / ".env"
