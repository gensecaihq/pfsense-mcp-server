"""Backward-compatible launcher for ``python -m src.main`` (pre-1.2 layout).

The package moved to ``src/pfsense_mcp_server`` (PR #100). MCP client configs
written for earlier releases run ``python -m src.main`` from a clone; this
shim keeps them working. It is not part of the installed distribution.

Use ``pfsense-mcp-server`` (installed) or
``PYTHONPATH=src python -m pfsense_mcp_server.main`` (from a clone) instead.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from pfsense_mcp_server.main import main  # noqa: E402

if __name__ == "__main__":
    # stderr only: stdout carries the MCP stdio protocol.
    print(
        "DEPRECATED: `python -m src.main` will be removed in a future release; "
        "use `pfsense-mcp-server` or `PYTHONPATH=src python -m pfsense_mcp_server.main`.",
        file=sys.stderr,
    )
    main()
