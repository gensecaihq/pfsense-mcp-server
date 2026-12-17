"""Backward-compatible launcher for ``python -m src`` (pre-1.2 layout).

See ``src/main.py``; not part of the installed distribution.
"""

import runpy

runpy.run_module("src.main", run_name="__main__", alter_sys=True)
