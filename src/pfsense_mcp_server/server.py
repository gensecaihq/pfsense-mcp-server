"""MCP server instance and API client singleton."""

import logging
import os
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv
from fastmcp import FastMCP

from .client import EnhancedPfSenseAPIClient
from .helpers import env_bool, max_log_lines
from .models import AuthMethod, PfSenseVersion

# Load environment variables from the clone-root .env file. This module lives
# at src/pfsense_mcp_server/server.py, so the repo root is three levels up.
# Only a real checkout (pyproject.toml beside it) is consulted: in an installed
# wheel that directory is inside the Python install, not a config location,
# and installed deployments configure via exported variables.
# load_dotenv does not override variables already exported in the environment.
project_root = Path(__file__).resolve().parents[2]
env_path = project_root / ".env"
if (project_root / "pyproject.toml").is_file():
    load_dotenv(dotenv_path=env_path)

# Validate MCP_MAX_LOG_LINES at startup: a bad value stops the server here
# instead of failing on the first log request.
_MAX_LOG_LINES = max_log_lines()

# Configure logging (LOG_LEVEL env var; unknown values fall back to INFO)
_log_level = os.getenv("LOG_LEVEL", "INFO").upper()
logging.basicConfig(
    level=_log_level if _log_level in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"} else logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# Version
VERSION = "1.2.0"

# Initialize FastMCP server
mcp = FastMCP(
    "pfSense Enhanced MCP Server",
    version=VERSION,
    instructions=(
        "You are managing a pfSense firewall via REST API v2. "
        "All destructive operations (delete, bulk block) require confirm=True. "
        "Object IDs are non-persistent array indices — they shift after deletions. "
        "Use verify_descr on update/delete to guard against stale IDs, or "
        "use find_object_by_field for stable lookups. "
        "Always call search/list tools before update/delete to get current IDs. "
        f"Log retrieval is capped at {_MAX_LOG_LINES} lines. Page size is capped at 200."
    ),
)

# Optional GCF (Graph Compact Format, https://gcformat.com) response encoding.
# Opt-in via RESPONSE_FORMAT=gcf: the record arrays these read tools return
# (firewall rules, aliases, DHCP leases, certificates, DNS records) are re-encoded
# as a single GCF block, cutting the token cost when the result crosses the LLM
# boundary. The middleware is conservative — GCF is used only when it is smaller
# than the JSON and a verified lossless round-trip, otherwise the JSON is kept — so
# no record is ever dropped or altered. Requires the optional ``gcf`` extra; a
# warning and JSON fallback if it is not installed.
if os.environ.get("RESPONSE_FORMAT", "").strip().lower() == "gcf":
    try:
        from gcf.fastmcp import GcfResponseMiddleware

        mcp.add_middleware(GcfResponseMiddleware())
        logger.info("GCF response encoding enabled (RESPONSE_FORMAT=gcf).")
    except ImportError:
        logger.warning(
            "RESPONSE_FORMAT=gcf is set but the optional 'gcf' extra is not "
            "installed (pip install 'gcf-python[fastmcp]==2.7.1', or "
            "pip install '.[gcf]' from a clone); using JSON."
        )

# Global API client
api_client: Optional[EnhancedPfSenseAPIClient] = None


def reset_api_client():
    """Reset the global API client singleton (call after close())."""
    global api_client
    api_client = None


def get_api_client() -> EnhancedPfSenseAPIClient:
    """Get or create enhanced API client"""
    global api_client
    if api_client is None:
        # Determine version. __members__ includes aliases (e.g. the
        # historical CE_26_03 name for Plus 26.03), so old configs keep working.
        pf_version = os.getenv("PFSENSE_VERSION", "CE_2_9_2")
        version = PfSenseVersion.__members__.get(pf_version)
        if version is None:
            raise ValueError(
                f"PFSENSE_VERSION='{pf_version}' is not recognized. "
                f"Valid options: {', '.join(PfSenseVersion.__members__.keys())}"
            )

        # Determine auth method
        auth_method_str = os.getenv("AUTH_METHOD", "api_key").lower()
        if auth_method_str == "basic":
            auth_method = AuthMethod.BASIC
        elif auth_method_str == "jwt":
            auth_method = AuthMethod.JWT
        else:
            auth_method = AuthMethod.API_KEY

        pfsense_url = os.getenv("PFSENSE_URL", "").strip()
        if not pfsense_url:
            raise ValueError(
                "PFSENSE_URL is not set. Copy .env.example to .env and configure it, "
                "or set the PFSENSE_URL environment variable."
            )

        api_key = (os.getenv("PFSENSE_API_KEY") or "").strip() or None
        if auth_method == AuthMethod.API_KEY and not api_key:
            logger.warning("PFSENSE_API_KEY is not set — API calls will fail with 401")

        try:
            api_timeout = int(os.getenv("API_TIMEOUT", "30"))
        except ValueError:
            api_timeout = 30

        api_client = EnhancedPfSenseAPIClient(
            host=pfsense_url,
            auth_method=auth_method,
            username=os.getenv("PFSENSE_USERNAME"),
            password=os.getenv("PFSENSE_PASSWORD"),
            api_key=api_key,
            verify_ssl=env_bool("VERIFY_SSL", True),
            ca_file=(os.getenv("PFSENSE_CA_FILE") or "").strip() or None,
            timeout=api_timeout,
            version=version,
            enable_hateoas=env_bool("ENABLE_HATEOAS", False),
        )
        logger.info(f"API client initialized for pfSense {version.value} at {pfsense_url}")
    return api_client
