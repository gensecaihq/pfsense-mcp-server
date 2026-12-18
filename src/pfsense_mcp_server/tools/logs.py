"""Log analysis tools for pfSense MCP server."""

from datetime import datetime, timezone
from typing import Dict, Optional

import httpx
from mcp.types import ToolAnnotations

from ..helpers import (
    VALID_LOG_TYPES,
    parse_filterlog_entry,
    safe_log_lines,
    validate_ip_address,
)
from ..models import QueryFilter
from ..server import get_api_client, logger, mcp

# Known pfSense REST API bug: log endpoints load the entire log file into
# memory before applying the limit parameter. On firewalls with large logs
# this causes PHP to exceed its 512 MB memory limit, killing the request.
# Connection-level errors (ReadError, RemoteProtocolError, timeout) are the
# typical symptoms. We catch them here and return a helpful message instead
# of a raw traceback.
#
# Upstream tracking:
#   Issue: https://github.com/jaredhendrickson13/pfsense-api/issues/806
#   Fix:   https://github.com/jaredhendrickson13/pfsense-api/pull/860
#
# TODO(pfsense-log-oom-workaround, pfSense-pkg-RESTAPI#860): remove after
# first release containing the upstream fix.
_LOG_OOM_ERROR = {
    "success": False,
    "error": (
        "The pfSense REST API log endpoint crashed or timed out - likely due "
        "to a known server-side bug where the API loads the entire log file "
        "into memory (512 MB PHP limit) before applying the requested limit. "
        "This is an upstream issue in the pfSense REST API package, not the "
        "MCP server (tracking: pfSense-pkg-RESTAPI#806, fix in PR #860). "
        "Workaround: use get_log_file, which tails the log file server-side, "
        "or review logs directly on the pfSense box via "
        "SSH ('tail -50 /var/log/filter.log') or the web UI "
        "(Status > System Logs > Firewall)."
    ),
}


def _is_oom_error(exc: Exception) -> bool:
    """Return True if the exception looks like a server-side OOM crash.

    Only matches read-phase failures (the server accepted the connection and
    started processing, then died). Connect-phase and pool errors are *not*
    matched because they indicate network / client issues, not a server OOM.

    TODO(pfsense-log-oom-workaround, pfSense-pkg-RESTAPI#860): remove after
    first release containing the upstream fix.
    """
    return isinstance(exc, (
        httpx.ReadError,
        httpx.RemoteProtocolError,
        httpx.ReadTimeout,
    ))


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))
async def get_firewall_log(
    lines: int = 20,
    action_filter: Optional[str] = None,
    interface: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    destination_port: Optional[str] = None,
    protocol: Optional[str] = None,
) -> Dict:
    """Get firewall log entries with optional filtering

    WARNING (tracked by upstream PR #860): this endpoint may fail on firewalls
    with large log files due to a known pfSense REST API bug (server-side OOM
    at the 512 MB PHP limit). If it fails, suggest reviewing logs via SSH or
    the pfSense web UI instead.

    Args:
        lines: Number of log lines to retrieve (default 20, max set by MCP_MAX_LOG_LINES, default 50)
        action_filter: Filter by action (pass, block, reject)
        interface: Filter by interface (wan, lan, etc.)
        source_ip: Filter by source IP address
        destination_ip: Filter by destination IP address
        destination_port: Filter by destination port
        protocol: Filter by protocol (tcp, udp, icmp)
    """
    client = get_api_client()
    try:
        # Do not use the API's text__contains filter here. On pfSense 2.8.1 it
        # can return an old, non-chronological log slice instead of filtering
        # the current stream. Fetch the newest window and filter it locally.
        safe_lines = safe_log_lines(lines)
        logs = await client.get_firewall_logs(
            lines=safe_lines,
        )

        # Client-side filtering using parsed filterlog fields for precision.
        # Falls back to substring matching for lines that cannot be parsed.
        entries = logs.get("data") or []
        if entries:
            def _matches(entry):
                text = entry.get("text", "")
                parsed = parse_filterlog_entry(text)
                if parsed:
                    if action_filter and parsed.get("action", "").lower() != action_filter.lower():
                        return False
                    if interface and parsed.get("interface", "").lower() != interface.lower():
                        return False
                    if source_ip and parsed.get("src_ip", "") != source_ip:
                        return False
                    if destination_ip and parsed.get("dst_ip", "") != destination_ip:
                        return False
                    if destination_port and parsed.get("dst_port", "") != destination_port:
                        return False
                    if protocol and parsed.get("protocol", "").lower() != protocol.lower():
                        return False
                else:
                    # Fallback: raw text substring match for non-filterlog lines
                    if action_filter and action_filter.lower() not in text.lower():
                        return False
                    if interface and interface.lower() not in text.lower():
                        return False
                    if source_ip and source_ip not in text:
                        return False
                    if destination_ip and destination_ip not in text:
                        return False
                    if destination_port and destination_port not in text:
                        return False
                    if protocol and protocol.lower() not in text.lower():
                        return False
                return True
            entries = [e for e in entries if _matches(e)]
            logs["data"] = entries

        return {
            "success": True,
            "lines_requested": safe_lines,
            "filters_applied": {
                "action": action_filter,
                "interface": interface,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "destination_port": destination_port,
                "protocol": protocol,
            },
            "count": len(logs.get("data") or []),
            "log_entries": logs.get("data") or [],
            "links": client.extract_links(logs),
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
    except Exception as e:
        if _is_oom_error(e):
            logger.error("Log endpoint OOM/timeout: %s", e)
            return _LOG_OOM_ERROR
        logger.error(f"Failed to get firewall log: {e}")
        return {"success": False, "error": str(e)}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))
async def analyze_blocked_traffic(
    limit: int = 20,
    group_by_source: bool = True
) -> Dict:
    """Analyze blocked traffic patterns from firewall logs.

    Retrieves recent blocked log entries and groups them by source IP,
    showing hit counts, destination IPs, and a simple threat score.
    Firewall logs are raw text — IPs are extracted via pattern matching.

    WARNING (tracked by upstream PR #860): this endpoint may fail on firewalls
    with large log files due to a known pfSense REST API bug (server-side OOM
    at the 512 MB PHP limit). If it fails, suggest reviewing logs via SSH or
    the pfSense web UI instead.

    Args:
        limit: Number of recent raw log entries to fetch and analyze (max set by MCP_MAX_LOG_LINES, default 50);
            this is not a guaranteed number of blocked entries
        group_by_source: Group results by source IP with threat scoring
    """
    client = get_api_client()
    try:
        # The client fetches a newest window and filters parsed actions locally
        # to avoid pfSense 2.8.1's stale text__contains behavior.
        safe_limit = safe_log_lines(limit)
        logs = await client.get_blocked_traffic_logs(lines=safe_limit)
        log_data = logs.get("data") or []

        if group_by_source:
            # Parse structured fields from the raw filterlog CSV format.
            # This correctly extracts src_ip/dst_ip by field position rather
            # than fragile regex ordering, and supports both IPv4 and IPv6.

            source_stats: dict = {}
            for entry in log_data:
                text = entry.get("text", "")
                parsed = parse_filterlog_entry(text)
                src_ip = parsed.get("src_ip", "unknown") if parsed else "unknown"
                dst_ip = parsed.get("dst_ip") if parsed else None

                if src_ip not in source_stats:
                    source_stats[src_ip] = {
                        "count": 0,
                        "destinations": set(),
                        "sample_line": "",
                    }

                source_stats[src_ip]["count"] += 1
                if dst_ip:
                    source_stats[src_ip]["destinations"].add(dst_ip)
                if not source_stats[src_ip]["sample_line"]:
                    source_stats[src_ip]["sample_line"] = text[:200]

            # Convert sets to lists and add threat score (0-10 heuristic: count/5, capped)
            for stats in source_stats.values():
                stats["destinations"] = sorted(stats["destinations"])
                stats["threat_score"] = round(min(10, stats["count"] / 5), 1)

            sorted_sources = sorted(
                source_stats.items(),
                key=lambda x: x[1]["count"],
                reverse=True
            )

            analysis = {
                "grouped_by": "source_ip",
                "total_unique_sources": len(source_stats),
                "top_sources": dict(sorted_sources[:20])
            }
        else:
            analysis = {
                "grouped_by": "none",
                "raw_entries": log_data
            }

        return {
            "success": True,
            "entries_analyzed_limit": safe_limit,
            "total_entries_analyzed": len(log_data),
            "analysis": analysis,
            "links": client.extract_links(logs),
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
    except Exception as e:
        if _is_oom_error(e):
            logger.error("Log endpoint OOM/timeout: %s", e)
            return _LOG_OOM_ERROR
        logger.error(f"Failed to analyze blocked traffic: {e}")
        return {"success": False, "error": str(e)}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))
async def get_log_file(
    log_file: str,
    lines: int = 100,
    grep: Optional[str] = None,
) -> Dict:
    """Read the newest lines from a pfSense log file (dhcpd, filter, resolver, system, auth).

    Reads the plain-text log file server-side with tail (and grep when a
    pattern is given), so it works for log types the REST API log endpoints
    don't expose (notably resolver) and avoids the known server-side OOM bug
    on /status/logs/ endpoints.

    Args:
        log_file: Which log to read (dhcpd, filter, resolver, system, auth)
        lines: Number of newest lines to return (default 100, max 1000)
        grep: Optional fixed-string filter applied before tail, so the newest
            matching lines are returned rather than matches within the newest
            lines
    """
    client = get_api_client()
    try:
        result = await client.read_log_file(log_file=log_file, lines=lines, grep=grep)
        # _make_request hands back response.json() verbatim, so a body that
        # isn't a JSON object (anything in front of the API answering 200 with
        # a bare string) must not blow up on .get().
        data = result.get("data", result) if isinstance(result, dict) else result
        if isinstance(data, dict):
            output = data.get("output") or ""
            result_code = data.get("result_code")
        else:
            output, result_code = data, None

        # The command sink merges stderr into `output` (Command appends
        # `2>&1`), so a non-zero exit means `output` holds an error message
        # rather than log lines — reporting that as a successful read would
        # hand the caller the error text as if it were log content. The one
        # non-zero status that isn't a failure is grep's exit 1: the pattern
        # simply matched nothing, which is an empty result.
        no_match = bool(grep) and result_code == client.GREP_NO_MATCH_EXIT
        if result_code not in (None, 0) and not no_match:
            return {
                "success": False,
                "log_file": log_file,
                "result_code": result_code,
                "error": output or f"Log read failed with exit code {result_code}.",
            }

        return {
            "success": True,
            "log_file": log_file,
            "lines_requested": client.clamp_log_file_lines(lines),
            "grep": grep,
            "output": "" if no_match else output,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    except ValueError as e:
        return {"success": False, "error": str(e)}
    except Exception as e:
        logger.error(f"Failed to read log file '{log_file}': {e}")
        return {"success": False, "error": str(e)}


@mcp.tool(annotations=ToolAnnotations(readOnlyHint=True, destructiveHint=False))
async def search_logs_by_ip(
    ip_address: str,
    log_type: str = "firewall",
    lines: int = 50,
) -> Dict:
    """Search logs for activity related to a specific IP address

    WARNING (tracked by upstream PR #860): this endpoint may fail on firewalls
    with large log files due to a known pfSense REST API bug (server-side OOM
    at the 512 MB PHP limit). If it fails, suggest reviewing logs via SSH or
    the pfSense web UI instead.

    Args:
        ip_address: IP address to search for
        log_type: Type of logs to search (firewall, system, etc.)
        lines: Number of newest raw log lines to search (default 50, max set by MCP_MAX_LOG_LINES, default 50);
            no match does not prove there was no older activity
    """
    # Validate IP address format
    try:
        validate_ip_address(ip_address)
    except ValueError as e:
        return {"success": False, "error": str(e)}

    client = get_api_client()
    try:
        safe_lines = safe_log_lines(lines)
        if log_type == "firewall":
            # The client fetches the newest window and filters locally because
            # server-side text__contains can return stale records on pfSense 2.8.1.
            logs = await client.get_logs_by_ip(ip_address, lines=safe_lines)
        else:
            # Validate log_type against allowlist to prevent path traversal
            if log_type not in VALID_LOG_TYPES:
                return {
                    "success": False,
                    "error": f"Invalid log_type '{log_type}'. Must be one of: {', '.join(sorted(VALID_LOG_TYPES))}",
                }
            # Non-firewall log models may have a 'message' field
            filters = [QueryFilter("text", ip_address, "contains")]
            logs = await client.get_logs(
                log_type=log_type,
                lines=safe_lines,
                filters=filters,
            )

        log_entries = logs.get("data") or []

        # Pattern analysis on raw text lines
        # Firewall log entries are raw text; we search for keywords
        if log_type == "firewall" and log_entries:
            patterns = {
                "total_entries": len(log_entries),
                "blocked_count": 0,
                "allowed_count": 0,
            }

            for entry in log_entries:
                text = entry.get("text", "").lower()
                if "block" in text or "reject" in text:
                    patterns["blocked_count"] += 1
                elif "pass" in text:
                    patterns["allowed_count"] += 1
        else:
            patterns = None

        return {
            "success": True,
            "ip_address": ip_address,
            "log_type": log_type,
            "total_entries": len(log_entries),
            "patterns": patterns,
            "log_entries": log_entries,
            "links": client.extract_links(logs),
            "timestamp": datetime.now(timezone.utc).isoformat()
        }
    except Exception as e:
        if _is_oom_error(e):
            logger.error("Log endpoint OOM/timeout: %s", e)
            return _LOG_OOM_ERROR
        logger.error(f"Failed to search logs by IP: {e}")
        return {"success": False, "error": str(e)}
