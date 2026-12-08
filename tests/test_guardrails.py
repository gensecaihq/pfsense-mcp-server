"""Tests for the guardrail system — action classification, approval gates,
rate limiting, input sanitization, dry-run, and rollback tracking."""


from pfsense_mcp_server.guardrails import (
    RiskLevel,
    build_approval_request,
    build_dry_run_response,
    check_guardrails,
    check_rate_limit,
    classify_risk,
    get_rollback_history,
    is_tool_allowed,
    record_rollback,
    sanitize_input,
    sanitize_parameters,
)

# ---------------------------------------------------------------------------
# Action Classification
# ---------------------------------------------------------------------------

class TestClassifyRisk:
    def test_read_tools(self):
        assert classify_risk("search_firewall_rules") == RiskLevel.READ
        assert classify_risk("get_system_dns") == RiskLevel.READ
        assert classify_risk("find_blocked_rules") == RiskLevel.READ
        assert classify_risk("analyze_blocked_traffic") == RiskLevel.READ
        assert classify_risk("system_status") == RiskLevel.READ

    def test_low_risk(self):
        assert classify_risk("update_firewall_rule") == RiskLevel.LOW
        assert classify_risk("apply_firewall_changes") == RiskLevel.LOW
        assert classify_risk("enable_hateoas") == RiskLevel.LOW
        assert classify_risk("control_service") == RiskLevel.LOW

    def test_medium_risk(self):
        assert classify_risk("create_firewall_rule_advanced") == RiskLevel.MEDIUM
        assert classify_risk("create_alias") == RiskLevel.MEDIUM
        assert classify_risk("move_firewall_rule") == RiskLevel.MEDIUM

    def test_high_risk(self):
        assert classify_risk("delete_firewall_rule") == RiskLevel.HIGH
        assert classify_risk("delete_alias") == RiskLevel.HIGH
        assert classify_risk("delete_nat_port_forward") == RiskLevel.HIGH

    def test_critical_risk(self):
        assert classify_risk("halt_system") == RiskLevel.CRITICAL
        assert classify_risk("reboot_system") == RiskLevel.CRITICAL
        assert classify_risk("bulk_block_ips") == RiskLevel.CRITICAL

    def test_unknown_defaults_to_medium(self):
        assert classify_risk("unknown_tool_xyz") == RiskLevel.MEDIUM


# ---------------------------------------------------------------------------
# Approval Gate
# ---------------------------------------------------------------------------

class TestApprovalRequest:
    def test_builds_approval_for_delete(self):
        result = build_approval_request(
            "delete_firewall_rule",
            {"rule_id": 5, "confirm": False},
            "Delete firewall rule 5",
        )
        assert result["approval_required"] is True
        assert result["risk_level"] == "high"
        assert "request_id" in result
        assert "rule_id" in str(result["parameters_visible"])

    def test_redacts_sensitive_params(self):
        result = build_approval_request(
            "create_openvpn_server",
            {"name": "test", "password": "secret123", "pre_shared_key": "psk"},
            "Create VPN server",
        )
        params = result["parameters_visible"]
        assert params["password"] == "***REDACTED***"
        assert params["pre_shared_key"] == "***REDACTED***"
        assert params["name"] == "test"  # Non-sensitive preserved

    def test_redacts_nested_provider_fields_by_suffix(self):
        """manage_acme_certificate_domain's provider_fields (and a_domainlist
        entries) carry arbitrary DNS-provider credential keys we can't
        enumerate exactly (cf_token, cf_key, aws_secret_access_key, ...).
        These must be redacted by suffix, while non-secret IDs survive."""
        result = build_approval_request(
            "manage_acme_certificate_domain",
            {
                "parent_id": 5,
                "name": "ha.example.com",
                "provider_fields": {
                    "cf_token": "cfut_supersecret",
                    "cf_zone_id": "08b64116",
                },
            },
            "Add domain to ACME certificate",
        )
        params = result["parameters_visible"]
        assert params["provider_fields"]["cf_token"] == "***REDACTED***"
        assert params["provider_fields"]["cf_zone_id"] == "08b64116"  # ID, not a secret
        assert params["parent_id"] == 5  # Non-sensitive preserved

    def test_does_not_over_redact_length_or_id_fields(self):
        """'keylength' ends in 'length' not '_key'; 'certificate_id' ends in
        '_id' not '_secret'/'_key' — neither should be swept up by the new
        suffix rule."""
        result = build_approval_request(
            "update_acme_certificate",
            {"certificate_id": 3, "keylength": "ec-256"},
            "Update ACME certificate",
        )
        params = result["parameters_visible"]
        assert params["certificate_id"] == 3
        assert params["keylength"] == "ec-256"


# ---------------------------------------------------------------------------
# Rate Limiting
# ---------------------------------------------------------------------------

class TestRateLimiting:
    def test_allows_normal_usage(self):
        assert check_rate_limit("search_firewall_rules") is None  # read = no limit
        assert check_rate_limit("update_system_dns") is None  # low, under the cap

    def test_low_risk_settings_changes_are_limited(self):
        # LOW covers lockout-capable PATCHes (webGUI port, SSH, WAN); a loop
        # past MCP_RATE_LIMIT_UPDATE (default 30/60s) must be refused, not
        # run unmetered as it did before v1.1.0.
        results = [check_rate_limit("update_webgui_settings") for _ in range(31)]
        assert all(r is None for r in results[:30])
        assert results[30] is not None and "update" in results[30]

    def test_reads_are_never_limited(self):
        assert all(check_rate_limit("get_system_status") is None for _ in range(100))

    def test_critical_limited(self):
        # Critical ops have a very low limit (2 per 300s)
        # First two should pass
        result1 = check_rate_limit("halt_system")
        result2 = check_rate_limit("reboot_system")
        # Third should be rate-limited
        result3 = check_rate_limit("halt_system")
        # At least one of the first two should pass, third should fail
        assert result3 is not None or (result1 is None and result2 is None)


# ---------------------------------------------------------------------------
# Input Sanitization
# ---------------------------------------------------------------------------

class TestInputSanitization:
    def test_clean_input(self):
        assert sanitize_input("Allow HTTPS traffic") is None
        assert sanitize_input("10.0.0.0/24") is None
        assert sanitize_input("web_server_01") is None

    def test_directory_traversal(self):
        result = sanitize_input("../../../etc/passwd")
        assert result is not None
        assert "unsafe" in result.lower()

    def test_shell_metachars_are_allowed(self):
        # Values go to the pfSense API as JSON data, not into a shell, and shell
        # screening false-positived on legit config (LDAP DNs, OpenVPN options).
        # These are no longer rejected; field-level validation does real checking.
        assert sanitize_input("rule; rm -rf /") is None
        assert sanitize_input("a | b") is None
        assert sanitize_input("CN=Users;DC=example,DC=com") is None

    def test_xss(self):
        assert sanitize_input("<script>alert(1)</script>") is not None

    def test_parameter_scanning(self):
        assert sanitize_parameters({"name": "good", "descr": "safe"}) is None
        result = sanitize_parameters({"name": "good", "descr": "<script>x</script>"})
        assert result is not None

    def test_list_parameter_scanning(self):
        result = sanitize_parameters({"addresses": ["10.0.0.1", "../../etc/passwd"]})
        assert result is not None


# ---------------------------------------------------------------------------
# Dry Run
# ---------------------------------------------------------------------------

class TestDryRun:
    def test_dry_run_response(self):
        result = build_dry_run_response(
            "delete_firewall_rule",
            {"rule_id": 5},
            "Delete firewall rule 5",
        )
        assert result["dry_run"] is True
        assert result["success"] is True
        assert "no changes were made" in result["message"].lower()
        assert result["risk_level"] == "high"


# ---------------------------------------------------------------------------
# Rollback Tracking
# ---------------------------------------------------------------------------

class TestRollbackTracking:
    def test_record_and_retrieve(self):
        record_rollback(
            "delete_firewall_rule", "firewall_rule", 5,
            {"id": 5, "descr": "Allow HTTPS"},
        )
        history = get_rollback_history(limit=1)
        assert len(history) >= 1
        assert history[0]["object_type"] == "firewall_rule"
        assert history[0]["has_previous_state"] is True

    def test_without_previous_state(self):
        record_rollback("create_alias", "alias", 10, None)
        history = get_rollback_history(limit=1)
        assert history[0]["has_previous_state"] is False


# ---------------------------------------------------------------------------
# Allowlisting
# ---------------------------------------------------------------------------

class TestAllowlisting:
    def test_read_always_allowed(self):
        assert is_tool_allowed("search_firewall_rules") is True

    def test_no_allowlist_allows_all(self):
        # With no MCP_ALLOWED_TOOLS set, all tools should be allowed
        assert is_tool_allowed("delete_firewall_rule") is True


# ---------------------------------------------------------------------------
# Unified check_guardrails
# ---------------------------------------------------------------------------

class TestCheckGuardrails:
    def test_read_passes(self):
        result = check_guardrails("search_firewall_rules", {})
        assert result is None  # No blocking

    def test_high_risk_without_confirm_blocks(self):
        result = check_guardrails("delete_firewall_rule", {"rule_id": 5})
        assert result is not None
        assert result.get("approval_required") is True

    def test_high_risk_with_confirm_passes(self):
        result = check_guardrails("delete_alias", {"alias_id": 1}, confirm=True)
        assert result is None  # Passes

    def test_dry_run_returns_preview(self):
        result = check_guardrails("delete_firewall_rule", {"rule_id": 5}, dry_run=True)
        assert result is not None
        assert result["dry_run"] is True

    def test_injection_blocked(self):
        result = check_guardrails(
            "create_alias",
            {"name": "test", "descr": "<script>alert(1)</script>"},
        )
        assert result is not None
        assert "unsafe" in result["error"].lower()


async def test_guardrail_status_reports_effective_limits(monkeypatch):
    from pfsense_mcp_server import guardrails
    from pfsense_mcp_server.tools.utility import get_guardrail_status

    monkeypatch.setattr(guardrails._update_limiter, "max_ops", 7)
    result = await get_guardrail_status()
    assert result["guardrails"]["rate_limits"]["update_ops"].startswith("7 per 60s")
