"""Port ranges reach the wire as ``a:b`` (issue #106).

REST API v2 rejects ``49152-65535`` with PORT_FIELD_INVALID and accepts only the
``a:b`` form, while the MCP validator used to accept only ``a-b`` — so no port
range could be created at all. Both forms are now accepted and normalised.
"""

import pytest

from pfsense_mcp_server.helpers import (
    normalize_port_value,
    validate_alias_addresses,
    validate_port_value,
)
from pfsense_mcp_server.tools.aliases import (
    create_alias,
    manage_alias_addresses,
    update_alias,
)
from pfsense_mcp_server.tools.firewall import (
    create_firewall_rule_advanced,
    update_firewall_rule,
)
from pfsense_mcp_server.tools.nat import (
    create_nat_port_forward,
    update_nat_port_forward,
)


def _sent(mock_make_request):
    call = mock_make_request.call_args
    return call.kwargs.get("data") or call[1].get("data")


class TestPortHelpers:
    @pytest.mark.parametrize("value", ["49152:65535", "1024:65535", "80:443", "1:1"])
    def test_colon_range_accepted(self, value):
        assert validate_port_value(value) is None

    @pytest.mark.parametrize("value", ["49152-65535", "80-443"])
    def test_dash_range_still_accepted(self, value):
        assert validate_port_value(value) is None

    @pytest.mark.parametrize("value", ["443:80", "443-80"])
    def test_reversed_range_rejected(self, value):
        assert "range start must be <= range end" in validate_port_value(value)

    @pytest.mark.parametrize("value", ["0:80", "80:70000", "80-70000"])
    def test_out_of_bounds_rejected(self, value):
        assert "port numbers must be" in validate_port_value(value)

    @pytest.mark.parametrize("value", ["80:443:8080", "80-443:8080", "80:", ":80"])
    def test_malformed_rejected(self, value):
        assert validate_port_value(value) is not None

    @pytest.mark.parametrize(
        "value, expected",
        [
            ("49152-65535", "49152:65535"),
            (" 1024-2048 ", "1024:2048"),
            ("49152:65535", "49152:65535"),
            ("443", "443"),
            ("web_ports", "web_ports"),
            ("10.0.0.1-10.0.0.5", "10.0.0.1-10.0.0.5"),  # IP range: not a port range
            ("", ""),
            (None, None),
        ],
    )
    def test_normalize(self, value, expected):
        assert normalize_port_value(value) == expected

    def test_port_alias_accepts_colon_range(self):
        assert validate_alias_addresses("port", ["443", "49152:65535", "80-8080"]) is None


class TestFirewallRulePortRanges:
    @pytest.mark.parametrize("given", ["49152-65535", "49152:65535"])
    async def test_create_sends_colon_range(self, mock_client, mock_make_request, given):
        mock_make_request.return_value = {"data": {"id": 5}}
        result = await create_firewall_rule_advanced(
            interface="wan", rule_type="pass", protocol="udp",
            source="any", destination="any",
            source_port="1024-2048", destination_port=given,
        )
        assert result["success"] is True, result
        data = _sent(mock_make_request)
        assert data["destination_port"] == "49152:65535"
        assert data["source_port"] == "1024:2048"

    async def test_update_sends_colon_range(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {"id": 3}}
        result = await update_firewall_rule(
            rule_id=3, destination_port="49152-65535", source_port="10:20",
        )
        assert result["success"] is True, result
        data = _sent(mock_make_request)
        assert data["destination_port"] == "49152:65535"
        assert data["source_port"] == "10:20"

    async def test_single_port_and_alias_unchanged(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {"id": 5}}
        await create_firewall_rule_advanced(
            interface="wan", rule_type="pass", protocol="tcp",
            source="any", destination="any",
            source_port="web_ports", destination_port="443",
        )
        data = _sent(mock_make_request)
        assert data["destination_port"] == "443"
        assert data["source_port"] == "web_ports"


class TestNatPortRanges:
    @pytest.mark.parametrize("given", ["8080-8090", "8080:8090"])
    async def test_create_sends_colon_range(self, mock_client, mock_make_request, given):
        mock_make_request.return_value = {"data": {"id": 1}}
        result = await create_nat_port_forward(
            interface="wan", protocol="tcp", destination="wanip",
            destination_port=given, target="192.168.1.50", local_port="8080",
        )
        assert result["success"] is True, result
        data = _sent(mock_make_request)
        assert data["destination_port"] == "8080:8090"
        assert data["local_port"] == "8080"

    async def test_update_sends_colon_range(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {"id": 1}}
        result = await update_nat_port_forward(port_forward_id=1, destination_port="8080-8090")
        assert result["success"] is True, result
        assert _sent(mock_make_request)["destination_port"] == "8080:8090"


class TestPortAliasRanges:
    @pytest.mark.parametrize("given", ["49152-65535", "49152:65535"])
    async def test_create_sends_colon_range(self, mock_client, mock_make_request, given):
        mock_make_request.return_value = {"data": {"id": 2}}
        result = await create_alias(
            name="high_ports", alias_type="port", addresses=["443", given],
        )
        assert result["success"] is True, result
        assert _sent(mock_make_request)["address"] == ["443", "49152:65535"]

    async def test_update_sends_colon_range(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {"id": 2}}
        result = await update_alias(alias_id=2, addresses=["10000-20000"])
        assert result["success"] is True, result
        assert _sent(mock_make_request)["address"] == ["10000:20000"]

    async def test_add_sends_colon_range(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {"id": 2}}
        result = await manage_alias_addresses(
            alias_id=2, action="add", addresses=["10000-20000"],
        )
        assert result["success"] is True, result
        assert _sent(mock_make_request)["address"] == ["10000:20000"]

    async def test_host_alias_ip_range_untouched(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {"id": 2}}
        await update_alias(alias_id=2, addresses=["10.0.0.1-10.0.0.5"])
        assert _sent(mock_make_request)["address"] == ["10.0.0.1-10.0.0.5"]
