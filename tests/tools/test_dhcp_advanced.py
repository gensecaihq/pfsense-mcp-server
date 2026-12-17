"""Unit tests for DHCP address-pool and custom-option tools
(src/tools/dhcp_advanced.py).

Regression (#79): address pools and custom options are children of the
per-interface DHCPServer model, so PATCH and DELETE must carry parent_id.
"""

from pfsense_mcp_server.tools.dhcp_advanced import (
    create_dhcp_address_pool,
    delete_dhcp_address_pool,
    delete_dhcp_custom_option,
    update_dhcp_address_pool,
    update_dhcp_custom_option,
)
from tests.contract.schema import assert_payload_valid, capture_call


def _sent(mock_make_request) -> tuple[str, str, dict]:
    return capture_call(mock_make_request)


class TestUpdateDhcpAddressPool:
    async def test_explicit_interface_sent_as_parent_id(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {}}
        result = await update_dhcp_address_pool(pool_id=0, range_to="192.168.1.250", interface="lan")
        assert result["success"] is True
        assert result["fields_updated"] == ["range_to"]
        assert mock_make_request.call_count == 1  # no lookup needed
        method, endpoint, data = _sent(mock_make_request)
        assert (method, endpoint) == ("PATCH", "/services/dhcp_server/address_pool")
        assert data == {"range_to": "192.168.1.250", "parent_id": "lan", "id": 0}
        assert_payload_valid(mock_make_request)

    async def test_parent_id_looked_up(self, mock_client, mock_make_request):
        mock_make_request.side_effect = [
            {"data": [{"id": 1, "parent_id": "opt1"}]},
            {"data": {}},
        ]
        result = await update_dhcp_address_pool(pool_id=1, range_from="10.0.0.10")
        assert result["success"] is True
        _, _, data = _sent(mock_make_request)
        assert data["parent_id"] == "opt1"

    async def test_ambiguous_id_refused(self, mock_client, mock_make_request):
        mock_make_request.return_value = {
            "data": [{"id": 0, "parent_id": "lan"}, {"id": 0, "parent_id": "opt1"}]
        }
        result = await update_dhcp_address_pool(pool_id=0, range_from="10.0.0.10")
        assert result["success"] is False
        assert "ambiguous" in result["error"]
        assert mock_make_request.call_count == 1  # never sent the PATCH

    async def test_not_found(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": []}
        result = await update_dhcp_address_pool(pool_id=9, range_from="10.0.0.10")
        assert result["success"] is False
        assert "not found" in result["error"]


class TestDeleteDhcpAddressPool:
    async def test_sends_parent_id(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {}}
        result = await delete_dhcp_address_pool(pool_id=2, interface="lan", confirm=True)
        assert result["success"] is True
        method, endpoint, data = _sent(mock_make_request)
        assert (method, endpoint) == ("DELETE", "/services/dhcp_server/address_pool")
        assert data == {"parent_id": "lan", "id": 2}


class TestCreateDhcpAddressPool:
    async def test_payload_matches_contract(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {}}
        result = await create_dhcp_address_pool(
            parent_id="lan", range_from="192.168.1.200", range_to="192.168.1.220"
        )
        assert result["success"] is True
        assert_payload_valid(mock_make_request, require_create=True)


class TestUpdateDhcpCustomOption:
    async def test_explicit_interface_sent_as_parent_id(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {}}
        result = await update_dhcp_custom_option(option_id=0, value="10.0.0.1", interface="lan")
        assert result["success"] is True
        method, endpoint, data = _sent(mock_make_request)
        assert (method, endpoint) == ("PATCH", "/services/dhcp_server/custom_option")
        assert data == {"value": "10.0.0.1", "parent_id": "lan", "id": 0}
        assert_payload_valid(mock_make_request)

    async def test_parent_id_looked_up(self, mock_client, mock_make_request):
        mock_make_request.side_effect = [
            {"data": [{"id": 3, "parent_id": "lan"}]},
            {"data": {}},
        ]
        result = await update_dhcp_custom_option(option_id=3, number=66)
        assert result["success"] is True
        _, _, data = _sent(mock_make_request)
        assert data["parent_id"] == "lan"


class TestDeleteDhcpCustomOption:
    async def test_sends_parent_id(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {}}
        result = await delete_dhcp_custom_option(option_id=1, interface="opt1", confirm=True)
        assert result["success"] is True
        method, endpoint, data = _sent(mock_make_request)
        assert (method, endpoint) == ("DELETE", "/services/dhcp_server/custom_option")
        assert data == {"parent_id": "opt1", "id": 1}
