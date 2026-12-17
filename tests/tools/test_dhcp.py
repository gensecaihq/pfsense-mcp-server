"""Unit tests for DHCP tools (src/pfsense_mcp_server/tools/dhcp.py)."""

from pfsense_mcp_server.tools.dhcp import (
    create_dhcp_static_mapping,
    delete_dhcp_static_mapping,
    get_dhcp_server_config,
    search_dhcp_leases,
    search_dhcp_static_mappings,
    update_dhcp_server_config,
    update_dhcp_static_mapping,
)

_search_dhcp_leases = search_dhcp_leases
_search_dhcp_static_mappings = search_dhcp_static_mappings
_create_dhcp_static_mapping = create_dhcp_static_mapping
_update_dhcp_static_mapping = update_dhcp_static_mapping
_delete_dhcp_static_mapping = delete_dhcp_static_mapping
_get_dhcp_server_config = get_dhcp_server_config
_update_dhcp_server_config = update_dhcp_server_config


# ---------------------------------------------------------------------------
# search_dhcp_leases — includes regression test for double-filter bug
# ---------------------------------------------------------------------------

class TestSearchDhcpLeases:
    async def test_basic(self, mock_client, mock_make_request, dhcp_leases_response):
        mock_make_request.return_value = dhcp_leases_response
        result = await _search_dhcp_leases()
        assert result["success"] is True
        assert result["count"] == 2

    async def test_interface_filter_appears_once(
        self, mock_client, mock_make_request, dhcp_leases_response
    ):
        """Regression: interface must NOT be passed both via filters AND
        as keyword arg to get_dhcp_leases (which would add it again)."""
        mock_make_request.return_value = dhcp_leases_response
        await _search_dhcp_leases(interface="lan")

        # get_dhcp_leases delegates to _make_request. Inspect the filters
        # that _make_request received — "if" should appear exactly once.
        call_kwargs = mock_make_request.call_args
        filters = call_kwargs.kwargs.get("filters") or call_kwargs[1].get("filters") or []
        if_count = sum(1 for f in filters if f.field == "if")
        assert if_count == 1, f"Expected 1 'if' filter, got {if_count}"

    async def test_search_term_filter(self, mock_client, mock_make_request, dhcp_leases_response):
        """search_term does client-side filtering on hostname, IP, and MAC."""
        mock_make_request.return_value = dhcp_leases_response
        result = await _search_dhcp_leases(search_term="laptop")
        # Should match the "laptop" lease via hostname
        assert result["count"] == 1
        assert result["leases"][0]["hostname"] == "laptop"

    async def test_search_term_matches_ip(self, mock_client, mock_make_request, dhcp_leases_response):
        """search_term should also match IP addresses."""
        mock_make_request.return_value = dhcp_leases_response
        result = await _search_dhcp_leases(search_term="192.168.1.100")
        assert result["count"] == 1
        assert result["leases"][0]["ip"] == "192.168.1.100"

    async def test_search_term_with_null_hostname(
        self, mock_client, mock_make_request, dhcp_leases_response
    ):
        """A lease with no client name comes back as hostname: null.

        The filter must skip it rather than call .lower() on it, which took
        down the whole page of results.
        """
        dhcp_leases_response["data"].append({
            "ip": "192.168.1.102",
            "mac": "aa:bb:cc:dd:ee:03",
            "hostname": None,
            "if": "lan",
            "active_status": "active",
        })
        mock_make_request.return_value = dhcp_leases_response

        result = await _search_dhcp_leases(search_term="laptop")
        assert result["success"] is True
        assert result["count"] == 1

        # The nameless lease is still reachable by its other fields.
        by_mac = await _search_dhcp_leases(search_term="ee:03")
        assert [entry["ip"] for entry in by_mac["leases"]] == ["192.168.1.102"]

    async def test_hostname_filter(self, mock_client, mock_make_request, dhcp_leases_response):
        mock_make_request.return_value = dhcp_leases_response
        await _search_dhcp_leases(hostname="desktop")
        filters = mock_make_request.call_args.kwargs.get("filters") or mock_make_request.call_args[1].get("filters")
        assert any(f.field == "hostname" and f.value == "desktop" and f.operator == "contains" for f in filters)

    async def test_error(self, mock_client, mock_make_request):
        mock_make_request.side_effect = Exception("DHCP error")
        result = await _search_dhcp_leases()
        assert result["success"] is False
        assert "DHCP error" in result["error"]


# ---------------------------------------------------------------------------
# search_dhcp_static_mappings
# ---------------------------------------------------------------------------

class TestSearchDhcpStaticMappings:
    async def test_no_filters_searches_all_interfaces(
        self, mock_client, mock_make_request, dhcp_static_mappings_response
    ):
        """Unscoped search spans every DHCP server, not just LAN."""
        mock_make_request.return_value = dhcp_static_mappings_response
        result = await _search_dhcp_static_mappings()
        assert result["success"] is True
        assert result["count"] == 3
        assert {m["parent_id"] for m in result["static_mappings"]} == {"lan", "opt1"}

    async def test_reads_from_dhcp_servers_endpoint(
        self, mock_client, mock_make_request, dhcp_static_mappings_response
    ):
        """Regression: the plural static_mappings endpoint returns 404 on pfSense."""
        mock_make_request.return_value = dhcp_static_mappings_response
        await _search_dhcp_static_mappings(interface="lan")
        assert mock_make_request.call_args[0][1] == "/services/dhcp_servers"

    async def test_interface_scopes_results(
        self, mock_client, mock_make_request, dhcp_static_mappings_response
    ):
        mock_make_request.return_value = dhcp_static_mappings_response
        result = await _search_dhcp_static_mappings(interface="opt1")
        assert result["success"] is True
        assert result["count"] == 1
        assert result["static_mappings"][0]["hostname"] == "iot-device"

    async def test_mac_filter(self, mock_client, mock_make_request, dhcp_static_mappings_response):
        mock_make_request.return_value = dhcp_static_mappings_response
        result = await _search_dhcp_static_mappings(mac_address="aa:bb:cc:dd:ee:01")
        assert result["success"] is True
        assert result["count"] == 1
        assert result["static_mappings"][0]["hostname"] == "server1"

    async def test_mac_filter_across_interfaces(
        self, mock_client, mock_make_request, dhcp_static_mappings_response
    ):
        """A MAC search with no interface must reach every DHCP server."""
        mock_make_request.return_value = dhcp_static_mappings_response
        result = await _search_dhcp_static_mappings(mac_address="aa:bb:cc:dd:ee:03")
        assert result["count"] == 1
        assert result["static_mappings"][0]["parent_id"] == "opt1"

    async def test_hostname_filter_is_partial_match(
        self, mock_client, mock_make_request, dhcp_static_mappings_response
    ):
        mock_make_request.return_value = dhcp_static_mappings_response
        result = await _search_dhcp_static_mappings(hostname="server")
        assert result["success"] is True
        assert {m["hostname"] for m in result["static_mappings"]} == {"server1", "server2"}

    async def test_ip_address_filter(self, mock_client, mock_make_request, dhcp_static_mappings_response):
        mock_make_request.return_value = dhcp_static_mappings_response
        result = await _search_dhcp_static_mappings(ip_address="192.168.1.201")
        assert result["success"] is True
        assert result["count"] == 1
        assert result["static_mappings"][0]["hostname"] == "server2"

    async def test_filter_with_no_matches_is_empty_success(
        self, mock_client, mock_make_request, dhcp_static_mappings_response
    ):
        mock_make_request.return_value = dhcp_static_mappings_response
        result = await _search_dhcp_static_mappings(mac_address="ff:ff:ff:ff:ff:ff")
        assert result["success"] is True
        assert result["count"] == 0

    async def test_error_kind_distinguishes_bad_request_from_api_failure(
        self, mock_client, mock_make_request, dhcp_static_mappings_response
    ):
        """Both paths fail, but a caller must be able to tell them apart."""
        mock_make_request.return_value = dhcp_static_mappings_response
        bad_request = await _search_dhcp_static_mappings(interface="opt9")
        assert bad_request["error_kind"] == "unknown_interface"

        mock_make_request.side_effect = Exception("Status: 500")
        mock_make_request.return_value = None
        api_failure = await _search_dhcp_static_mappings(interface="lan")
        assert api_failure["error_kind"] == "api_error"

    async def test_unknown_interface_reports_failure(
        self, mock_client, mock_make_request, dhcp_static_mappings_response
    ):
        """Regression: this previously returned success with zero results.

        A query against an interface that has no DHCP server is unanswerable,
        and must never be reported as 'found nothing' — that silently hid a
        broken endpoint and made real reservations look absent.
        """
        mock_make_request.return_value = dhcp_static_mappings_response
        result = await _search_dhcp_static_mappings(interface="opt9")
        assert result["success"] is False
        assert "No DHCP server configured" in result["error"]

    async def test_api_error_reports_failure(self, mock_client, mock_make_request):
        mock_make_request.side_effect = Exception("Status: 500")
        result = await _search_dhcp_static_mappings(interface="lan")
        assert result["success"] is False


# ---------------------------------------------------------------------------
# create_dhcp_static_mapping
# ---------------------------------------------------------------------------

class TestCreateDhcpStaticMapping:
    async def test_error(self, mock_client, mock_make_request):
        mock_make_request.side_effect = Exception("create failed")
        result = await _create_dhcp_static_mapping(
            interface="lan", mac_address="aa:bb:cc:dd:ee:03", ip_address="192.168.1.202"
        )
        assert result["success"] is False
        assert "create failed" in result["error"]

    async def test_required_fields(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {"id": 0}}
        result = await _create_dhcp_static_mapping(
            interface="lan", mac_address="aa:bb:cc:dd:ee:03", ip_address="192.168.1.202"
        )
        assert result["success"] is True
        data = mock_make_request.call_args.kwargs.get("data") or mock_make_request.call_args[1].get("data")
        assert data["parent_id"] == "lan"
        assert data["mac"] == "aa:bb:cc:dd:ee:03"
        assert data["ipaddr"] == "192.168.1.202"

    async def test_all_fields(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {"id": 1}}
        result = await _create_dhcp_static_mapping(
            interface="lan", mac_address="aa:bb:cc:dd:ee:04",
            ip_address="192.168.1.203", hostname="myhost",
            description="Test mapping", dns_server="8.8.8.8",
        )
        assert result["success"] is True
        data = mock_make_request.call_args.kwargs.get("data") or mock_make_request.call_args[1].get("data")
        assert data["hostname"] == "myhost"
        assert data["descr"] == "Test mapping"
        # dnsserver is an array of strings upstream (see tests/contract)
        assert data["dnsserver"] == ["8.8.8.8"]

    async def test_lease_times_sent_when_provided(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {"id": 2}}
        result = await _create_dhcp_static_mapping(
            interface="lan", mac_address="aa:bb:cc:dd:ee:05",
            ip_address="192.168.1.204",
            default_lease_time=86400, max_lease_time=172800,
        )
        assert result["success"] is True
        data = mock_make_request.call_args.kwargs.get("data") or mock_make_request.call_args[1].get("data")
        assert data["defaultleasetime"] == 86400
        assert data["maxleasetime"] == 172800

    async def test_lease_times_omitted_when_unset(self, mock_client, mock_make_request):
        """Unset lease times must send no field at all, leaving today's behaviour intact."""
        mock_make_request.return_value = {"data": {"id": 3}}
        result = await _create_dhcp_static_mapping(
            interface="lan", mac_address="aa:bb:cc:dd:ee:06", ip_address="192.168.1.205"
        )
        assert result["success"] is True
        data = mock_make_request.call_args.kwargs.get("data") or mock_make_request.call_args[1].get("data")
        assert "defaultleasetime" not in data
        assert "maxleasetime" not in data

    async def test_zero_lease_time_reaches_wire(self, mock_client, mock_make_request):
        """0 is a value the caller passed, not an absent field."""
        mock_make_request.return_value = {"data": {"id": 4}}
        result = await _create_dhcp_static_mapping(
            interface="lan", mac_address="aa:bb:cc:dd:ee:07",
            ip_address="192.168.1.206", default_lease_time=0,
        )
        assert result["success"] is True
        data = mock_make_request.call_args.kwargs.get("data") or mock_make_request.call_args[1].get("data")
        assert data["defaultleasetime"] == 0


# ---------------------------------------------------------------------------
# update_dhcp_static_mapping
# ---------------------------------------------------------------------------

class TestUpdateDhcpStaticMapping:
    async def test_error(self, mock_client, mock_make_request):
        mock_make_request.side_effect = Exception("update failed")
        result = await _update_dhcp_static_mapping(mapping_id=0, hostname="x")
        assert result["success"] is False
        assert "update failed" in result["error"]

    async def test_partial_update(self, mock_client, mock_make_request):
        # First call: lookup parent_id; second call: the PATCH
        mock_make_request.side_effect = [
            {"data": [{"id": "lan", "staticmap": [
                {"id": 0, "parent_id": "lan", "mac": "aa:bb:cc:dd:ee:01"}]}]},
            {"data": {"id": 0}},
        ]
        result = await _update_dhcp_static_mapping(mapping_id=0, hostname="newhostname")
        assert result["success"] is True
        assert "hostname" in result["fields_updated"]
        # Verify parent_id was included in the PATCH request
        patch_call = mock_make_request.call_args_list[1]
        data = patch_call.kwargs.get("data") or patch_call[1].get("data")
        assert data["parent_id"] == "lan"

    async def test_explicit_interface_skips_lookup(self, mock_client, mock_make_request):
        """When interface is provided, no lookup call is needed."""
        mock_make_request.return_value = {"data": {"id": 0}}
        result = await _update_dhcp_static_mapping(
            mapping_id=0, hostname="newhostname", interface="opt1"
        )
        assert result["success"] is True
        # Only one call (the PATCH), no lookup
        assert mock_make_request.call_count == 1
        data = mock_make_request.call_args.kwargs.get("data") or mock_make_request.call_args[1].get("data")
        assert data["parent_id"] == "opt1"

    async def test_no_fields_error(self, mock_client, mock_make_request):
        result = await _update_dhcp_static_mapping(mapping_id=0)
        assert result["success"] is False
        assert "No fields" in result["error"]

    async def test_lease_times_only_leaves_other_fields_untouched(
        self, mock_client, mock_make_request
    ):
        """Updating only the lease times must not blank mac/ipaddr/hostname/descr.

        Bulk lease-time edits across many reservations depend on this: the PATCH
        carries only the fields the caller named, plus the id/parent_id the API
        needs to target the child object.
        """
        mock_make_request.side_effect = [
            {"data": [{"id": "lan", "staticmap": [{"id": 7, "parent_id": "lan", "mac": "aa:bb:cc:dd:ee:01"}]}]},
            {"data": {"id": 7}},
        ]
        result = await _update_dhcp_static_mapping(
            mapping_id=7, default_lease_time=86400, max_lease_time=172800
        )
        assert result["success"] is True

        patch_call = mock_make_request.call_args_list[1]
        method = patch_call.kwargs.get("method") or patch_call[0][0]
        data = patch_call.kwargs.get("data") or patch_call[1].get("data")
        assert method == "PATCH"
        assert data["defaultleasetime"] == 86400
        assert data["maxleasetime"] == 172800
        assert set(data) == {"id", "parent_id", "defaultleasetime", "maxleasetime"}

    async def test_partial_update_omits_every_unset_optional(
        self, mock_client, mock_make_request
    ):
        """Any single-field update sends that field only, for all optionals."""
        mock_make_request.side_effect = [
            {"data": [{"id": "lan", "staticmap": [{"id": 2, "parent_id": "lan"}]}]},
            {"data": {"id": 2}},
        ]
        result = await _update_dhcp_static_mapping(mapping_id=2, description="renamed")
        assert result["success"] is True
        patch_call = mock_make_request.call_args_list[1]
        data = patch_call.kwargs.get("data") or patch_call[1].get("data")
        assert set(data) == {"id", "parent_id", "descr"}

    async def test_zero_lease_time_reaches_wire(self, mock_client, mock_make_request):
        mock_make_request.side_effect = [
            {"data": [{"id": "lan", "staticmap": [{"id": 5, "parent_id": "lan"}]}]},
            {"data": {"id": 5}},
        ]
        result = await _update_dhcp_static_mapping(mapping_id=5, max_lease_time=0)
        assert result["success"] is True
        patch_call = mock_make_request.call_args_list[1]
        data = patch_call.kwargs.get("data") or patch_call[1].get("data")
        assert data["maxleasetime"] == 0


# ---------------------------------------------------------------------------
# delete_dhcp_static_mapping
# ---------------------------------------------------------------------------

class TestDeleteDhcpStaticMapping:
    async def test_error(self, mock_client, mock_make_request):
        mock_make_request.side_effect = Exception("delete failed")
        result = await _delete_dhcp_static_mapping(mapping_id=3, interface="lan", confirm=True)
        assert result["success"] is False
        assert "delete failed" in result["error"]

    async def test_passes_id_and_parent_id(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {}}
        result = await _delete_dhcp_static_mapping(mapping_id=3, interface="lan", confirm=True)
        assert result["success"] is True
        assert result["mapping_id"] == 3
        assert "note" in result  # ID shift warning
        # Last call should be the DELETE (first call is config history capture from @guarded)
        delete_call = mock_make_request.call_args
        data = delete_call.kwargs.get("data") or delete_call[1].get("data")
        assert data["id"] == 3
        assert data["parent_id"] == "lan"

    async def test_different_interface(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {}}
        result = await _delete_dhcp_static_mapping(mapping_id=3, interface="opt1", confirm=True)
        assert result["success"] is True
        delete_call = mock_make_request.call_args
        data = delete_call.kwargs.get("data") or delete_call[1].get("data")
        assert data["id"] == 3
        assert data["parent_id"] == "opt1"

    async def test_confirm_required(self, mock_client, mock_make_request):
        result = await _delete_dhcp_static_mapping(mapping_id=3, interface="lan")  # no confirm
        assert result["success"] is False
        assert "confirm" in result["error"].lower()


# ---------------------------------------------------------------------------
# get_dhcp_server_config
# ---------------------------------------------------------------------------

class TestGetDhcpServerConfig:
    async def test_no_filter(self, mock_client, mock_make_request):
        mock_make_request.return_value = {
            "data": [
                {"id": 0, "interface": "lan", "range_from": "192.168.1.100", "range_to": "192.168.1.200"},
                {"id": 1, "interface": "opt1", "range_from": "10.0.0.100", "range_to": "10.0.0.200"},
            ]
        }
        result = await _get_dhcp_server_config()
        assert result["success"] is True
        assert result["count"] == 2

    async def test_interface_filter(self, mock_client, mock_make_request):
        mock_make_request.return_value = {
            "data": [{"id": 0, "interface": "lan", "range_from": "192.168.1.100"}]
        }
        result = await _get_dhcp_server_config(interface="lan")
        assert result["success"] is True
        filters = mock_make_request.call_args.kwargs.get("filters")
        assert any(f.field == "id" and f.value == "lan" for f in filters)

    async def test_error(self, mock_client, mock_make_request):
        mock_make_request.side_effect = Exception("not found")
        result = await _get_dhcp_server_config()
        assert result["success"] is False


# ---------------------------------------------------------------------------
# update_dhcp_server_config
# ---------------------------------------------------------------------------

class TestUpdateDhcpServerConfig:
    async def test_update_pool_range(self, mock_client, mock_make_request):
        mock_make_request.return_value = {"data": {"id": "lan"}}
        result = await _update_dhcp_server_config(
            interface="lan", range_from="192.168.1.2", range_to="192.168.1.44"
        )
        assert result["success"] is True
        data = mock_make_request.call_args.kwargs.get("data") or mock_make_request.call_args[1].get("data")
        assert data["range_from"] == "192.168.1.2"
        assert data["range_to"] == "192.168.1.44"
        assert data["id"] == "lan"

    async def test_no_fields_error(self, mock_client, mock_make_request):
        result = await _update_dhcp_server_config(interface="lan")
        assert result["success"] is False
        assert "No fields" in result["error"]

    async def test_error(self, mock_client, mock_make_request):
        mock_make_request.side_effect = Exception("update failed")
        result = await _update_dhcp_server_config(interface="lan", range_from="10.0.0.2")
        assert result["success"] is False
