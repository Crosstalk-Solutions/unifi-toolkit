"""Cross-check stale stat/health IPsec counts without hiding unrelated failures."""

import asyncio
from unittest.mock import AsyncMock, MagicMock

import aiohttp
import pytest

from shared.unifi_client import UniFiClient

pytestmark = pytest.mark.unit


def network(network_id="a", **overrides):
    return dict(
        {"purpose": "site-vpn", "enabled": True, "vpn_type": "ipsec-vpn", "_id": network_id},
        **overrides,
    )


def connection(network_id="a", status="CONNECTED"):
    return {"type": "ipsec-vpn", "network_id": network_id, "status": status}


@pytest.fixture
def console():
    client = UniFiClient("https://unifi", site="branch")
    client._session = MagicMock()
    vpn = {
        "subsystem": "vpn",
        "status": "error",
        "site_to_site_enabled": True,
        "site_to_site_num_active": 0,
        "site_to_site_num_inactive": 1,
        "remote_user_enabled": True,
        "remote_user_num_inactive": 0,
    }
    networks = [network()]
    gateway = {"type": "udm", "model": "UDMPRO", "network_table": networks}
    live = MagicMock(status=200)
    live.json = AsyncMock(return_value={"connections": [connection()]})

    def get(url, **kwargs):
        request = MagicMock()
        if url == "https://unifi/proxy/network/v2/api/site/branch/vpn/connections":
            request.__aenter__.return_value = live
        else:
            assert url.startswith("https://unifi/proxy/network/api/s/branch/stat/")
            data = {
                "sta": [],
                "device": [gateway],
                "health": [vpn, {"subsystem": "wan", "status": "ok"}],
            }[url.split("/")[-1]]
            response = request.__aenter__.return_value
            response.status = 200
            response.json = AsyncMock(return_value={"data": data})
        return request

    client._session.get.side_effect = get
    return client, vpn, networks, live


async def dashboard(client):
    system, health = await client.get_system_info_and_health()
    assert health["wan"]["status"] == "ok"
    assert "network_table" not in str(system)
    return health["vpn"]


async def test_connected_tunnel_overrides_stale_counts(console):
    client, _, networks, live = console
    networks.extend([network("old", enabled=False), {"purpose": "corporate"}])
    live.json.return_value["connections"].append({"type": "wireguard", "status": "CONNECTED"})
    vpn = await dashboard(client)
    assert vpn["status"] == "ok"
    assert vpn["controller_status"] == "error"
    assert not vpn.get("status_reason")
    # stat/device, stat/sta, stat/health and one live lookup.
    assert client._session.get.call_count == 4


@pytest.mark.parametrize("status,expected", [("CONNECTED", "ok"), ("DISCONNECTED", "error")])
async def test_every_enabled_ipsec_tunnel_must_be_connected(console, status, expected):
    client, summary, networks, live = console
    summary["site_to_site_num_active"] = 1
    networks.append(network("b"))
    live.json.return_value["connections"].append(connection("b", status))
    vpn = await dashboard(client)
    assert vpn["status"] == expected
    if status == "DISCONNECTED":
        assert "disconnected" in vpn["status_reason"]


@pytest.mark.parametrize(
    "overrides",
    [
        {"status": "ok"},
        {"status": "warning"},
        {"site_to_site_enabled": False},
        {"site_to_site_num_active": None},
        {"site_to_site_num_inactive": 0},
        {"site_to_site_num_inactive": 2},
        {"site_to_site_num_inactive": "1"},
        {"remote_user_num_inactive": 1},
        {"num_disconnected": 1},
        {"num_pending": 1},
        {"num_disabled": 1},
    ],
)
async def test_unrelated_or_ambiguous_health_skips_lookup(console, overrides):
    client, summary, _, _ = console
    summary.update(overrides)
    vpn = await dashboard(client)
    assert vpn["status"] == summary["status"]
    assert client._session.get.call_count == 3


@pytest.mark.parametrize(
    "networks",
    [
        [],
        [network(vpn_type="sdwan-hub-spoke-tunnel")],
        [network(None)],
        [network(), network()],
        [network(), network("b", vpn_type="openvpn")],
    ],
)
async def test_missing_mixed_or_unsupported_networks_skip_lookup(console, networks):
    client, summary, table, _ = console
    table[:] = networks
    summary["site_to_site_num_inactive"] = max(len(table), 1)
    vpn = await dashboard(client)
    assert vpn["status"] == "error"
    assert vpn["status_reason"] != "not configured"
    assert client._session.get.call_count == 3


@pytest.mark.parametrize(
    "rows",
    [
        None,
        [],
        [None],
        [connection("other")],
        [connection(), connection()],
        [connection(), connection("other")],
        [connection(status="CONNECTING")],
    ],
)
async def test_incomplete_or_ambiguous_connections_do_not_clear_error(console, rows):
    client, _, _, live = console
    live.json.return_value = {"connections": rows}
    vpn = await dashboard(client)
    assert vpn["status"] == "error"
    assert "unavailable" in vpn["status_reason"]


@pytest.mark.parametrize(
    "failure", [403, 404, asyncio.TimeoutError(), aiohttp.ClientError(), ValueError()]
)
async def test_live_lookup_failure_preserves_controller_health(console, failure):
    client, _, _, live = console
    if isinstance(failure, int):
        live.status = failure
    else:
        live.json.side_effect = failure
    vpn = await dashboard(client)
    assert vpn["status"] == "error"
    assert "unavailable" in vpn["status_reason"]


@pytest.mark.parametrize("remote_enabled", [True, False])
async def test_only_hide_unconfigured_vpn(console, remote_enabled):
    client, summary, networks, _ = console
    networks.clear()
    summary.update(site_to_site_enabled=False, remote_user_enabled=remote_enabled)
    vpn = await dashboard(client)
    assert (vpn["status_reason"] == "not configured") is (not remote_enabled)


async def test_missing_vpn_flags_do_not_hide_an_error(console):
    client, summary, _, _ = console
    del summary["site_to_site_enabled"], summary["remote_user_enabled"]
    vpn = await dashboard(client)
    assert vpn["status"] == "error"
    assert vpn["status_reason"] != "not configured"
    assert client._session.get.call_count == 3


async def test_standalone_system_info_still_returns_a_dictionary(console):
    client, _, _, _ = console
    system = await client.get_system_info()
    assert system["client_count"] == 0
    assert "network_table" not in str(system)


async def test_network_pulse_caches_the_reconciled_status(console, monkeypatch):
    from tools.network_pulse import scheduler

    client, _, _, _ = console
    monkeypatch.setattr(scheduler, "get_shared_client", AsyncMock(return_value=client))
    monkeypatch.setattr(scheduler, "get_ws_manager", MagicMock(return_value=AsyncMock()))
    monkeypatch.setattr(scheduler, "_cached_data", None)
    monkeypatch.setattr(scheduler, "_last_refresh", None)
    monkeypatch.setattr(scheduler, "_last_error", None)
    monkeypatch.setattr(client, "get_ap_details", AsyncMock(return_value=[]))
    await scheduler.refresh_network_stats()
    assert scheduler.get_last_error() is None
    assert scheduler.get_cached_data().health.vpn["status"] == "ok"
