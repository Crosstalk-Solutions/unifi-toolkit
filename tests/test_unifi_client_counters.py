"""Network Pulse must rank wired and wireless stations by the same byte totals."""

from unittest.mock import AsyncMock, MagicMock

import pytest

from shared.unifi_client import UniFiClient

pytestmark = pytest.mark.unit


def _client(*stations):
    client = UniFiClient("https://unifi")
    client._session = MagicMock()
    response = client._session.get.return_value.__aenter__.return_value
    response.status = 200
    response.json = AsyncMock(return_value={"data": list(stations)})
    return client


@pytest.mark.parametrize(
    "wired, counters, expected",
    [
        (True, {"wired-tx_bytes": 17, "wired-rx_bytes": 31}, (17, 31)),
        (True, {"tx_bytes": 5, "rx_bytes": 7}, (5, 7)),
        (True, {"wired-tx_bytes": 0, "tx_bytes": 5, "rx_bytes": 7}, (0, 7)),
        (True, {"wired-rx_bytes": None, "rx_bytes": 7}, (None, 7)),
        (False, {"tx_bytes": 5, "rx_bytes": 7, "wired-tx_bytes": 42}, (5, 7)),
        (False, {}, (None, None)),
    ],
)
async def test_station_byte_counters(wired, counters, expected):
    client = _client({"mac": "aa", "is_wired": wired, **counters})
    station = (await client.get_clients())["aa"]
    assert (station["tx_bytes"], station["rx_bytes"]) == expected


async def test_top_clients_ranks_totals_without_adding_duplicate_counters():
    client = _client(
        {"mac": "aa", "tx_bytes": 40, "rx_bytes": 30},
        {
            "mac": "bb",
            "is_wired": True,
            "wired-tx_bytes": 20,
            "wired-rx_bytes": 60,
            "tx_bytes": 1,
            "rx_bytes": 2,
        },
        {"mac": "cc", "is_wired": True},
    )
    top = await client.get_top_clients()
    assert [(row["mac"], row["total_bytes"]) for row in top] == [
        ("bb", 80),
        ("aa", 70),
        ("cc", 0),
    ]
