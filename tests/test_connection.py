import socket
from unittest.mock import MagicMock, patch

import pytest

from reconforge.modules.web.connection import connect_numeric


@pytest.mark.parametrize(
    ("address", "family", "destination"),
    [
        ("192.0.2.10", socket.AF_INET, ("192.0.2.10", 443)),
        ("2001:db8::10", socket.AF_INET6, ("2001:db8::10", 443, 0, 0)),
    ],
)
def test_numeric_connection_uses_pinned_address(address, family, destination):
    sock = MagicMock()
    with patch("reconforge.modules.web.connection.socket.socket", return_value=sock) as create:
        result = connect_numeric(address, 443, 2.0)
    create.assert_called_once_with(family, socket.SOCK_STREAM)
    sock.settimeout.assert_called_once_with(2.0)
    sock.connect.assert_called_once_with(destination)
    assert result is sock


def test_connection_failure_closes_socket():
    sock = MagicMock()
    sock.connect.side_effect = OSError("offline")
    with patch("reconforge.modules.web.connection.socket.socket", return_value=sock):
        with pytest.raises(OSError, match="offline"):
            connect_numeric("192.0.2.10", 443, 1)
    sock.close.assert_called_once()


@pytest.mark.parametrize("address", ["not-an-ip", "fe80::1%eth0"])
def test_connection_rejects_noncanonical_addresses(address):
    with pytest.raises(ValueError):
        connect_numeric(address, 443, 1)
