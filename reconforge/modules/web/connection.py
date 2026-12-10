"""Create sockets only to previously validated numeric IP destinations."""

from __future__ import annotations

from ipaddress import ip_address
import socket


def connect_numeric(address: str, port: int, timeout: float) -> socket.socket:
    """Connect to an IP literal without resolving the original hostname again."""
    parsed = ip_address(address)
    if "%" in address:
        raise ValueError("IPv6 zone identifiers are not supported")
    family = socket.AF_INET6 if parsed.version == 6 else socket.AF_INET
    connection = socket.socket(family, socket.SOCK_STREAM)
    connection.settimeout(timeout)
    destination = (str(parsed), port, 0, 0) if parsed.version == 6 else (str(parsed), port)
    try:
        connection.connect(destination)
    except BaseException:
        connection.close()
        raise
    return connection
