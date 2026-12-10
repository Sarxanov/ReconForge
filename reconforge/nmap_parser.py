
"""Parse Nmap XML output into typed, report-friendly data."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
import xml.etree.ElementTree as ET

from .core.models import Host, Port, ScanResult


class NmapParseError(ValueError):
    """Raised when an Nmap XML file cannot be read or parsed."""


def _attribute(element: Optional[ET.Element], name: str) -> str:
    return element.get(name, "") if element is not None else ""


def parse_nmap_xml(input_path: str | Path) -> ScanResult:
    """Parse an Nmap XML file.

    The parser only reads XML data and never executes values found in the file.
    """

    path = Path(input_path)
    if not path.exists():
        raise FileNotFoundError(f"Nmap XML file does not exist: {path}")
    if not path.is_file():
        raise NmapParseError(f"Nmap XML input is not a regular file: {path}")
    try:
        tree = ET.parse(path)
    except (OSError, ET.ParseError) as exc:
        raise NmapParseError(f"Unable to parse Nmap XML file '{path}': {exc}") from exc

    root = tree.getroot()
    if root.tag != "nmaprun":
        raise NmapParseError(f"Unexpected XML root element in '{path}': {root.tag}")
    return parse_nmap_element(root, str(path))


def parse_nmap_xml_content(content: str, source: str = "<nmap output>") -> ScanResult:
    """Parse Nmap XML text returned by the scanner integration."""
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        raise NmapParseError(f"Unable to parse Nmap XML from {source}: {exc}") from exc
    if root.tag != "nmaprun":
        raise NmapParseError(f"Unexpected XML root element in {source}: {root.tag}")
    return parse_nmap_element(root, source)


def parse_nmap_element(root: ET.Element, source: str) -> ScanResult:
    """Convert a validated Nmap XML element into shared result models."""
    started = _attribute(root, "start")
    if started.isdigit():
        try:
            started = datetime.fromtimestamp(int(started), timezone.utc).isoformat()
        except (OverflowError, OSError, ValueError):
            pass
    result = ScanResult(
        scanner=_attribute(root, "scanner"),
        args=_attribute(root, "args"),
        start_time=started,
        input_path=source,
        scan_type="nmap",
    )
    for host_element in root.findall("host"):
        addresses = host_element.findall("address")
        address_element = next(
            (item for item in addresses if item.get("addrtype") in {"ipv4", "ipv6"}),
            addresses[0] if addresses else None,
        )
        address = _attribute(address_element, "addr") or "unknown"
        hostnames = [
            name
            for name in (
                _attribute(item, "name")
                for item in host_element.findall("./hostnames/hostname")
            )
            if name
        ]
        state = _attribute(host_element.find("./status"), "state") or "unknown"
        ports: list[Port] = []
        for port_element in host_element.findall("./ports/port"):
            service_element = port_element.find("service")
            number_text = port_element.get("portid")
            try:
                number = int(number_text) if number_text else None
            except ValueError:
                number = None
            if number is not None and not 1 <= number <= 65535:
                number = None
            confidence_text = _attribute(service_element, "conf")
            try:
                confidence = int(confidence_text) if confidence_text else None
            except ValueError:
                confidence = None
            if confidence is not None and not 0 <= confidence <= 10:
                confidence = None
            ports.append(
                Port(
                    number=number,
                    protocol=_attribute(port_element, "protocol") or "unknown",
                    state=_attribute(port_element.find("state"), "state") or "unknown",
                    service=_attribute(service_element, "name"),
                    product=_attribute(service_element, "product"),
                    version=_attribute(service_element, "version"),
                    extra_info=_attribute(service_element, "extrainfo"),
                    confidence=confidence,
                )
            )
        result.hosts.append(Host(address=address, hostnames=hostnames, state=state, ports=ports))
        if address != "unknown":
            result.targets.append(address)
    return result


parse_nmap_file = parse_nmap_xml
