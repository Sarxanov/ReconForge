
from pathlib import Path

import pytest

from reconforge.nmap_parser import (
    NmapParseError,
    parse_nmap_xml,
    parse_nmap_xml_content,
)

FIXTURE = Path(__file__).parent / "fixtures" / "sample_scan.xml"


def test_parses_multiple_hosts_and_services():
    result = parse_nmap_xml(FIXTURE)
    assert len(result.hosts) == 2
    assert result.hosts[0].address == "192.0.2.10"
    assert result.hosts[0].hostnames == ["app.example.test"]
    assert result.hosts[0].ports[0].service == "ssh"
    assert result.hosts[0].ports[0].extra_info == "protocol 2.0"
    assert result.hosts[1].ports == []
    assert len(result.observations) == 4
    assert len(result.evidence) == 4
    assert all(item.evidence_ids for item in result.observations)
    assert result.module_results[0].module == "nmap.xml.parse"
    assert result.module_results[0].status == "completed"
    assert result.module_results[0].summary["observation_count"] == len(result.observations)


def test_missing_attributes_are_safe(tmp_path):
    path = tmp_path / "minimal.xml"
    path.write_text("<nmaprun><host><address/><ports><port><state/></port></ports></host></nmaprun>")
    host = parse_nmap_xml(path).hosts[0]
    assert host.address == "unknown"
    assert host.state == "unknown"
    assert host.ports[0].number is None


def test_missing_file_and_invalid_xml(tmp_path):
    with pytest.raises(FileNotFoundError):
        parse_nmap_xml(tmp_path / "missing.xml")
    malformed = tmp_path / "bad.xml"
    malformed.write_text("<nmaprun>")
    with pytest.raises(NmapParseError):
        parse_nmap_xml(malformed)


def test_empty_scan_is_valid(tmp_path):
    path = tmp_path / "empty.xml"
    path.write_text("<nmaprun/>")
    assert parse_nmap_xml(path).hosts == []


def test_entity_declarations_are_rejected_but_doctype_is_allowed():
    with pytest.raises(NmapParseError, match="entity declarations"):
        parse_nmap_xml_content(
            '<!DOCTYPE nmaprun [<!ENTITY value "x">]><nmaprun/>'
        )
    result = parse_nmap_xml_content(
        '<!DOCTYPE nmaprun><nmaprun><host/></nmaprun>'
    )
    assert len(result.hosts) == 1


def test_invalid_port_and_service_confidence_are_not_misclassified(tmp_path):
    path = tmp_path / "ports.xml"
    path.write_text(
        '<nmaprun><host><address addr="2001:db8::1" addrtype="ipv6"/>'
        '<ports><port protocol="tcp" portid="70000"><state state="closed"/>'
        '<service name="ssh" conf="99"/></port></ports></host></nmaprun>'
    )
    result = parse_nmap_xml(path)
    assert result.hosts[0].address == "2001:db8::1"
    assert result.hosts[0].ports[0].number is None
    assert result.hosts[0].ports[0].state == "closed"
    assert result.hosts[0].ports[0].confidence is None
