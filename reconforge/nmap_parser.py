
"""Parse Nmap XML output into typed, report-friendly data."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from xml.etree.ElementTree import Element

from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

from .core.models import (
    Evidence,
    Finding,
    Host,
    ModuleResult,
    Observation,
    Port,
    ScanResult,
    Severity,
)

_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s<>\"'\]\)]+", re.IGNORECASE)
_BENIGN_NSE_MARKERS = (
    "not vulnerable",
    "likely not vulnerable",
    "couldn't find",
    "no vulnerabilities found",
    "not affected",
    "error:",
    "false",
)


class NmapParseError(ValueError):
    """Raised when an Nmap XML file cannot be read or parsed."""


MAX_NMAP_XML_BYTES = 10 * 1024 * 1024


def _attribute(element: Element | None, name: str) -> str:
    return element.get(name, "") if element is not None else ""


def _reject_entity_declarations(content: bytes) -> None:
    if b"<!ENTITY" in content.upper():
        raise NmapParseError("Nmap XML entity declarations are not allowed")


def parse_nmap_xml(input_path: str | Path) -> ScanResult:
    """Parse an Nmap XML file.

    The parser only reads XML data and never executes values found in the file.
    """

    path = Path(input_path)
    if not path.exists():
        raise FileNotFoundError(f"Nmap XML file does not exist: {path}")
    if not path.is_file():
        raise NmapParseError(f"Nmap XML input is not a regular file: {path}")
    if path.stat().st_size > MAX_NMAP_XML_BYTES:
        raise NmapParseError(
            f"Nmap XML input exceeds the {MAX_NMAP_XML_BYTES}-byte limit: {path}"
        )
    try:
        content = path.read_bytes()
        _reject_entity_declarations(content)
        root = ET.fromstring(
            content,
            forbid_dtd=False,
            forbid_entities=True,
        )
    except (OSError, DefusedXmlException, ET.ParseError) as exc:
        raise NmapParseError(f"Unable to parse Nmap XML file '{path}': {exc}") from exc
    if root.tag != "nmaprun":
        raise NmapParseError(f"Unexpected XML root element in '{path}': {root.tag}")
    return parse_nmap_element(root, str(path))


def parse_nmap_xml_content(content: str, source: str = "<nmap output>") -> ScanResult:
    """Parse Nmap XML text returned by the scanner integration."""
    if len(content.encode("utf-8", errors="replace")) > MAX_NMAP_XML_BYTES:
        raise NmapParseError(
            f"Nmap XML content exceeds the {MAX_NMAP_XML_BYTES}-byte limit"
        )
    encoded = content.encode("utf-8", errors="replace")
    try:
        _reject_entity_declarations(encoded)
        root = ET.fromstring(
            encoded,
            forbid_dtd=False,
            forbid_entities=True,
        )
    except (DefusedXmlException, ET.ParseError) as exc:
        raise NmapParseError(f"Unable to parse Nmap XML from {source}: {exc}") from exc
    if root.tag != "nmaprun":
        raise NmapParseError(f"Unexpected XML root element in {source}: {root.tag}")
    return parse_nmap_element(root, source)


def parse_nmap_element(root: Element, source: str) -> ScanResult:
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
    collected_at = result.start_time or datetime.now(timezone.utc).isoformat()
    for host_index, host_element in enumerate(root.findall("host")):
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
        host_value = {"state": state, "hostnames": hostnames}
        host_observation_id = _stable_id(
            "observation", f"{host_index}|{address}|network.host_state"
        )
        host_evidence_id = _stable_id(
            "evidence",
            f"{result.scan_id}|{host_observation_id}|{json.dumps(host_value, sort_keys=True)}",
        )
        result.evidence.append(
            Evidence(
                id=host_evidence_id,
                source="nmap-xml",
                value=json.dumps(
                    {"address": address, **host_value}, sort_keys=True
                ),
                collected_at=collected_at,
            )
        )
        result.observations.append(
            Observation(
                id=host_observation_id,
                asset_id=address,
                kind="network.host_state",
                value=host_value,
                source="nmap-xml",
                evidence_ids=[host_evidence_id],
                observed_at=collected_at,
            )
        )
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
            port = Port(
                number=number,
                protocol=_attribute(port_element, "protocol") or "unknown",
                state=_attribute(port_element.find("state"), "state") or "unknown",
                service=_attribute(service_element, "name"),
                product=_attribute(service_element, "product"),
                version=_attribute(service_element, "version"),
                extra_info=_attribute(service_element, "extrainfo"),
                confidence=confidence,
            )
            ports.append(port)
            port_value = {
                "number": port.number,
                "protocol": port.protocol,
                "state": port.state,
                "service": port.service,
                "product": port.product,
                "version": port.version,
                "extra_info": port.extra_info,
                "service_confidence": port.confidence,
            }
            observation_id = _stable_id(
                "observation",
                f"{host_index}|{address}|{port.protocol}|{port.number}|network.port",
            )
            evidence_id = _stable_id(
                "evidence",
                f"{result.scan_id}|{observation_id}|{json.dumps(port_value, sort_keys=True)}",
            )
            result.evidence.append(
                Evidence(
                    id=evidence_id,
                    source="nmap-xml",
                    value=json.dumps(port_value, sort_keys=True),
                    collected_at=collected_at,
                )
            )
            result.observations.append(
                Observation(
                    id=observation_id,
                    asset_id=address,
                    kind="network.port",
                    value=port_value,
                    source="nmap-xml",
                    confidence=_confidence_label(port.confidence),
                    evidence_ids=[evidence_id],
                    observed_at=collected_at,
                )
            )
            for script_index, script_element in enumerate(
                port_element.findall("./script")
            ):
                _append_nse_script(
                    result,
                    script_element,
                    host_index=host_index,
                    address=address,
                    port=port.number,
                    protocol=port.protocol,
                    service=port.service,
                    script_index=script_index,
                    collected_at=collected_at,
                )
        for script_index, script_element in enumerate(
            host_element.findall("./hostscript/script")
        ):
            _append_nse_script(
                result,
                script_element,
                host_index=host_index,
                address=address,
                port=None,
                protocol="",
                service="",
                script_index=script_index,
                collected_at=collected_at,
            )
        result.hosts.append(Host(address=address, hostnames=hostnames, state=state, ports=ports))
        if address != "unknown":
            result.targets.append(address)
    result.module_results.append(
        ModuleResult(
            module="nmap.xml.parse",
            status="completed",
            started_at=result.start_time,
            ended_at=datetime.now(timezone.utc).isoformat(),
            summary={
                "hosts": len(result.hosts),
                "ports": sum(len(host.ports) for host in result.hosts),
                "observation_count": len(result.observations),
                "nse_scripts": len(result.metadata.get("nse_scripts", [])),
            },
        )
    )
    return result


def _append_nse_script(
    result: ScanResult,
    script_element: Element,
    *,
    host_index: int,
    address: str,
    port: int | None,
    protocol: str,
    service: str,
    script_index: int,
    collected_at: str,
) -> None:
    script_id = _attribute(script_element, "id").strip()
    if not script_id:
        return
    raw_output = _attribute(script_element, "output")
    output = " ".join(raw_output.split())[:4000]
    structured_fields: dict[str, str] = {}
    nested_texts: list[str] = []
    for elem in script_element.iter():
        key = (elem.get("key") or "").strip()
        text = " ".join((elem.text or "").split())
        if key and text:
            structured_fields.setdefault(key.lower(), text[:500])
        if text:
            nested_texts.append(text)
    combined_text = " ".join([script_id, output, *nested_texts])
    cves = sorted(
        {match.group(0).upper() for match in _CVE_RE.finditer(combined_text)}
    )
    references = list(
        dict.fromkeys(
            match.group(0).rstrip(".,;)")
            for match in _URL_RE.finditer(combined_text)
        )
    )
    for cve in cves:
        nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve}"
        if nvd_url not in references:
            references.append(nvd_url)
    nse_state = structured_fields.get("state", "")
    if not nse_state:
        lowered_out = output.lower()
        if "not vulnerable" in lowered_out:
            nse_state = "NOT VULNERABLE"
        elif "likely vulnerable" in lowered_out:
            nse_state = "LIKELY VULNERABLE"
        elif "vulnerable" in lowered_out:
            nse_state = "VULNERABLE"

    script_value = {
        "script_id": script_id,
        "port": port,
        "protocol": protocol,
        "service": service,
        "state": nse_state,
        "title": structured_fields.get("title", ""),
        "cves": cves,
        "references": references[:20],
        "output": output,
    }
    observation_id = _stable_id(
        "observation",
        f"{host_index}|{address}|{protocol}|{port}|{script_index}|{script_id}|vuln.nmap_nse",
    )
    evidence_id = _stable_id(
        "evidence",
        f"{result.scan_id}|{observation_id}|{json.dumps(script_value, sort_keys=True)}",
    )
    result.evidence.append(
        Evidence(
            id=evidence_id,
            source="nmap-xml",
            value=json.dumps(script_value, sort_keys=True),
            collected_at=collected_at,
            evidence_type="observation",
            engine="nmap",
            target=address,
            collection_method="nmap-nse",
        )
    )
    result.observations.append(
        Observation(
            id=observation_id,
            asset_id=address,
            kind="vuln.nmap_nse",
            value=script_value,
            source="nmap-xml",
            confidence="observed" if "VULNERABLE" in nse_state.upper() else "potential",
            evidence_ids=[evidence_id],
            observed_at=collected_at,
        )
    )
    result.metadata.setdefault("nse_scripts", []).append(
        {"address": address, "evidence_id": evidence_id, **script_value}
    )

    if _is_nse_vulnerability(script_id, nse_state, output, cves):
        severity = _nse_severity(nse_state, combined_text, cves)
        port_label = f"{port}/{protocol}" if port is not None else "host"
        title_detail = structured_fields.get("title") or script_id
        finding_id = _stable_id(
            "finding", f"nmap-nse|{address}|{port_label}|{script_id}|{title_detail}"
        )
        result.findings.append(
            Finding(
                id=finding_id,
                title=f"Nmap NSE ({script_id}): {title_detail}",
                description=(
                    f"Nmap NSE script '{script_id}' reported a potential vulnerability on "
                    f"{address} ({port_label}). Verify script output before remediation."
                ),
                severity=severity,
                category="nmap_nse",
                affected_asset=address,
                evidence=f"port={port_label}; script={script_id}; output={output[:240]}",
                recommendation=(
                    "Review the Nmap NSE script output and confirm whether the service "
                    "patch level or configuration mitigates the reported condition."
                ),
                confidence="observed" if "VULNERABLE" in nse_state.upper() else "potential",
                references=references[:20],
                evidence_ids=[evidence_id],
                verification_status=(
                    "script_reported" if "VULNERABLE" in nse_state.upper() else "not_verified"
                ),
            )
        )


def _is_nse_vulnerability(
    script_id: str,
    nse_state: str,
    output: str,
    cves: list[str],
) -> bool:
    state_upper = nse_state.upper()
    if "NOT VULNERABLE" in state_upper:
        return False
    if "VULNERABLE" in state_upper:
        return True
    lowered_output = output.lower().strip()
    if not lowered_output or any(marker in lowered_output for marker in _BENIGN_NSE_MARKERS):
        return False
    lowered_id = script_id.lower()
    return bool(cves or "vuln" in lowered_id or "cve" in lowered_id)


def _nse_severity(nse_state: str, text: str, cves: list[str]) -> Severity:
    lowered = text.lower()
    if "critical" in lowered or "cvss: 9." in lowered or "cvss: 10." in lowered:
        return Severity.CRITICAL
    if "risk factor: high" in lowered or "high" in lowered or (
        "VULNERABLE" in nse_state.upper() and cves
    ):
        return Severity.HIGH
    if "VULNERABLE" in nse_state.upper() or cves:
        return Severity.MEDIUM
    return Severity.LOW



def _stable_id(prefix: str, value: str) -> str:
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:20]
    return f"{prefix}-{digest}"


def _confidence_label(value: int | None) -> str:
    if value is None:
        return "observed"
    if value >= 8:
        return "high"
    if value >= 5:
        return "medium"
    return "low"


parse_nmap_file = parse_nmap_xml
