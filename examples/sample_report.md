# ReconForge Assessment Report

## 1. Report Header

Generated: 2024-01-01T00:00:00+00:00
Assessment ID: `sample-fixture`

## 2. Executive Summary

Assessment **COMPLETED** for the explicitly supplied scope (192.0.2.10, 192.0.2.11).

Observed 2 host(s), 0 distinct asset(s), 2 open service endpoint(s), and 0 evidence-backed finding(s). No finding does not establish that no vulnerabilities exist.

Open services: **2**

## 3. Assessment Overview

| Field | Value |
| --- | --- |
| Product | ReconForge 3.0.1 |
| Assessment ID | `sample-fixture` |
| Type | nmap |
| Status | completed |
| Scope | 192.0.2.10, 192.0.2.11 |
| Started | 2023-11-14T22:13:20+00:00 |
| Completed | not recorded |
| Duration | not recorded ms |
| Input | tests/fixtures/sample_scan.xml |

## 4. Assessment Statistics

| Measure | Count |
| --- | ---: |
| Hosts observed | 2 |
| Distinct assets (by asset ID) | 0 |
| Open host/port/protocol tuples | 2 |
| Normalized observations | 4 |
| Evidence records | 4 |
| Findings | 0 |
| Operational errors | 0 |

## 5. Discovered Assets

No assets were recorded by the executed modules.

## 6. Open Ports and Services

| Host | Port | Protocol | Service | Product | Version |
| --- | ---: | --- | --- | --- | --- |
| 192.0.2.10 | 22 | tcp | ssh | OpenSSH | 9.0 |
| 192.0.2.10 | 443 | tcp | https | nginx | 1.24 |

## 7. Web Assessment

Web assessment was not requested.

## 8. DNS Assessment

DNS record queries were not requested.

## 9. TLS Assessment

TLS assessment was not requested.

## 10. Security Findings

No findings were recorded. This does not establish that no vulnerabilities exist.

## 11. Module Execution

| Module | Status | Duration (ms) | Observations | Error |
| --- | --- | ---: | ---: | --- |
| nmap.xml.parse | COMPLETED | not recorded | 4 | — |

## 12. Recommendations

No evidence-specific recommendations were generated. Review the observed data and validate it against the authorized system's requirements.

## 13. Limitations

Results represent only collected observations. An open port is not by itself a vulnerability, and an observation is not automatically a finding.

## 14. Evidence and Provenance

| Observation | Asset | Source | Evidence references | Observed at |
| --- | --- | --- | --- | --- |
| network.host_state | 192.0.2.10 | nmap-xml | evidence-9e2a347836c4825975cd (nmap-xml) | 2023-11-14T22:13:20+00:00 |
| network.port | 192.0.2.10 | nmap-xml | evidence-1f137b0802bb5131dd02 (nmap-xml) | 2023-11-14T22:13:20+00:00 |
| network.port | 192.0.2.10 | nmap-xml | evidence-74bf3a9be2a51739262e (nmap-xml) | 2023-11-14T22:13:20+00:00 |
| network.host_state | 192.0.2.11 | nmap-xml | evidence-53be08919a6812bf6619 (nmap-xml) | 2023-11-14T22:13:20+00:00 |

Evidence records retained: **4**.
