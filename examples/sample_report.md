# ReconForge 2.0 Assessment Report

> Illustrative report generated from the repository's sample XML fixture; these are not live scan results.

**Product:** THE PENTESTER'S SWISS ARMY KNIFE

**Generated:** 2026-12-10T00:00:00+00:00
**Assessment ID:** `sample-fixture`
**Assessment type:** nmap-import
**Status:** completed
**Started:** 2023-11-14T22:13:20+00:00
**Completed:** 2026-12-10T00:00:00+00:00
**Scope:** 192.0.2.10, 192.0.2.11
**Input:** `tests/fixtures/sample_scan.xml`

## Executive Summary

- Hosts discovered: **2**
- Hosts with open ports: **1**
- Open services: **2**
- HTTP inspections: **0**
- Security findings: **0**

## Discovered Assets

- `192.0.2.10` (app.example.test)
- `192.0.2.11`

## Host Analysis

### 192.0.2.10 (app.example.test)

**State:** up

| Port | Protocol | State | Service | Product | Version | Extra information |
| ---: | --- | --- | --- | --- | --- | --- |
| 22 | tcp | open | ssh | OpenSSH | 9.0 | protocol 2.0 |
| 443 | tcp | open | https | nginx | 1.24 | |

### 192.0.2.11

**State:** down

No ports were reported.

## HTTP Inspection Results

No HTTP inspection was requested.

## DNS Observations

No DNS lookup was requested.

## TLS Inspection Results

No TLS inspection was requested.

## Security Findings

No security findings were recorded.

## Limitations

Results reflect only the supplied scan data and explicitly requested HTTP inspections. Service banners and configuration observations do not establish exploitability.

## Conclusion

This report contains observations from the sample Nmap XML fixture and any explicitly requested HTTP inspections. Missing security headers are informational observations and are not, by themselves, proof of a vulnerability.
