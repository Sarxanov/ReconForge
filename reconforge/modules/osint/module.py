"""Passive OSINT module."""

from __future__ import annotations

from dataclasses import dataclass, field

from ...core.exceptions import ScopeError
from ...core.models import Asset
from ...core.scope import ScopeManager, normalize_target
from .provider import (
    CrtShProvider,
    DnsxProvider,
    OSINTProviderResult,
    SubfinderProvider,
    TheHarvesterProvider,
)


@dataclass
class OSINTInspectionResult:
    target: str
    providers: list[OSINTProviderResult] = field(default_factory=list)
    status: str = "no_data"
    assets: list[Asset] = field(default_factory=list)
    out_of_scope_names: list[str] = field(default_factory=list)
    out_of_scope_addresses: list[str] = field(default_factory=list)

    @property
    def error(self) -> str:
        return "; ".join(
            f"{provider.provider}: {provider.status}"
            for provider in self.providers
            if provider.status not in {"available", "completed", "no_data"}
            or provider.errors
        )


class OSINTModule:
    name = "osint.public"
    version = "3.1"
    description = "Scope-checked passive subdomain, certificate, email, and DNS intelligence."
    category = "osint"

    def __init__(
        self, providers=None, dnsx_provider=None, config_path=None, *, dry_run=False
    ) -> None:
        self.config_path = config_path
        self.dry_run = dry_run
        self.providers = list(
            (
                CrtShProvider(config_path, dry_run=dry_run),
                SubfinderProvider(config_path, dry_run=dry_run),
                TheHarvesterProvider(config_path, dry_run=dry_run),
            )
            if providers is None
            else providers
        )
        self.dnsx_provider = dnsx_provider or DnsxProvider(
            config_path, dry_run=dry_run
        )

    def run(
        self,
        target: str,
        scope: ScopeManager,
        *,
        confirmed: bool = False,
        timeout: float | None = None,
    ) -> OSINTInspectionResult:
        canonical = scope.validate_target(target, resolve=False)
        if normalize_target(canonical).is_ip:
            raise ScopeError("Passive OSINT collection requires a scoped domain name")
        if scope.require_confirmation and not confirmed:
            raise ScopeError("Explicit confirmation is required for OSINT collection")
        providers: list[OSINTProviderResult] = []
        for provider in self.providers:
            try:
                providers.append(provider.run(canonical, scope, timeout=timeout))
            except Exception as exc:  # noqa: BLE001
                providers.append(
                    OSINTProviderResult(
                        provider=getattr(provider, "name", provider.__class__.__name__),
                        status="failed",
                        errors=[str(exc) or exc.__class__.__name__],
                    )
                )

        discovered: dict[str, set[str]] = {canonical: {"explicit_target"}}
        out_of_scope_names: set[str] = set()
        for provider_result in providers:
            for observation in provider_result.observations:
                if observation.get("kind") not in {
                    "osint.discovered_name",
                    "osint.certificate_name",
                }:
                    continue
                value = observation.get("value")
                name = value.get("name") if isinstance(value, dict) else None
                if not isinstance(name, str) or not name:
                    continue
                try:
                    scoped_name = scope.validate_target(name, resolve=False)
                except ScopeError:
                    out_of_scope_names.add(name)
                    value["scope_decision"] = "out_of_scope"
                else:
                    discovered.setdefault(scoped_name, set()).add(
                        str(value.get("source") or provider_result.provider)
                    )
                    value["scope_decision"] = "in_scope"

        assets = [
            Asset(
                id=f"domain:{name}",
                address=name,
                hostname=name,
                asset_type="domain",
                metadata={"sources": sorted(sources)},
            )
            for name, sources in sorted(discovered.items())
        ]

        try:
            dns_result = self.dnsx_provider.run(
                sorted(discovered), scope, timeout=timeout
            )
        except Exception as exc:  # noqa: BLE001
            dns_result = OSINTProviderResult(
                provider="dnsx",
                status="failed",
                errors=[str(exc) or exc.__class__.__name__],
            )
        providers.append(dns_result)

        out_of_scope_addresses: set[str] = set()
        asset_ids = {asset.id for asset in assets}
        for observation in dns_result.observations:
            if observation.get("kind") != "osint.dns_record":
                continue
            value = observation.get("value")
            if not isinstance(value, dict):
                continue
            host = value.get("hostname")
            record_value = value.get("value")
            if not isinstance(host, str) or host not in discovered:
                value["scope_decision"] = "out_of_scope"
                if isinstance(host, str):
                    out_of_scope_names.add(host)
                continue
            value["scope_decision"] = "in_scope"
            if not isinstance(record_value, str):
                continue
            record_type = value.get("record_type")
            if record_type == "CNAME":
                try:
                    cname = scope.validate_target(record_value.rstrip("."), resolve=False)
                except ScopeError:
                    out_of_scope_names.add(record_value.rstrip(".").lower())
                    value["derived_scope_decision"] = "out_of_scope"
                else:
                    value["derived_scope_decision"] = "in_scope"
                    asset_id = f"domain:{cname}"
                    if asset_id not in asset_ids:
                        assets.append(
                            Asset(
                                id=asset_id,
                                address=cname,
                                hostname=cname,
                                asset_type="domain",
                                metadata={"sources": ["dnsx_cname"]},
                            )
                        )
                        asset_ids.add(asset_id)
            elif record_type in {"A", "AAAA"}:
                address = record_value.strip("[]")
                try:
                    scoped_address = scope.validate_target(address, resolve=False)
                except ScopeError:
                    out_of_scope_addresses.add(address)
                    value["derived_scope_decision"] = "out_of_scope"
                else:
                    value["derived_scope_decision"] = "in_scope"
                    asset_id = f"ip:{scoped_address}"
                    if asset_id not in asset_ids:
                        assets.append(
                            Asset(
                                id=asset_id,
                                address=scoped_address,
                                hostname=host,
                                asset_type="ip",
                                metadata={"sources": ["dnsx"]},
                            )
                        )
                        asset_ids.add(asset_id)

        has_observations = any(item.observations for item in providers)
        has_partial_providers = any(
            item.status in {"failed", "skipped", "partial"} or item.errors
            for item in providers
        )
        status = (
            "no_data"
            if not has_observations
            else "partial"
            if has_partial_providers
            else "completed"
        )
        return OSINTInspectionResult(
            target=canonical,
            providers=providers,
            status=status,
            assets=assets,
            out_of_scope_names=sorted(out_of_scope_names),
            out_of_scope_addresses=sorted(out_of_scope_addresses),
        )
