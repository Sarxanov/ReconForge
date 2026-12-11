"""Network scan module backed by the Nmap integration."""

from ...integrations.nmap import NmapIntegration


class NetworkScanner:
    name = "network.scan"
    version = "2.0"
    description = "Conservative Nmap service inventory for authorized targets."
    category = "network"

    def __init__(self, integration: NmapIntegration | None = None) -> None:
        self.integration = integration or NmapIntegration()

    def run(self, targets, scope, *, confirmed=False, timeout=600.0):
        return self.integration.scan(
            targets, scope, confirmed=confirmed, timeout=timeout
        )
