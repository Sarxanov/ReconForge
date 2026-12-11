"""Registry adapter for scoped HTTP inspection."""

from ...http_inspector import inspect_http_url


class WebInspector:
    name = "web.inspect"
    version = "2.0"
    description = "Bounded scoped HTTP inspection, public metadata, and security-header analysis."
    category = "web"

    def run(self, url, scope, *, timeout=10.0, confirmed=False):
        return inspect_http_url(
            url, timeout=timeout, scope=scope, confirmed=confirmed
        )
