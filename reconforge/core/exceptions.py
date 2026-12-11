"""Shared application exceptions."""


class ReconForgeError(Exception):
    """Base class for expected operational errors."""


class ScopeError(ReconForgeError, ValueError):
    """A target is invalid or outside the configured assessment scope."""


class ConfigurationError(ReconForgeError, ValueError):
    """Configuration is missing or invalid."""


class ModuleUnavailableError(ReconForgeError):
    """A module cannot run because a required dependency or capability is absent."""
