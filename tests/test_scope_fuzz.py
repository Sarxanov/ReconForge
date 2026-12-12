"""Hypothesis examples for scope parsing invariants."""

from hypothesis import given
from hypothesis import strategies as st

from reconforge.core.exceptions import ScopeError
from reconforge.core.scope import normalize_target


@given(st.text(max_size=80))
def test_target_normalization_is_stable_or_rejected(value):
    try:
        identity = normalize_target(value)
    except (ScopeError, ValueError):
        return
    assert normalize_target(identity.canonical).canonical == identity.canonical


@given(
    st.from_regex(
        r"(?:[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,8}",
        fullmatch=True,
    )
)
def test_hostname_normalization_is_lowercase_and_without_trailing_dot(hostname):
    identity = normalize_target(hostname.upper() + ".")
    assert identity.canonical == hostname
