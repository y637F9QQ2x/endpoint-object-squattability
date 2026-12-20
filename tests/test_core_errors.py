"""The core's own exception types."""

from __future__ import annotations

import pytest

from endpoint_object_squattability.core.errors import (
    EndpointObjectSquattabilityError,
    LimitError,
    ParseError,
)


def test_parse_error_without_where():
    err = ParseError("bad value")
    assert str(err) == "bad value"
    assert err.reason == "bad value"
    assert err.where is None


def test_parse_error_with_where():
    err = ParseError("missing field", "objects[2]")
    assert str(err) == "objects[2]: missing field"
    assert err.reason == "missing field"
    assert err.where == "objects[2]"


def test_hierarchy():
    assert issubclass(ParseError, EndpointObjectSquattabilityError)
    assert issubclass(ParseError, ValueError)
    assert issubclass(LimitError, ParseError)
    with pytest.raises(EndpointObjectSquattabilityError):
        raise ParseError("x")
    with pytest.raises(ValueError):
        raise ParseError("x")
