import json

import pytest

from pentestsuite.core.authorization import (
    AuthorizationError,
    Scope,
    require_authorization,
)


def test_scope_from_targets_splits_networks_and_hosts():
    scope = Scope.from_targets(["10.0.0.0/24", "192.168.1.5", "app.example.com"])
    assert scope.contains_ip("10.0.0.7")
    assert scope.contains_ip("192.168.1.5")
    assert not scope.contains_ip("10.0.1.1")
    assert scope.contains_host("APP.example.com.")  # case/trailing-dot insensitive
    assert not scope.contains_host("other.example.com")


def test_bare_ip_becomes_host_route():
    scope = Scope.from_targets(["8.8.8.8"])
    assert scope.contains_ip("8.8.8.8")
    assert not scope.contains_ip("8.8.8.9")


def test_require_authorization_blocks_out_of_scope():
    scope = Scope.from_targets(["10.0.0.0/30"], confirmed=True)
    require_authorization(scope, "10.0.0.1")  # in scope, no raise
    with pytest.raises(AuthorizationError):
        require_authorization(scope, "10.0.0.99")


def test_require_authorization_requires_confirmation():
    scope = Scope.from_targets(["10.0.0.0/30"], confirmed=False)
    with pytest.raises(AuthorizationError, match="confirmed"):
        require_authorization(scope, "10.0.0.1")


def test_require_authorization_rejects_empty_scope():
    with pytest.raises(AuthorizationError):
        require_authorization(Scope(), "10.0.0.1")


def test_scope_from_file(tmp_path):
    payload = {
        "engagement": "unit-test",
        "confirmed": True,
        "targets": ["172.16.0.0/16", "host.test"],
    }
    p = tmp_path / "scope.json"
    p.write_text(json.dumps(payload))
    scope = Scope.from_file(p)
    assert scope.engagement == "unit-test"
    assert scope.confirmed is True
    assert scope.contains_ip("172.16.5.5")
    assert scope.contains_host("host.test")
