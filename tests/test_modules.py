"""Module-level tests that do not require network access."""

import pytest

from pentestsuite.core.authorization import AuthorizationError, Scope
from pentestsuite.modules import REGISTRY, PortScanner


def test_registry_names_match_classes():
    for name, cls in REGISTRY.items():
        assert cls.name == name
        assert cls.description


def test_module_refuses_unconfirmed_scope():
    scope = Scope.from_targets(["10.0.0.0/24"], confirmed=False)
    scanner = PortScanner(scope)
    with pytest.raises(AuthorizationError):
        list(scanner.run("10.0.0.5", ports=[80]))


def test_module_refuses_out_of_scope_target():
    scope = Scope.from_targets(["10.0.0.0/24"], confirmed=True)
    scanner = PortScanner(scope)
    with pytest.raises(AuthorizationError):
        list(scanner.run("192.168.0.1", ports=[80]))


def test_all_modules_expose_run():
    scope = Scope.from_targets(["10.0.0.1"], confirmed=True)
    for cls in REGISTRY.values():
        instance = cls(scope)
        assert callable(instance.run)
