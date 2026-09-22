"""
Tests that all project packages and sub-packages are importable.

This verifies the directory structure is valid Python — every package
has an __init__.py and can be imported without errors.
"""

import importlib

import pytest

# Every package and sub-package in the project
ALL_PACKAGES = [
    "config",
    "ai",
    "ai.data",
    "ai.models",
    "ai.training",
    "ai.inference",
    "sdn",
    "sdn.controller",
    "sdn.topology",
    "sdn.monitoring",
    "security",
    "security.zero_trust",
    "security.detection",
    "security.explainability",
    "security.self_healing",
    "backend",
    "backend.api",
    "backend.services",
    "backend.models",
]


@pytest.mark.parametrize("package_name", ALL_PACKAGES)
def test_package_importable(package_name):
    """Each package should be importable without errors."""
    module = importlib.import_module(package_name)
    assert module is not None


@pytest.mark.parametrize("package_name", ALL_PACKAGES)
def test_package_has_docstring(package_name):
    """Each package should have a non-empty docstring."""
    module = importlib.import_module(package_name)
    assert module.__doc__ is not None, f"{package_name} is missing a docstring"
    assert len(module.__doc__.strip()) > 0, f"{package_name} has an empty docstring"
