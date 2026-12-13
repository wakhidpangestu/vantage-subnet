"""Pytest configuration for end-to-end tests under tests/e2e/."""

from __future__ import annotations

import pytest


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Tag all tests collected under tests/e2e/ with the `e2e` marker."""
    marker = pytest.mark.e2e
    for item in items:
        item.add_marker(marker)
