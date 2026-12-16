"""Collection-time de-duplication for the tests/domains/test_distributed.py wrapper.

tests/distributed/ is the canonical home of the distributed-probe suite. The
wrapper module in this package re-exports the same test functions (same Python
objects) so the suite stays discoverable under tests/domains/. When both the
canonical modules and the wrapper are collected in the same pytest session,
drop the wrapper's duplicate node ids so every test is collected and executed
once. Running only the wrapper (pytest tests/domains/test_distributed.py) has
no canonical items in the session, so all of its tests still run.
"""
from __future__ import annotations

import pytest


def _is_wrapper_item(item) -> bool:
    path = item.nodeid.split("::", 1)[0].replace("\\", "/")
    parts = path.split("/")
    return parts[-1] == "test_distributed.py" and "domains" in parts


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(session, config, items):
    wrapper_items = [it for it in items if _is_wrapper_item(it)]
    if not wrapper_items:
        return
    canonical_obj_ids = {
        id(getattr(it, "obj", None))
        for it in items
        if not _is_wrapper_item(it)
    }
    duplicates = [
        it for it in wrapper_items
        if id(getattr(it, "obj", None)) in canonical_obj_ids
    ]
    if not duplicates:
        return
    duplicate_ids = {id(it) for it in duplicates}
    config.hook.pytest_deselected(items=duplicates)
    items[:] = [it for it in items if id(it) not in duplicate_ids]
