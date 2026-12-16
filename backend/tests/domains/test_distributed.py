"""Distributed-domain wrapper tests (re-exported from tests/distributed).

Run standalone: pytest tests/domains/test_distributed.py
The canonical test suite lives in backend/tests/distributed/; this module makes the
same tests discoverable under tests/domains/ as well. Fixtures from
tests/distributed/conftest.py are imported explicitly because that conftest is not
in the ancestor chain of this module.
"""
from __future__ import annotations

import sys
from pathlib import Path

_TESTS_DIR = str(Path(__file__).resolve().parents[1])
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

from tests.distributed.conftest import *  # noqa: E402,F401,F403
from tests.distributed.test_probe_queue import *  # noqa: E402,F401,F403
from tests.distributed.test_probe_agent import *  # noqa: E402,F401,F403
from tests.distributed.test_distributed_api import *  # noqa: E402,F401,F403
from tests.distributed.test_distributed_center import *  # noqa: E402,F401,F403
from tests.distributed.test_probe_deploy_info import *  # noqa: E402,F401,F403
