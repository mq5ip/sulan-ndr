"""Capture domain test entry point.

The capture suite lives in tests/capture (run `pytest tests/capture`); this
wrapper re-exports those tests so they are also discoverable at the
conventional tests/domains/ path.
"""

import sys
from pathlib import Path

_TESTS_DIR = str(Path(__file__).resolve().parents[1])
if _TESTS_DIR not in sys.path:
    sys.path.insert(0, _TESTS_DIR)

from capture.test_pcap_io import *  # noqa: F401,F403,E402
from capture.test_parsers import *  # noqa: F401,F403,E402
from capture.test_analyzer import *  # noqa: F401,F403,E402
from capture.test_demo_pcap import *  # noqa: F401,F403,E402
from capture.test_capture_api import *  # noqa: F401,F403,E402
from capture.test_capture_health_recovery import *  # noqa: F401,F403,E402
from capture.test_capture_bytecode_hygiene import *  # noqa: F401,F403,E402
from capture.test_tls_decrypt import *  # noqa: F401,F403,E402
from capture.test_tls_decrypt_api import *  # noqa: F401,F403,E402
