"""Analytics domain: behavior baselines, anomaly models and specialized detectors."""
from __future__ import annotations

from .registry import BUILTIN_DETECTOR_NAMES, SPECS, DetectorSpec, all_specs, get_spec

__all__ = ["BUILTIN_DETECTOR_NAMES", "SPECS", "DetectorSpec", "all_specs", "get_spec"]
