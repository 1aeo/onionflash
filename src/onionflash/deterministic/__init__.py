"""Deterministic news quality path: zero-LLM rules ordered by pipeline stage.

Modules:
- ``sources``: canonical text extraction, quote stripping, TROVE/CVE/proposal IDs, authority & clustering.
- ``triage``: pre-draft/pre-update skips (housekeeping table, MR/spec signal, stale issues, repeat updates, recency).
- ``prose``: post-LLM headline/summary/impact normalization, overlap detection, advice & hedge checks.
- ``labels``: source label bounds, priority calibration, closed-fix & lifecycle state reconciliation.
- ``guards``: completed-action (`DONE`) verification and pre-publication `final_holds`.
"""

from __future__ import annotations

from . import guards, labels, prose, sources, triage

__all__ = ["guards", "labels", "prose", "sources", "triage"]
