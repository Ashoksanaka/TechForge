from __future__ import annotations

from app.knowledge.tropic.models import TropicAdRecord, TropicOverlayStats


def compute_stats(
    records: list[TropicAdRecord],
    *,
    missing_pids: int,
    missing_tids: int,
) -> TropicOverlayStats:
    pids = {pid for record in records for pid in record.pids}
    tids = {tid for record in records for tid in record.tids}
    return TropicOverlayStats(
        total_ad_records=len(records),
        records_with_pid=sum(1 for record in records if record.pids),
        records_with_tid=sum(1 for record in records if record.tids),
        unique_pids=len(pids),
        unique_tids=len(tids),
        missing_pids=missing_pids,
        missing_tids=missing_tids,
        records_with_cve=sum(1 for record in records if record.cve),
        records_with_cwe=sum(1 for record in records if record.cwe),
        records_with_capec=sum(1 for record in records if record.capec),
    )
