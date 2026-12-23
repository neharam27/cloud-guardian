"""Scan history: one JSON document per scan, written to S3 for the dashboard.

The findings table keeps the current state of each finding. It cannot say what the total
was last month, so every scan is also saved here as it was.

Keys sort chronologically (scans/YYYY/MM/DD/<timestamp>-<suffix>.json), so a reader can
list a date range without an index.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime
from typing import Any

from scanners.common import Finding

# Increase this when the document layout changes in a way readers must handle.
SCHEMA_VERSION = 1


def _total(findings: list[Finding]) -> float:
    return round(sum(f.estimated_monthly_cost_usd for f in findings), 2)


def build_record(
    findings: list[Finding],
    check_names: tuple[str, ...],
    succeeded_checks: set[str],
    region: str,
    started_at: datetime,
) -> dict[str, Any]:
    """Build the document for one scan. started_at must be in UTC.

    `status` is "partial" when any check failed. Readers must not treat a partial scan's
    totals as a real drop in waste.
    """
    checks: list[dict[str, Any]] = []
    for name in check_names:
        if name not in succeeded_checks:
            checks.append({"check": name, "status": "failed"})
            continue
        found = [f for f in findings if f.check == name]
        checks.append(
            {
                "check": name,
                "status": "ok",
                "finding_count": len(found),
                "estimated_monthly_waste_usd": _total(found),
            }
        )

    return {
        "schema_version": SCHEMA_VERSION,
        "scan_id": f"{started_at:%Y%m%dT%H%M%SZ}-{uuid.uuid4().hex[:8]}",
        "started_at": started_at.isoformat(),
        "region": region,
        "status": "complete" if set(check_names) <= succeeded_checks else "partial",
        "finding_count": len(findings),
        "estimated_monthly_waste_usd": _total(findings),
        "checks": checks,
        "findings": [f.to_dict() for f in findings],
    }


def save(s3_client: Any, bucket: str, record: dict[str, Any]) -> str:
    """Write the record and return its S3 key."""
    day = datetime.fromisoformat(record["started_at"])
    key = f"scans/{day:%Y/%m/%d}/{record['scan_id']}.json"
    s3_client.put_object(
        Bucket=bucket,
        Key=key,
        Body=json.dumps(record, default=str).encode(),
        ContentType="application/json",
    )
    return key
