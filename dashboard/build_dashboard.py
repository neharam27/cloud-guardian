"""Build the read-only dashboard: one self-contained HTML file, no server needed.

    python dashboard/build_dashboard.py --sample --open
    python dashboard/build_dashboard.py --bucket <history bucket> --open

The page built from real scans contains resource IDs and tags: keep it private.
Only the --sample page is safe to publish.
"""

from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from history import SCHEMA_VERSION  # noqa: E402

DATA_PLACEHOLDER = "__DASHBOARD_DATA__"


def load_from_bucket(s3_client: Any, bucket: str, since: datetime) -> list[dict[str, Any]]:
    """Read every scan saved on or after the day of `since`."""
    paginator = s3_client.get_paginator("list_objects_v2")
    pages = paginator.paginate(
        Bucket=bucket, Prefix="scans/", StartAfter=f"scans/{since:%Y/%m/%d}"
    )
    keys = [obj["Key"] for page in pages for obj in page.get("Contents", [])]

    def read(key: str) -> dict[str, Any]:
        return json.loads(s3_client.get_object(Bucket=bucket, Key=key)["Body"].read())

    with ThreadPoolExecutor(max_workers=8) as pool:
        return list(pool.map(read, keys))


def _ok_checks(record: dict[str, Any]) -> set[str]:
    return {c["check"] for c in record["checks"] if c["status"] == "ok"}


def _finding_keys(record: dict[str, Any], checks: set[str]) -> set[tuple[str, str]]:
    return {(f["check"], f["resource_id"]) for f in record["findings"] if f["check"] in checks}


def prepare(records: list[dict[str, Any]], is_sample: bool, now: datetime) -> dict[str, Any]:
    """Reduce the scans to what the page shows: totals per scan, findings for the latest."""
    unknown = {r.get("schema_version") for r in records} - {SCHEMA_VERSION}
    if unknown:
        raise ValueError(f"Unsupported scan schema version(s): {unknown}")
    if not records:
        raise ValueError("No scans to show.")

    records = sorted(records, key=lambda r: r["started_at"])
    latest = records[-1]
    # Totals from different regions must not be drawn as one trend.
    records = [r for r in records if r["region"] == latest["region"]]

    first_seen: dict[tuple[str, str], str] = {}
    for record in records:
        for f in record["findings"]:
            first_seen.setdefault((f["check"], f["resource_id"]), record["started_at"])

    changes = None
    if len(records) > 1:
        # A check that failed in either scan says nothing about what appeared or went away.
        comparable = _ok_checks(latest) & _ok_checks(records[-2])
        before = _finding_keys(records[-2], comparable)
        after = _finding_keys(latest, comparable)
        changes = {"new": len(after - before), "gone": len(before - after)}

    return {
        "is_sample": is_sample,
        "built_at": now.isoformat(),
        "region": latest["region"],
        "scans": [
            {k: r[k] for k in ("started_at", "status", "estimated_monthly_waste_usd", "checks")}
            for r in records
        ],
        "changes": changes,
        "findings": [
            {**f, "first_seen": first_seen[(f["check"], f["resource_id"])]}
            for f in latest["findings"]
        ],
    }


def render(data: dict[str, Any]) -> str:
    """Put the data into the page. Tags are untrusted, so "<" must not end the script."""
    template = (HERE / "template.html").read_text(encoding="utf-8")
    return template.replace(DATA_PLACEHOLDER, json.dumps(data).replace("<", "\\u003c"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the Cloud Guardian dashboard.")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--sample", action="store_true", help="use made-up data")
    source.add_argument("--bucket", help="history bucket (terraform output history_bucket)")
    parser.add_argument("--days", type=int, default=90, help="days of history (default 90)")
    parser.add_argument("--open", action="store_true", help="open the page when it is built")
    args = parser.parse_args(argv)

    now = datetime.now(UTC)
    if args.sample:
        from sample_data import sample_records

        records = sample_records(now)
    else:
        import boto3

        records = load_from_bucket(boto3.client("s3"), args.bucket, now - timedelta(days=args.days))
        if not records:
            print(f"No scans in the last {args.days} day(s) in {args.bucket}.", file=sys.stderr)
            return 1

    # Separate names, so a page with real resource IDs is never mistaken for the demo.
    output = HERE / "dist" / ("sample.html" if args.sample else "dashboard.html")
    output.parent.mkdir(exist_ok=True)
    output.write_text(render(prepare(records, args.sample, now)), encoding="utf-8")
    print(f"Built {output} from {len(records)} scan(s).")
    if args.open:
        webbrowser.open(output.as_uri())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
