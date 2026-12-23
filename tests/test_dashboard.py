import json
import re
from datetime import UTC, datetime, timedelta

import boto3
import build_dashboard
import pytest
from helpers import REGION
from sample_data import sample_records

import history
from scanners.common import Finding

NOW = datetime(2026, 6, 10, 3, 0, tzinfo=UTC)


def finding(resource_id, check="a", tags=None):
    return Finding(
        check=check,
        resource_id=resource_id,
        resource_type="T",
        region=REGION,
        estimated_monthly_cost_usd=1.0,
        severity="low",
        recommendation="",
        evidence={"tags": tags or {}},
    )


def record(findings, days_ago=0, failed=(), region=REGION):
    names = ("a", "b")
    started_at = NOW - timedelta(days=days_ago)
    return history.build_record(findings, names, set(names) - set(failed), region, started_at)


def prepare(records):
    return build_dashboard.prepare(records, False, NOW)


def test_first_seen_and_changes_since_previous_scan():
    data = prepare(
        [
            record([finding("kept"), finding("new")]),
            record([finding("kept"), finding("fixed")], days_ago=1),
            record([finding("kept")], days_ago=2),
        ]
    )

    assert data["changes"] == {"new": 1, "gone": 1}
    first_seen = {f["resource_id"]: f["first_seen"] for f in data["findings"]}
    assert first_seen == {
        "kept": (NOW - timedelta(days=2)).isoformat(),
        "new": NOW.isoformat(),
    }


def test_failed_check_is_not_counted_as_resolved():
    data = prepare([record([finding("x", check="b")], days_ago=1), record([], failed=["b"])])

    assert data["changes"] == {"new": 0, "gone": 0}
    assert data["scans"][-1]["status"] == "partial"


def test_other_regions_are_left_out_of_the_trend():
    data = prepare([record([], days_ago=1, region="us-east-1"), record([])])

    assert len(data["scans"]) == 1
    assert data["changes"] is None


def test_unknown_schema_version_is_rejected():
    with pytest.raises(ValueError, match="schema"):
        prepare([{**record([]), "schema_version": 99}])


def test_hostile_tag_cannot_break_out_of_the_data_block():
    hostile = "</script><script>alert(1)</script>"
    html = build_dashboard.render(prepare([record([finding("x", tags={"Name": hostile})])]))

    assert hostile not in html
    block = re.search(r'id="data">(.*?)</script>', html, re.S).group(1)
    assert json.loads(block)["findings"][0]["evidence"]["tags"]["Name"] == hostile


def test_bucket_load_reads_only_the_requested_days(ec2):
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="scans-test", CreateBucketConfiguration={"LocationConstraint": REGION})
    for days_ago in (0, 5, 6):
        history.save(s3, "scans-test", record([], days_ago=days_ago))

    records = build_dashboard.load_from_bucket(s3, "scans-test", NOW - timedelta(days=5))

    expected = {(NOW - timedelta(days=d)).isoformat() for d in (0, 5)}
    assert {r["started_at"] for r in records} == expected


def test_sample_is_labelled_and_covers_every_check():
    records = sample_records(NOW)
    data = build_dashboard.prepare(records, True, NOW)

    assert data["is_sample"] is True
    assert len({f["check"] for f in data["findings"]}) == 4
    assert all(f["estimated_monthly_cost_usd"] > 0 for f in data["findings"])
    assert [r["status"] for r in records].count("partial") == 1
