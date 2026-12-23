"""Every scan is saved to S3, and a history problem never hides a finding."""

import json

import boto3
import pytest
from helpers import REGION, make_topic_with_queue, make_volume, read_email, read_emails

import handler

BUCKET = "guardian-history-test"


@pytest.fixture
def s3(ec2, monkeypatch):
    client = boto3.client("s3", region_name=REGION)
    client.create_bucket(Bucket=BUCKET, CreateBucketConfiguration={"LocationConstraint": REGION})
    monkeypatch.setenv("HISTORY_BUCKET", BUCKET)
    monkeypatch.setenv("MIN_AGE_DAYS", "0")
    return client


def saved_scans(s3):
    objects = s3.list_objects_v2(Bucket=BUCKET).get("Contents", [])
    return {
        o["Key"]: json.loads(s3.get_object(Bucket=BUCKET, Key=o["Key"])["Body"].read())
        for o in objects
    }


def break_eip_scanner(monkeypatch):
    def fail(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(handler.eip_unassociated, "scan", fail)


def test_scan_is_saved_with_findings_and_totals_per_check(ec2, s3):
    volume_id = make_volume(ec2, size=100)
    allocation_id = ec2.allocate_address(Domain="vpc")["AllocationId"]

    result = handler.lambda_handler({}, None)
    [record] = saved_scans(s3).values()

    assert {f["resource_id"] for f in record["findings"]} == {volume_id, allocation_id}
    assert record["status"] == "complete"
    assert record["estimated_monthly_waste_usd"] == result["estimated_monthly_waste_usd"]
    assert {c["check"]: c["finding_count"] for c in record["checks"]} == {
        "ebs-unattached-volume": 1,
        "eip-unassociated": 1,
        "ebs-old-snapshot": 0,
        "ec2-long-stopped-instance": 0,
    }


def test_empty_scans_are_saved_too_each_in_its_own_dated_file(s3):
    handler.lambda_handler({}, None)
    handler.lambda_handler({}, None)

    scans = saved_scans(s3)
    assert len(scans) == 2
    for key, record in scans.items():
        assert record["finding_count"] == 0
        assert key.startswith(f"scans/{record['started_at'][:10].replace('-', '/')}/")


def test_failed_check_marks_the_scan_partial(ec2, s3, monkeypatch):
    volume_id = make_volume(ec2)
    break_eip_scanner(monkeypatch)

    handler.lambda_handler({}, None)
    [record] = saved_scans(s3).values()

    assert record["status"] == "partial"
    assert {"check": "eip-unassociated", "status": "failed"} in record["checks"]
    assert [f["resource_id"] for f in record["findings"]] == [volume_id]


def test_history_failure_is_reported_and_does_not_hide_findings(ec2, s3, monkeypatch):
    topic_arn, sqs, queue_url = make_topic_with_queue()
    monkeypatch.setenv("SNS_TOPIC_ARN", topic_arn)
    monkeypatch.setenv("HISTORY_BUCKET", "no-such-bucket")
    volume_id = make_volume(ec2)

    result = handler.lambda_handler({}, None)

    assert result["errors"] == ["scan-history: NoSuchBucket"]
    message = read_email(sqs, queue_url)["Message"]
    assert volume_id in message
    assert "scan-history: NoSuchBucket" in message


def test_saved_scan_and_email_never_contain_each_others_secrets(
    ec2, s3, approvals_table, monkeypatch
):
    """Approval tokens go in the email only, never in the history files."""
    topic_arn, sqs, queue_url = make_topic_with_queue()
    monkeypatch.setenv("SNS_TOPIC_ARN", topic_arn)
    monkeypatch.setenv("APPROVALS_TABLE", approvals_table.name)
    monkeypatch.setenv("APPROVER_URL", "https://approver.example/")
    make_volume(ec2)

    handler.lambda_handler({}, None)

    [email] = read_emails(sqs, queue_url)
    token = email["Message"].split("https://approver.example/?t=")[1].split()[0]
    [record] = saved_scans(s3).values()
    assert token not in json.dumps(record)


def test_no_history_without_a_bucket(ec2, s3, monkeypatch):
    monkeypatch.delenv("HISTORY_BUCKET")

    assert handler.lambda_handler({}, None)["errors"] == []
    assert saved_scans(s3) == {}


def test_check_names_match_the_scanners_that_run(ec2):
    _, _, succeeded = handler.run_scanners(ec2, REGION, 3)

    assert set(handler.CHECK_NAMES) == succeeded
