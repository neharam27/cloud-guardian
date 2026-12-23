"""Made-up scans for demos.

The fake account is scanned by the real scanners and recorded by the real history code,
so the sample always has the same format as a real scan.
"""

from __future__ import annotations

import random
from datetime import datetime, timedelta
from typing import Any

import history
from scanners import ebs_unattached, ec2_stopped, eip_unassociated, snapshots_old
from scanners.common import Finding

REGION = "ap-south-1"
DAYS = 90
FAILED_SCAN_DAYS_AGO = 17

# (size GiB, type, age today in days, days ago it was cleaned up or None, tags)
VOLUMES = [
    (500, "gp3", 64, None, {"Name": "analytics-scratch", "team": "data"}),
    (200, "io1", 41, None, {"Name": "orders-db-old", "team": "payments"}),
    (100, "gp2", 212, None, {"Name": "jenkins-workspace"}),
    (80, "gp3", 12, None, {"team": "web"}),
    (30, "gp3", 150, None, {}),
    (1000, "st1", 170, 9, {"Name": "log-archive-tmp", "team": "platform"}),
    (250, "gp2", 130, 33, {"Name": "staging-restore"}),
]
# (volume size GiB, age today in days, days ago it was cleaned up or None, description, tags)
SNAPSHOTS = [
    (500, 400, None, "before analytics migration", {"team": "data"}),
    (100, 260, None, "jenkins upgrade rollback", {}),
    (50, 118, None, "manual backup", {"team": "web"}),
    (40, 95, None, "", {}),
    (300, 310, 48, "orders-db pre-upgrade", {"team": "payments"}),
]
# (first day unassociated, days ago it was cleaned up or None, tags)
ADDRESSES = [
    (75, None, {"Name": "old-vpn"}),
    (22, None, {}),
    (0, None, {"Name": "load-test"}),
    (90, 60, {"Name": "bastion"}),
]
# (type, disk GiB, stopped this many days ago, days ago it was cleaned up or None, tags)
INSTANCES = [
    ("t3.large", 120, 54, None, {"Name": "qa-runner", "team": "web"}),
    ("m5.xlarge", 300, 88, 26, {"Name": "etl-legacy", "team": "data"}),
]


class FakeEc2:
    """Answers the scanners' read calls as the account looked `days_ago` days ago."""

    def __init__(self, today: datetime, days_ago: int):
        self.today = today
        self.days_ago = days_ago
        # Fixed seeds give every resource the same ID in every scan.
        self.rng = {p: random.Random(p) for p in ("vol", "disk", "snap", "eipalloc", "i")}
        # Built once: the stopped-instance scanner asks for the instances, then their disks.
        self.instances, self.disks = self._stopped()

    def _id(self, prefix: str, stream: str | None = None) -> str:
        return f"{prefix}-0{self.rng[stream or prefix].getrandbits(64):016x}"

    def _exists(self, age: int, cleaned_up: int | None) -> bool:
        return age >= self.days_ago and (cleaned_up is None or cleaned_up < self.days_ago)

    @staticmethod
    def _tags(tags: dict[str, str]) -> list[dict[str, str]]:
        return [{"Key": k, "Value": v} for k, v in tags.items()]

    def describe_addresses(self) -> dict[str, Any]:
        addresses = []
        for i, (since, cleaned_up, tags) in enumerate(ADDRESSES):
            address = {
                "PublicIp": f"203.0.113.{10 + i}",  # reserved for documentation
                "AllocationId": self._id("eipalloc"),
                "Domain": "vpc",
                "NetworkBorderGroup": REGION,
                "Tags": self._tags(tags),
            }
            if self._exists(since, cleaned_up):
                addresses.append(address)
        return {"Addresses": addresses}

    def describe_images(self, **kwargs: Any) -> dict[str, Any]:
        return {"Images": []}

    def _unattached(self) -> list[dict[str, Any]]:
        volumes = []
        for size, volume_type, age, cleaned_up, tags in VOLUMES:
            volume = {
                "VolumeId": self._id("vol"),
                "Size": size,
                "VolumeType": volume_type,
                "State": "available",
                "AvailabilityZone": f"{REGION}a",
                "Encrypted": size != 100,
                "CreateTime": self.today - timedelta(days=age),
                "Tags": self._tags(tags),
            }
            if self._exists(age, cleaned_up):
                volumes.append(volume)
        return volumes

    def _stopped(self) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """The stopped instances and the disks attached to them."""
        instances, disks = [], []
        for instance_type, size, stopped, cleaned_up, tags in INSTANCES:
            disk = {"VolumeId": self._id("vol", "disk"), "Size": size, "VolumeType": "gp3"}
            stopped_at = self.today - timedelta(days=stopped)
            instance = {
                "InstanceId": self._id("i"),
                "InstanceType": instance_type,
                "State": {"Name": "stopped"},
                "StateTransitionReason": f"User initiated ({stopped_at:%Y-%m-%d %H:%M:%S} GMT)",
                "LaunchTime": stopped_at - timedelta(days=60),
                "Placement": {"AvailabilityZone": f"{REGION}a"},
                "BlockDeviceMappings": [{"Ebs": {"VolumeId": disk["VolumeId"]}}],
                "Tags": self._tags(tags),
            }
            if self._exists(stopped, cleaned_up):
                instances.append(instance)
                disks.append(disk)
        return instances, disks

    def _snapshots(self) -> list[dict[str, Any]]:
        snapshots = []
        for size, age, cleaned_up, description, tags in SNAPSHOTS:
            snapshot = {
                "SnapshotId": self._id("snap"),
                "VolumeId": f"vol-0{size:016x}",
                "VolumeSize": size,
                "State": "completed",
                "StartTime": self.today - timedelta(days=age),
                "Description": description,
                "Encrypted": True,
                "Tags": self._tags(tags),
            }
            if self._exists(age, cleaned_up):
                snapshots.append(snapshot)
        return snapshots

    def _volumes(self, filters: list[dict[str, Any]]) -> list[dict[str, Any]]:
        by_id = any(f["Name"] == "volume-id" for f in filters)
        return self.disks if by_id else self._unattached()

    def get_paginator(self, operation: str) -> Any:
        pages = {
            "describe_volumes": lambda kw: {"Volumes": self._volumes(kw.get("Filters", []))},
            "describe_snapshots": lambda kw: {"Snapshots": self._snapshots()},
            "describe_instances": lambda kw: {"Reservations": [{"Instances": self.instances}]},
        }[operation]

        class Paginator:
            def paginate(self, **kwargs: Any) -> list[dict[str, Any]]:
                return [pages(kwargs)]

        return Paginator()


def _scan_as_of(today: datetime, days_ago: int) -> dict[str, Any]:
    now = today - timedelta(days=days_ago)

    def ec2() -> FakeEc2:
        return FakeEc2(today, days_ago)

    results: dict[str, list[Finding]] = {
        ebs_unattached.CHECK_NAME: ebs_unattached.scan(ec2(), REGION, now=now),
        eip_unassociated.CHECK_NAME: eip_unassociated.scan(ec2(), REGION),
        snapshots_old.CHECK_NAME: snapshots_old.scan(ec2(), REGION, now=now),
        ec2_stopped.CHECK_NAME: ec2_stopped.scan(ec2(), REGION, now=now),
    }
    check_names = tuple(results)
    if days_ago == FAILED_SCAN_DAYS_AGO:
        del results[eip_unassociated.CHECK_NAME]

    findings = [f for found in results.values() for f in found]
    findings.sort(key=lambda f: f.estimated_monthly_cost_usd, reverse=True)
    return history.build_record(findings, check_names, set(results), REGION, now)


def sample_records(today: datetime) -> list[dict[str, Any]]:
    """One scan a day for DAYS days, ending at `today` (UTC). One of them is partial."""
    return [_scan_as_of(today, days_ago) for days_ago in range(DAYS - 1, -1, -1)]
