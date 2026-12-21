"""Verify AWS Config imports against synthetic session observations."""

import json

import pytest

from core.cloud_inventory import import_aws_config
from core.parser import import_scan
from main import arguments


def test_import_preserves_matches_and_unmatched_inventory(ctx, fixture_xml, tmp_path):
    import_scan(fixture_xml, ctx)
    export = tmp_path / "aws.json"
    ec2 = {
        "accountId": "000000000001",
        "resourceId": "i-example",
        "resourceType": "AWS::EC2::Instance",
        "awsRegion": "us-east-1",
        "configurationItemCaptureTime": "2026-12-06T12:00:00Z",
        "configuration": {"privateIpAddress": "192.0.2.10"},
    }
    export.write_text(
        json.dumps(
            {
                "Results": [
                    json.dumps(ec2),
                    dict(
                        ec2, resourceId="i-other", configuration={"privateIpAddress": "192.0.2.99"}
                    ),
                ]
            }
        )
    )
    assert arguments(["--import-aws-config", str(export)]).import_aws_config == [export]
    report = json.loads(import_aws_config(ctx, export).read_text())
    matched, unmatched = report["resources"]
    assert matched["status"] == "endpoint-matched"
    assert matched["observed_at"] == ec2["configurationItemCaptureTime"]
    assert {entry["ip"] for entry in matched["observed_services"]} == {"192.0.2.10"}
    assert unmatched["status"] == "unmatched" and not unmatched["observed_services"]


def test_paginated_import_fails_without_creating_artifacts(ctx, tmp_path):
    export = tmp_path / "aws.json"
    export.write_text('{"Results": [], "NextToken": "more"}')
    with pytest.raises(ValueError, match="paginated"):
        import_aws_config(ctx, export)
    assert not list(ctx.dirs["artifacts"].glob("aws_inventory_*.json"))
