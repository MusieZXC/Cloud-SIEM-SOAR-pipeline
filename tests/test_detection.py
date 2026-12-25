import gzip
import io
import json
from pathlib import Path

import handler
from handler import evaluate_sigma_rule, lambda_handler

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


def test_evaluate_sigma_rule_positive():
    """Verify that an unauthorized CreateUser event triggers a HIGH-severity alert."""
    record = {
        "eventID": "test-uuid-1234",
        "eventTime": "2026-12-25T08:00:00Z",
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateUser",
        "recipientAccountId": "123456789012",
        "awsRegion": "us-east-1",
        "sourceIPAddress": "198.51.100.45",
        "userIdentity": {"arn": "arn:aws:iam::123456789012:user/attacker"},
        "requestParameters": {"userName": "unauthorized-backdoor-user"},
    }

    alert = evaluate_sigma_rule(record)

    assert alert is not None
    assert alert["severity"] == "HIGH"
    assert alert["event_name"] == "CreateUser"
    assert alert["target_resource"] == "unauthorized-backdoor-user"
    assert "T1136.003" in alert["mitre_attack"]


def test_evaluate_sigma_rule_negative():
    """Verify that benign events (e.g., DescribeInstances) do not trigger alerts."""
    record = {
        "eventSource": "ec2.amazonaws.com",
        "eventName": "DescribeInstances",
        "sourceIPAddress": "10.0.0.1",
    }

    assert evaluate_sigma_rule(record) is None


def test_detection_lambda_handler_s3_trigger(mock_aws_environment, monkeypatch):
    """Simulate a CloudTrail .json.gz upload to S3 and verify alert publishing."""
    s3 = mock_aws_environment["s3"]
    bucket_name = mock_aws_environment["bucket_name"]
    topic_arn = mock_aws_environment["topic_arn"]

    # Ensure module-level SNS_TOPIC_ARN points to the mocked moto topic
    monkeypatch.setattr(handler, "SNS_TOPIC_ARN", topic_arn)

    fixture_path = FIXTURES_DIR / "cloudtrail_createuser_event.json"
    with fixture_path.open("r", encoding="utf-8") as f:
        payload_data = json.load(f)

    gz_buffer = io.BytesIO()
    with gzip.GzipFile(fileobj=gz_buffer, mode="w") as gz:
        gz.write(json.dumps(payload_data).encode("utf-8"))

    object_key = "AWSLogs/123456789012/CloudTrail/us-east-1/2026/12/25/test_log.json.gz"
    s3.put_object(Bucket=bucket_name, Key=object_key, Body=gz_buffer.getvalue())

    s3_event = {
        "Records": [
            {
                "s3": {
                    "bucket": {"name": bucket_name},
                    "object": {"key": object_key},
                }
            }
        ]
    }

    response = lambda_handler(s3_event, None)

    assert response["statusCode"] == 200
    body = json.loads(response["body"])
    assert body["alerts_triggered"] == 1
