import os
import sys
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

ROOT_DIR = Path(__file__).resolve().parent.parent
for rel in ("src/detection", "src/soar"):
    target = str(ROOT_DIR / rel)
    if target not in sys.path:
        sys.path.insert(0, target)


@pytest.fixture(autouse=True)
def aws_credentials(monkeypatch):
    """Mocked AWS credentials for pytest execution."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")


@pytest.fixture
def mock_aws_environment(monkeypatch):
    """Initialize mocked AWS services for pipeline integration testing."""
    bucket_name = "cloud-siem-telemetry-lake-123456789012"
    table_name = "cloud-siem-incident-audit-log"

    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        sns = boto3.client("sns", region_name="us-east-1")
        iam = boto3.client("iam", region_name="us-east-1")
        dynamodb = boto3.client("dynamodb", region_name="us-east-1")

        # 1. Create S3 Telemetry Bucket
        s3.create_bucket(Bucket=bucket_name)

        # 2. Create SNS Alert Topic
        sns_response = sns.create_topic(Name="cloud-siem-alerts-topic")
        topic_arn = sns_response["TopicArn"]
        monkeypatch.setenv("SNS_TOPIC_ARN", topic_arn)

        # 3. Create DynamoDB Audit Table
        dynamodb.create_table(
            TableName=table_name,
            KeySchema=[
                {"AttributeName": "IncidentID", "KeyType": "HASH"},
                {"AttributeName": "Timestamp", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": "IncidentID", "AttributeType": "S"},
                {"AttributeName": "Timestamp", "AttributeType": "S"},
            ],
            BillingMode="PAY_PER_REQUEST",
        )
        monkeypatch.setenv("DYNAMODB_TABLE", table_name)

        yield {
            "s3": s3,
            "sns": sns,
            "iam": iam,
            "dynamodb": dynamodb,
            "bucket_name": bucket_name,
            "topic_arn": topic_arn,
            "table_name": table_name,
        }
