import gzip
import io
import json
import logging
import os
import urllib.parse
from datetime import datetime, timezone

import boto3

logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Reuse clients across warm Lambda invocations
s3_client = boto3.client("s3")
sns_client = boto3.client("sns")

SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "").strip()

SUSPICIOUS_IAM_EVENTS = {
    "CreateUser",
    "CreateAccessKey",
    "AttachUserPolicy",
    "AttachRolePolicy",
    "AttachGroupPolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "CreatePolicyVersion",
}

CRITICAL_POLICIES = {
    "arn:aws:iam::aws:policy/AdministratorAccess",
    "arn:aws:iam::aws:policy/IAMFullAccess",
}


def evaluate_sigma_rule(record: dict) -> dict | None:
    """Evaluate a single CloudTrail record against IAM persistence/priv-esc logic."""
    event_source = record.get("eventSource", "")
    event_name = record.get("eventName", "")
    request_params = record.get("requestParameters") or {}

    is_iam_event = event_source == "iam.amazonaws.com"
    is_suspicious_event = is_iam_event and event_name in SUSPICIOUS_IAM_EVENTS

    attached_policy = request_params.get("policyArn", "")
    is_critical_policy = is_iam_event and (attached_policy in CRITICAL_POLICIES)

    if not (is_suspicious_event or is_critical_policy):
        return None

    user_identity = record.get("userIdentity") or {}
    target_resource = (
        request_params.get("userName")
        or request_params.get("roleName")
        or request_params.get("groupName")
        or request_params.get("policyArn")
        or "N/A"
    )

    return {
        "alert_id": f"ALT-{record.get('eventID', 'unknown')}",
        "timestamp": record.get("eventTime", datetime.now(timezone.utc).isoformat()),
        "rule_title": "Unauthorized IAM Persistence or Privilege Escalation",
        "severity": "HIGH",
        "mitre_attack": ["T1136.003", "T1098"],
        "event_name": event_name,
        "event_source": event_source,
        "error_code": record.get("errorCode"),
        "aws_account_id": record.get("recipientAccountId"),
        "aws_region": record.get("awsRegion"),
        "actor_arn": user_identity.get("arn") or user_identity.get("principalId") or "Unknown",
        "actor_type": user_identity.get("type", "Unknown"),
        "source_ip": record.get("sourceIPAddress", "Unknown"),
        "target_resource": target_resource,
        "raw_record": record,
    }


def lambda_handler(event, context):
    """Process incoming CloudTrail .json.gz objects from S3 event notifications."""
    if not SNS_TOPIC_ARN:
        logger.warning("SNS_TOPIC_ARN is not set; alerts will be logged only.")

    alerts_triggered = 0
    processed_objects = 0

    for s3_record in event.get("Records", []):
        bucket_name = s3_record["s3"]["bucket"]["name"]
        object_key = urllib.parse.unquote_plus(s3_record["s3"]["object"]["key"])

        if not object_key.endswith(".json.gz") or "CloudTrail-Digest" in object_key:
            logger.info(f"Skipping non-log object: s3://{bucket_name}/{object_key}")
            continue

        logger.info(f"Processing telemetry file: s3://{bucket_name}/{object_key}")

        try:
            response = s3_client.get_object(Bucket=bucket_name, Key=object_key)
            compressed_body = response["Body"].read()

            with gzip.GzipFile(fileobj=io.BytesIO(compressed_body)) as gz:
                log_data = json.loads(gz.read().decode("utf-8"))

            records = log_data.get("Records", [])
            processed_objects += 1
            logger.info(f"Extracted {len(records)} CloudTrail records from {object_key}.")

            for record in records:
                alert = evaluate_sigma_rule(record)
                if not alert:
                    continue

                alerts_triggered += 1
                logger.warning(
                    f"DETECTION MATCH: {alert['rule_title']} | "
                    f"event={alert['event_name']} | actor={alert['actor_arn']}"
                )

                if SNS_TOPIC_ARN:
                    sns_client.publish(
                        TopicArn=SNS_TOPIC_ARN,
                        Subject=f"[SIEM ALERT - HIGH] {alert['rule_title']}"[:100],
                        Message=json.dumps(alert, default=str),
                        MessageAttributes={
                            "Severity": {"DataType": "String", "StringValue": alert["severity"]},
                            "EventName": {"DataType": "String", "StringValue": alert["event_name"]},
                        },
                    )
        except Exception:
            logger.error(
                f"Error processing s3://{bucket_name}/{object_key}",
                exc_info=True,
            )
            raise

    logger.info(
        f"Execution complete. processed_objects={processed_objects}, "
        f"alerts_triggered={alerts_triggered}"
    )
    return {
        "statusCode": 200,
        "body": json.dumps(
            {
                "processed_objects": processed_objects,
                "alerts_triggered": alerts_triggered,
            }
        ),
    }
