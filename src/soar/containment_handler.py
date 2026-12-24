import json
import logging
import os
from datetime import datetime, timezone

import boto3

# Configure Structured Logging
logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Initialize AWS clients
iam_client = boto3.client("iam")
dynamodb_client = boto3.client("dynamodb")

DYNAMODB_TABLE = os.environ.get("DYNAMODB_TABLE", "").strip()

# Exact/prefix-based safety exemptions (case-insensitive)
EXCLUDED_EXACT_USERS = {"admin", "breakglass", "terraform-executor"}
EXCLUDED_PREFIXES = ("awsreservedsso", "svc-breakglass-")

# Break-Glass & Protected Entities Exemption List (Safety Control)
EXPLICIT_DENY_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "SOARAutomatedContainmentDenyAll",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
        }
    ],
}


def is_protected_entity(target_name: str) -> bool:
    """Return True if the target IAM user matches an explicit safety exemption."""
    normalized = target_name.strip().lower()
    if normalized in EXCLUDED_EXACT_USERS:
        return True
    return any(normalized.startswith(prefix) for prefix in EXCLUDED_PREFIXES)


def isolate_iam_user(user_name: str) -> bool:
    """Attach an explicit inline DenyAll policy to neutralize IAM user API calls."""
    try:
        logger.info(f"Executing automated containment on IAM user: {user_name}")
        iam_client.put_user_policy(
            UserName=user_name,
            PolicyName="SOAR-Automated-Containment-DenyAll",
            PolicyDocument=json.dumps(EXPLICIT_DENY_POLICY),
        )
        logger.info(f"Attached DenyAll inline policy to {user_name}")
        return True
    except iam_client.exceptions.NoSuchEntityException:
        logger.warning(f"IAM user {user_name} does not exist or was already removed.")
        return False
    except Exception:
        logger.error(f"Failed to isolate IAM user {user_name}", exc_info=True)
        raise


def record_incident_audit(alert: dict, containment_status: str, action_taken: str) -> None:
    """Persist containment outcome to DynamoDB for auditability."""
    if not DYNAMODB_TABLE:
        logger.warning("DYNAMODB_TABLE is not set; skipping audit log persistence.")
        return

    now_utc = datetime.now(timezone.utc)
    alert_id = alert.get("alert_id") or f"ALT-{int(now_utc.timestamp())}"

    item = {
        "IncidentID": {"S": str(alert_id)},
        "Timestamp": {"S": now_utc.isoformat()},
        "RuleTitle": {"S": str(alert.get("rule_title", "Unknown"))},
        "Severity": {"S": str(alert.get("severity", "HIGH"))},
        "ActorARN": {"S": str(alert.get("actor_arn", "Unknown"))},
        "TargetResource": {"S": str(alert.get("target_resource", "Unknown"))},
        "ContainmentStatus": {"S": containment_status},
        "ActionTaken": {"S": action_taken},
        "RawAlert": {"S": json.dumps(alert, default=str)[:350000]},
    }

    try:
        dynamodb_client.put_item(TableName=DYNAMODB_TABLE, Item=item)
        logger.info(f"Recorded audit item {alert_id} in {DYNAMODB_TABLE}")
    except Exception:
        logger.error("Failed to record incident audit in DynamoDB", exc_info=True)
        raise


def lambda_handler(event, context):
    """Consume SNS security alerts and execute IAM containment playbooks."""
    processed_count = 0

    for record in event.get("Records", []):
        try:
            sns_message = record["Sns"]["Message"]
            alert = json.loads(sns_message)

            alert_id = alert.get("alert_id", "unknown")
            event_name = alert.get("event_name", "")
            target_resource = alert.get("target_resource", "")
            severity = alert.get("severity", "UNKNOWN")

            logger.info(
                f"SOAR triggered | alert_id={alert_id} | event={event_name} | severity={severity}"
            )

            if (
                event_name in {"CreateUser", "CreateAccessKey"}
                and target_resource
                and target_resource != "N/A"
            ):
                if "/" in target_resource:
                    target_resource = target_resource.rsplit("/", 1)[-1]

                if is_protected_entity(target_resource):
                    logger.warning(f"Target '{target_resource}' is exempt; skipping containment.")
                    record_incident_audit(
                        alert,
                        "SKIPPED",
                        f"Target '{target_resource}' protected by safety exemption.",
                    )
                else:
                    isolated = isolate_iam_user(target_resource)
                    if isolated:
                        record_incident_audit(
                            alert,
                            "SUCCESS",
                            f"Attached inline DenyAll policy to user '{target_resource}'.",
                        )
                    else:
                        record_incident_audit(
                            alert,
                            "FAILED",
                            f"User '{target_resource}' not found.",
                        )
            else:
                logger.info(f"No automated playbook for event '{event_name}'; logging only.")
                record_incident_audit(
                    alert,
                    "NO_ACTION",
                    f"No remediation playbook mapped for {event_name}.",
                )

            processed_count += 1
        except Exception:
            logger.error("Error executing SOAR containment playbook", exc_info=True)
            raise

    return {
        "statusCode": 200,
        "body": json.dumps({"processed_alerts": processed_count}),
    }
