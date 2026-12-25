import json
import urllib.parse

from containment_handler import is_protected_entity, lambda_handler


def test_is_protected_entity():
    """Validate safety policy exemptions against exact/prefixed protected names."""
    assert is_protected_entity("admin") is True
    assert is_protected_entity("terraform-executor") is True
    assert is_protected_entity("svc-breakglass-ops") is True
    assert is_protected_entity("unauthorized-backdoor-user") is False


def test_soar_containment_attaches_deny_policy(mock_aws_environment):
    """Verify SOAR attaches DenyAll inline policy to rogue users and writes DynamoDB audit."""
    iam = mock_aws_environment["iam"]
    dynamodb = mock_aws_environment["dynamodb"]
    table_name = mock_aws_environment["table_name"]
    target_user = "unauthorized-backdoor-user"

    iam.create_user(UserName=target_user)

    alert_payload = {
        "alert_id": "ALT-TEST-9999",
        "timestamp": "2026-12-25T08:00:00Z",
        "rule_title": "Unauthorized IAM Persistence",
        "severity": "HIGH",
        "event_name": "CreateUser",
        "actor_arn": "arn:aws:iam::123456789012:user/attacker",
        "target_resource": target_user,
    }

    sns_event = {
        "Records": [
            {
                "Sns": {
                    "Message": json.dumps(alert_payload),
                }
            }
        ]
    }

    response = lambda_handler(sns_event, None)
    assert response["statusCode"] == 200

    # 1. Verify inline DenyAll policy on the target IAM user
    policy_response = iam.get_user_policy(
        UserName=target_user,
        PolicyName="SOAR-Automated-Containment-DenyAll",
    )
    raw_doc = policy_response["PolicyDocument"]
    if isinstance(raw_doc, str):
        policy_doc = json.loads(urllib.parse.unquote(raw_doc))
    else:
        policy_doc = raw_doc

    stmt = policy_doc["Statement"][0]
    assert stmt["Effect"] == "Deny"
    assert stmt["Action"] == "*"
    assert stmt["Resource"] == "*"

    # 2. Verify audit record in DynamoDB
    audit_items = dynamodb.scan(TableName=table_name)["Items"]
    assert len(audit_items) == 1
    assert audit_items[0]["IncidentID"]["S"] == "ALT-TEST-9999"
    assert audit_items[0]["ContainmentStatus"]["S"] == "SUCCESS"
