#!/usr/bin/env python3
"""Live Cyber Attack Simulator & Pipeline Verification Script.

Simulates unauthorized IAM user creation to test Detection & SOAR remediation.
"""

import argparse
import sys
import time

import boto3
from botocore.exceptions import ClientError

DEFAULT_ROGUE_USER = "simulated-attacker-user"
DEFAULT_TABLE_NAME = "cloud-siem-incident-audit-log"
POLICY_NAME = "SOAR-Automated-Containment-DenyAll"


def trigger_attack(iam_client, user_name: str) -> None:
    """Simulate an attack by creating a rogue IAM user."""
    print(f"[*] [1/3] Creating simulated rogue IAM user '{user_name}'...")
    try:
        resp = iam_client.create_user(UserName=user_name)
        print(f"[+] User created. ARN: {resp['User']['Arn']}")
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "EntityAlreadyExists":
            print(f"[!] User '{user_name}' already exists; proceeding with verification.")
        else:
            print(f"[-] Failed to create test user: {exc}")
            sys.exit(1)


def verify_containment(
    iam_client,
    dynamodb_client,
    user_name: str,
    table_name: str,
    timeout_seconds: int = 180,
    poll_interval: int = 5,
) -> bool:
    """Poll IAM and DynamoDB to verify automated SOAR containment."""
    attempts = max(1, timeout_seconds // poll_interval)
    print(
        f"[*] [2/3] Waiting for CloudTrail -> S3 -> Detection -> SOAR "
        f"(up to {timeout_seconds}s)..."
    )

    policy_found = False
    for attempt in range(1, attempts + 1):
        time.sleep(poll_interval)
        print(f" - Polling IAM policies (Attempt {attempt}/{attempts})...")
        try:
            policies = iam_client.list_user_policies(UserName=user_name)
            if POLICY_NAME in policies.get("PolicyNames", []):
                policy_found = True
                print(f"[+] SUCCESS: Inline '{POLICY_NAME}' attached to '{user_name}'.")
                break
        except ClientError as exc:
            print(f" - Polling error: {exc}")

    if not policy_found:
        print("[-] FAILURE: Containment policy was not attached before timeout.")
        return False

    print("[*] [3/3] Querying DynamoDB incident audit log...")
    try:
        resp = dynamodb_client.scan(
            TableName=table_name,
            FilterExpression="TargetResource = :target",
            ExpressionAttributeValues={":target": {"S": user_name}},
        )
        items = resp.get("Items", [])
        print(f"[+] Matching Audit Records Found: {len(items)}")
        for item in items:
            incident_id = item.get("IncidentID", {}).get("S", "N/A")
            status = item.get("ContainmentStatus", {}).get("S", "N/A")
            action = item.get("ActionTaken", {}).get("S", "N/A")
            print(f" - {incident_id} | status={status} | action={action}")
    except ClientError as exc:
        print(f"[!] Could not query DynamoDB audit log: {exc}")

    return True


def cleanup(iam_client, user_name: str) -> None:
    """Remove inline containment policy and delete the simulated IAM user."""
    print(f"[*] Cleaning up simulation user '{user_name}'...")
    try:
        iam_client.delete_user_policy(UserName=user_name, PolicyName=POLICY_NAME)
        print(f"[+] Removed inline policy '{POLICY_NAME}'.")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            print(f"[!] Policy cleanup warning: {exc}")

    try:
        iam_client.delete_user(UserName=user_name)
        print(f"[+] Deleted IAM user '{user_name}'.")
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
            print(f"[-] User cleanup error: {exc}")


def main() -> None:
    parser = argparse.ArgumentParser(description="SIEM/SOAR Live Attack Simulator")
    parser.add_argument("--user-name", default=DEFAULT_ROGUE_USER)
    parser.add_argument("--table-name", default=DEFAULT_TABLE_NAME)
    parser.add_argument("--region", default=None)
    parser.add_argument("--profile", default=None)
    parser.add_argument("--timeout", type=int, default=180)
    parser.add_argument("--cleanup-only", action="store_true")
    parser.add_argument(
        "--keep-on-failure",
        action="store_true",
        help="Leave the test user intact if containment times out (recommended for debugging).",
    )
    args = parser.parse_args()

    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    iam_client = session.client("iam")
    dynamodb_client = session.client("dynamodb")

    if args.cleanup_only:
        cleanup(iam_client, args.user_name)
        return

    trigger_attack(iam_client, args.user_name)
    passed = verify_containment(
        iam_client=iam_client,
        dynamodb_client=dynamodb_client,
        user_name=args.user_name,
        table_name=args.table_name,
        timeout_seconds=args.timeout,
    )

    if passed:
        print("\n=======================================================")
        print(" PIPELINE VERIFICATION PASSED: END-TO-END DEMO OK")
        print("=======================================================\n")
        cleanup(iam_client, args.user_name)
    else:
        if not args.keep_on_failure:
            cleanup(iam_client, args.user_name)
        sys.exit(1)


if __name__ == "__main__":
    main()
