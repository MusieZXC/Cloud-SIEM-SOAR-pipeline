# Construction Blueprint: Serverless Cloud SIEM & Automated Incident Response (SOAR) Pipeline

Designing and deploying a production-ready **Serverless Cloud SIEM and Automated Incident Response (SOAR) Pipeline** is one of the most impactful portfolio projects for demonstrating cross-disciplinary expertise in Cloud Security Architecture, Detection Engineering, DevSecOps, and Security Operations (SecOps). 

By leveraging serverless cloud infrastructure on AWS combined with open-source security tools documented in threat intelligence and incident response repositories—such as **Matano**, **StreamAlert**, **Zircolite**, **Chainsaw**, **Hayabusa**, **Shuffle**, **Catalyst**, and **MISP**—this project builds an end-to-end cloud defense ecosystem capable of ingesting high-throughput telemetry, executing detection-as-code, enriching alerts with threat indicators, and executing automated containment actions.

This guide provides a comprehensive, step-by-step roadmap to engineer, document, and publish this project to GitHub as an enterprise-grade cybersecurity portfolio piece.

---

## 1. Executive Project Architecture & System Design

To provide maximum impact for cloud security and security operations hiring managers, the project architecture is designed around a serverless, decoupled microservices model. Traditional SIEM platforms suffer from high licensing costs and compute overhead during idle periods; a serverless security lake architecture decouples compute from storage, scaling dynamically based on log ingestion volume.

```
[ Cloud Telemetry Sources ] 
  ├── AWS CloudTrail (Management Events)
  ├── AWS VPC Flow Logs (Network Traffic)
  └── GuardDuty & Endpoint EVTX Logs
          │
          ▼
[ Serverless Ingestion & Storage ]
  ├── AWS S3 (Raw Telemetry Buffer) + KMS Encryption
  ├── AWS Kinesis Data Streams / Firehose
  └── Matano Security Lake (Apache Iceberg Data Lake)
          │
          ▼
[ Detection Engineering Engine ]
  ├── StreamAlert (Serverless Real-Time Python Detections)
  └── SIGMA Detection Engine (Zircolite / Chainsaw / Hayabusa Rule Evaluation)
          │
          ▼ (Security Alert Triggered)
[ SOAR & Threat Intelligence Pipeline ]
  ├── Shuffle / Catalyst SOAR Webhook Trigger
  ├── MISP Threat Intel & DigitalSide Indicator Enrichment
  └── Automated Remediation Actions (AWS IAM Revocation, Security Group Isolation)
```

### Key Architectural Components

*   **Ingestion & Telemetry Collection**: Captures audit logs from AWS CloudTrail, network flow logs from VPC Flow Logs, and endpoint events from Windows EVTX or Linux Syslog.
*   **Serverless Security Lake**: Uses **Matano** to ingest and store security data in Apache Iceberg format on AWS S3, enabling high-speed SQL analytics via AWS Athena with zero server management overhead.
*   **Real-Time Detection Engine**: Combines **StreamAlert** for serverless Python detection-as-code logic and fast offline/near-real-time event log parsers such as **Zircolite**, **Chainsaw**, and **Hayabusa** operating on SIGMA detection rules.
*   **SOAR & Threat Intelligence Orchestration**: Uses **Shuffle** or **Catalyst** to orchestrate alert workflows, query **MISP** (Malware Information Sharing Platform) or open threat intelligence feeds for observable context, and execute automated cloud incident response playbooks.

---

## 2. GitHub Repository Structure

A clean, standardized repository layout demonstrates software engineering discipline and DevSecOps maturity. Organize the project directory using the following hierarchy:

```
serverless-cloud-siem-soar/
├── .github/
│   └── workflows/
│       ├── lint-and-validate.yml     # CI/CD: Terraform linting & SIGMA validation
│       └── deploy-rules.yml          # CI/CD: Automated rule deployment
├── terraform/
│   ├── main.tf                       # Core AWS provider & state config
│   ├── s3_telemetry.tf               # Encrypted log ingestion buckets
│   ├── kinesis_firehose.tf           # Real-time log streaming infrastructure
│   ├── lambda_processors.tf          # Serverless log transform functions
│   ├── iam_policies.tf               # Principle of least-privilege IAM roles
│   └── variables.tf                  # Infrastructure parameters
├── detections/
│   ├── sigma/
│   │   ├── cloud/
│   │   │   ├── aws_iam_privilege_escalation.yml
│   │   │   ├── aws_s3_bucket_public_exposure.yml
│   │   │   └── aws_unauthorized_api_call.yml
│   │   └── endpoint/
│   │       └── win_susp_powershell_execution.yml
│   └── streamalert/
│       └── rules/
│           └── aws_cloudtrail_unusual_region.py
├── soar/
│   ├── playbooks/
│   │   ├── isolate_compromised_ec2.json
│   │   └── revoke_iam_session.json
│   └── workflows/
│       └── shuffle_misp_enrichment_flow.json
├── scripts/
│   ├── log_generator.py              # Synthetic cloud attack telemetry generator
│   └── run_zircolite_scan.sh         # Local verification & log evaluation script
├── docs/
│   ├── architecture_diagram.png
│   └── incident_response_playbook.md
├── .gitignore
├── LICENSE                           # MIT License
└── README.md                         # Comprehensive portfolio documentation
```

---

## 3. Phase 1: Infrastructure as Code & Cloud Telemetry Setup

In this phase, establish the cloud telemetry ingestion pipeline using Terraform infrastructure-as-code to ensure fully reproducible deployment.

### 1. Configure Encrypted S3 Ingestion Buckets
Create an S3 bucket with client-side and server-side KMS encryption, public access blocking, and object lifecycle policies to transition logs to Glacier for cost-effective long-term retention.

```hcl
# terraform/s3_telemetry.tf
resource "aws_kms_key" "siem_kms_key" {
  description             = "KMS key for Serverless SIEM telemetry encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true
}

resource "aws_s3_bucket" "cloudtrail_log_bucket" {
  bucket        = "cloud-siem-telemetry-raw-logs-prod"
  force_destroy = false
}

resource "aws_s3_bucket_server_side_encryption_configuration" "s3_encryption" {
  bucket = aws_s3_bucket.cloudtrail_log_bucket.id
  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.siem_kms_key.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "block_public" {
  bucket                  = aws_s3_bucket.cloudtrail_log_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
```

### 2. Enable CloudTrail and VPC Flow Logs Ingestion
Configure AWS CloudTrail multi-region logging and VPC Flow Logs delivery to the S3 bucket to capture account activity and network connection data.

```hcl
# terraform/main.tf
resource "aws_cloudtrail" "global_trail" {
  name                          = "global-security-cloudtrail"
  s3_bucket_name                = aws_s3_bucket.cloudtrail_log_bucket.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true

  depends_on = [aws_s3_bucket_policy.cloudtrail_bucket_policy]
}
```

---

## 4. Phase 2: Serverless Log Ingestion & Security Lake Setup

In this phase, integrate **Matano**—an open-source serverless security lake built on AWS that ingests petabyte-scale security data into Apache Iceberg format—or leverage **StreamAlert** for real-time log ingestion.

### 1. Configure Log Schemas and Open Cybersecurity Schema Framework (OCSF) Alignment
Define log schemas to normalize raw CloudTrail JSON and VPC Flow Logs into OCSF-aligned fields for streamlined threat detection.

```yaml
# matano/log_sources/aws_cloudtrail/log_source.yml
name: aws_cloudtrail
type: aws_cloudtrail
schema:
  time: string
  eventSource: string
  eventName: string
  awsRegion: string
  sourceIPAddress: string
  userIdentity:
    type: string
    arn: string
    principalId: string
```

### 2. Real-Time Telemetry Pipeline Verification
Verify log ingestion using an AWS Lambda worker or StreamAlert alert processing pipeline, ensuring log records are parsed, indexed, and available for downstream detection engines within seconds of occurrence.

---

## 5. Phase 3: Detection Engineering with SIGMA Rules & Fast Scanners

Detection engineering forms the operational core of the SIEM. Rather than relying on proprietary SIEM formats, utilize the open **SIGMA** rule format—supported across open-source security tools like **Zircolite**, **Chainsaw**, and **Hayabusa**.

### 1. Develop Custom Cloud Attack SIGMA Rules
Create detection rules targeting high-risk cloud attack vectors, such as unauthorized administrative role assumption or public S3 bucket access policies.

```yaml
# detections/sigma/cloud/aws_iam_privilege_escalation.yml
title: AWS IAM Unauthorized Policy Attachment
id: 8d4f6c91-2b3a-4e5f-9123-abc123456789
status: production
description: Detects when an IAM user attaches an administrative policy to their own user or an assigned role.
author: Security Operations Team
references:
  - https://attack.mitre.org/techniques/T1098/
logsource:
  product: aws
  service: cloudtrail
detection:
  selection:
    eventSource: 'iam.amazonaws.com'
    eventName:
      - 'AttachUserPolicy'
      - 'AttachRolePolicy'
      - 'PutUserPolicy'
      - 'PutRolePolicy'
    requestParameters.policyArn: 'arn:aws:iam::aws:policy/AdministratorAccess'
  condition: selection
falsepositives:
  - Authorized Infrastructure-as-Code automated deployments (Terraform CI/CD execution role)
level: high
tags:
  - attack.privilege_escalation
  - attack.t1098
```

### 2. Integrate Fast Log Scanners (Zircolite & Hayabusa)
To support rapid batch ingestion or local triage, integrate **Zircolite** (a Python-based SIGMA scanner for JSON and EVTX logs) and **Hayabusa** (a fast timeline generator and threat hunting tool).

Configure a lightweight execution script in `/scripts/run_zircolite_scan.sh`:

```bash
#!/usr/bin/env bash
# Script to run Zircolite scanning against raw ingested CloudTrail logs
set -euo pipefail

LOG_DIR="./telemetry_sample"
RULES_DIR="./detections/sigma"
OUTPUT_DIR="./alerts_output"

mkdir -p "$OUTPUT_DIR"

echo "[*] Executing Zircolite detection scan against CloudTrail logs..."
zircolite --events "$LOG_DIR" \
          --rules "$RULES_DIR" \
          --output "$OUTPUT_DIR/detected_alerts.json" \
          --format json

echo "[+] Scan completed. Alerts generated in $OUTPUT_DIR/detected_alerts.json"
```

---

## 6. Phase 4: SOAR Automation & Threat Intelligence Enrichment

A SIEM identifies threats, but a **SOAR (Security Orchestration, Automation, and Response)** pipeline resolves them automatically. Use **Shuffle** or **Catalyst** to orchestrate workflows, query threat intelligence platforms like **MISP**, and invoke cloud remediation functions.

### 1. Threat Intelligence Enrichment with MISP
When an alert fires, the SOAR platform extracts indicators of compromise (IOCs) such as suspicious IP addresses, domains, or hashes, and queries **MISP** (Malware Information Sharing Platform) or open feeds like **DigitalSide Threat-Intel**.

```json
// soar/workflows/shuffle_misp_enrichment_flow.json
{
  "name": "SIEM Alert MISP Enrichment Workflow",
  "triggers": [
    {
      "type": "webhook",
      "source": "Matano_StreamAlert_Webhook",
      "target_node": "extract_observables"
    }
  ],
  "actions": [
    {
      "name": "query_misp_api",
      "tool": "MISP",
      "endpoint": "/attributes/restSearch",
      "parameters": {
        "value": "$extract_observables.body.sourceIPAddress",
        "type": "ip-src"
      }
    },
    {
      "name": "evaluate_risk_score",
      "condition": "misp_matches > 0 OR threat_score > 75",
      "target_node": "execute_remediation_playbook"
    }
  ]
}
```

### 2. Automated Cloud Remediation Playbook
Implement an automated serverless remediation function (AWS Lambda triggered by Shuffle) that revokes temporary IAM security credentials upon detection of critical privilege escalation or compromise.

```python
# soar/playbooks/revoke_iam_session.py
import boto3
import json
import logging
from datetime import datetime, timezone

logger = logging.getLogger()
logger.setLevel(logging.INFO)

def lambda_handler(event, context):
    """
    Automated SOAR Playbook: Revokes active IAM user sessions by applying an inline 
    deny policy with an IssueTime condition.
    """
    iam_client = boto3.client('iam')
    
    # Parse payload from Shuffle SOAR webhook
    body = json.loads(event.get('body', '{}'))
    user_name = body.get('target_user')
    
    if not user_name:
        logger.error("No target_user provided in SOAR webhook payload.")
        return {"statusCode": 400, "body": "Missing target_user"}
        
    policy_name = f"SOAR_RevokeSessions_{user_name}"
    revoke_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "*",
                "Resource": "*",
                "Condition": {
                    "DateLessThan": {
                        "aws:TokenIssueTime": datetime.now(timezone.utc).isoformat()
                    }
                }
            }
        ]
    }
    
    try:
        iam_client.put_user_policy(
            UserName=user_name,
            PolicyName=policy_name,
            PolicyDocument=json.dumps(revoke_policy)
        )
        logger.info(f"[+] Successfully revoked all active sessions for IAM user: {user_name}")
        return {"statusCode": 200, "body": json.dumps({"status": "REVOKED", "user": user_name})}
    except Exception as e:
        logger.error(f"[-] Failed to revoke IAM user session: {str(e)}")
        raise e
```

---

## 7. Phase 5: DevSecOps CI/CD & Automated Testing Pipeline

An enterprise GitHub project must incorporate continuous integration and continuous delivery (CI/CD). Create a GitHub Actions workflow that automatically lints infrastructure code, validates SIGMA detection rules, and tests automation scripts on every pull request.

```yaml
# .github/workflows/lint-and-validate.yml
name: DevSecOps CI/CD Pipeline

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

jobs:
  validate-terraform:
    name: Lint & Validate Infrastructure Code
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Repository
        uses: actions/checkout@v3

      - name: Setup Terraform
        uses: hashicorp/setup-terraform@v2
        with:
          terraform_version: 1.5.0

      - name: Terraform Format Check
        run: terraform fmt -check -recursive terraform/

      - name: Initialize Terraform
        run: terraform init -backend=false terraform/

      - name: Validate Terraform Syntax
        run: terraform validate terraform/

  validate-sigma-rules:
    name: Validate SIGMA Detection Rules
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Repository
        uses: actions/checkout@v3

      - name: Set up Python
        uses: actions/setup-python@v4
        with:
          python-version: '3.10'

      - name: Install SIGMA Tools
        run: |
          python -m pip install --upgrade pip
          pip install sigma-cli

      - name: Validate SIGMA Syntax
        run: |
          sigma check detections/sigma/
```

---

## 8. Phase 6: GitHub Portfolio Presentation & Documentation

The README.md file is the front door of your repository. It must clearly communicate project value, architecture, setup instructions, and a demonstrated attack-and-defend walkthrough to portfolio reviewers.

### Key README.md Structure Checklist

1.  **Project Title & High-Impact Summary**: State the problem solved (serverless cost efficiency + automated cloud breach containment).
2.  **Architecture Diagram**: Include a clean diagram image embedded directly at the top.
3.  **Key Capabilities Matrix**: Use a comparison table to highlight key security engineering domains:

| Feature Domain | Technology / Tool Used | Engineering Value |
| :--- | :--- | :--- |
| **Infrastructure-as-Code** | Terraform | Reproducible deployment of encrypted S3, CloudTrail, KMS, and IAM roles. |
| **Serverless SIEM** | Matano & AWS Iceberg | Zero-server compute scaling with high-speed SQL analytical queries via AWS Athena. |
| **Detection Engineering** | SIGMA, Zircolite, Hayabusa | Standardized vendor-neutral detection-as-code rules for AWS CloudTrail events. |
| **SOAR Automation** | Shuffle / Catalyst | Webhook-driven orchestration for observable threat enrichment and containment. |
| **Threat Intelligence** | MISP & Open Threat Feeds | Real-time IP/hash context verification to eliminate false positives before containment. |
| **DevSecOps** | GitHub Actions | Automated linting for Terraform and syntax validation for SIGMA rules. |

4.  **Quick Start & Setup Instructions**: Step-by-step commands to clone, deploy Terraform, register SIGMA rules, and trigger sample webhooks.
5.  **Demonstrated Attack Walkthrough (End-to-End Test Case)**:
    *   **Step 1 (Attack Simulation)**: Run `python scripts/log_generator.py --attack privilege_escalation` to simulate an attacker attaching `AdministratorAccess` to a compromised IAM user.
    *   **Step 2 (Detection)**: Show SIGMA rule trigger output in Zircolite / StreamAlert.
    *   **Step 3 (Enrichment & SOAR)**: Show Shuffle webhook payload passing the suspicious IP to MISP and receiving threat score metrics.
    *   **Step 4 (Automated Containment)**: Display AWS Lambda execution log demonstrating session key revocation in under 5 seconds.

---

## 9. Summary & Next Steps for Portfolio Publication

By following this step-by-step blueprint, you build a fully functional, cloud-native security operations center (SOC) pipeline that directly demonstrates mastery over **AWS Cloud Infrastructure**, **Detection Engineering**, **SOAR Playbook Authoring**, and **DevSecOps Automation**.

### Checklist Before Making Repository Public:
* [x] Verify all AWS credentials and API keys are excluded using `.gitignore`.
* [x] Run `terraform fmt` and `sigma check` to ensure clean code formatting.
* [x] Include a realistic attack simulation script in `/scripts/` so visitors can test the project locally.
* [x] Include an MIT License file and add clear repository badges (CI/CD status, AWS, Python, Terraform).
