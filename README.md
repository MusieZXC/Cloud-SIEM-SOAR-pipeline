\# Serverless Cloud SIEM \& Automated Incident Response (SOAR) Pipeline



!\[AWS](https://img.shields.io/badge/AWS-232F3E?style=for-the-badge\&logo=amazon-aws\&logoColor=white)

!\[Terraform](https://img.shields.io/badge/Terraform-7B42BC?style=for-the-badge\&logo=terraform\&logoColor=white)

!\[Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge\&logo=python\&logoColor=white)

!\[SIGMA](https://img.shields.io/badge/SIGMA-Rules-orange?style=for-the-badge)

!\[CI/CD](https://img.shields.io/badge/GitHub\_Actions-2088FF?style=for-the-badge\&logo=github-actions\&logoColor=white)

!\[License](https://img.shields.io/badge/License-MIT-green.style=for-the-badge)



An enterprise-grade, serverless security operations pipeline built on \*\*AWS\*\*, \*\*Terraform\*\*, and \*\*Python\*\*. This project ingests real-time AWS CloudTrail telemetry into a hardened S3 security lake, evaluates events against \*\*SIGMA-aligned detection rules\*\*, enriches security alerts, and executes \*\*automated SOAR containment playbooks\*\* to neutralize compromised IAM identities within seconds.



\---



\## System Architecture



```mermaid

flowchart TD

&#x20; subgraph Infrastructure\["Cloud Telemetry \& Ingestion"]

&#x20;   CT\[AWS CloudTrail] -->|Delivers .json.gz logs| S3\[(S3 Security Telemetry Lake)]

&#x20;   KMS\[AWS KMS] -.->|Encrypts Logs \& Data| S3

&#x20; end



&#x20; subgraph Detection\["Serverless SIEM Engine"]

&#x20;   S3 -->|s3:ObjectCreated Notification| DET\_LAMBDA\[Detection Lambda Engine]

&#x20;   SIGMA\[SIGMA Detection Rules] -.->|Logic Mapped in Handler| DET\_LAMBDA

&#x20; end



&#x20; subgraph Orchestration\["Alerting \& Decoupled Bus"]

&#x20;   DET\_LAMBDA -->|Publishes High Alert| SNS\[Amazon SNS Alert Topic]

&#x20; end



&#x20; subgraph SOAR\["Automated Containment Engine"]

&#x20;   SNS -->|Triggers Subscription| SOAR\_LAMBDA\[SOAR Remediation Engine]

&#x20;   SOAR\_LAMBDA -->|Check Exclusion Rules| SAFETY{Break-Glass Entity?}

&#x20;   SAFETY -->|No| REMEDIATE\[Attach DenyAll Inline Policy]

&#x20;   REMEDIATE -->|Neutralize Privileges| IAM\[Target Rogue IAM Identity]

&#x20;   SOAR\_LAMBDA -->|Record Audit Trail| DDB\[(DynamoDB Incident Audit Log)]

&#x20; end



&#x20; style Infrastructure fill:#1e293b,stroke:#3b82f6,color:#fff

&#x20; style Detection fill:#1e293b,stroke:#eab308,color:#fff

&#x20; style Orchestration fill:#1e293b,stroke:#ec4899,color:#fff

&#x20; style SOAR fill:#1e293b,stroke:#22c55e,color:#fff



