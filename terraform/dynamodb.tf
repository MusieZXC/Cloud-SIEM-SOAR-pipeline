resource "aws_dynamodb_table" "incident_audit_table" {
  name         = "${var.prefix}-incident-audit-log"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "IncidentID"
  range_key    = "Timestamp"

  attribute {
    name = "IncidentID"
    type = "S"
  }

  attribute {
    name = "Timestamp"
    type = "S"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.cloudtrail_kms.arn
  }

  point_in_time_recovery {
    enabled = true
  }

  tags = {
    Name = "SOAR Incident Audit Trail"
  }
}
