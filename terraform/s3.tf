resource "aws_s3_bucket" "telemetry_bucket" {
  bucket        = "${var.prefix}-telemetry-lake-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

# Block all public access 
resource "aws_s3_bucket_public_access_block" "telemetry_bucket_pab" {
  bucket                  = aws_s3_bucket.telemetry_bucket.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Versioning for immutable log retention 
resource "aws_s3_bucket_versioning" "telemetry_bucket_versioning" {
  bucket = aws_s3_bucket.telemetry_bucket.id
  versioning_configuration {
    status = "Enabled"
  }
}

# Default Server-Side Encryption (KMS) 
resource "aws_s3_bucket_server_side_encryption_configuration" "telemetry_bucket_sse" {
  bucket = aws_s3_bucket.telemetry_bucket.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.cloudtrail_kms.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

# Lifecycle Management for Cost Optimization 
resource "aws_s3_bucket_lifecycle_configuration" "telemetry_bucket_lifecycle" {
  bucket = aws_s3_bucket.telemetry_bucket.id

  rule {
    id     = "telemetry-retention-policy"
    status = "Enabled"

    transition {
      days          = 30
      storage_class = "STANDARD_IA"
    }

    transition {
      days          = 90
      storage_class = "GLACIER"
    }

    expiration {
      days = 365
    }
  }
}

# Bucket Policy for CloudTrail and Secure Transport 
resource "aws_s3_bucket_policy" "telemetry_bucket_policy" {
  bucket = aws_s3_bucket.telemetry_bucket.id
  policy = data.aws_iam_policy_document.s3_cloudtrail_policy.json
}

data "aws_iam_policy_document" "s3_cloudtrail_policy" {
  statement {
    sid    = "AWSCloudTrailAclCheck"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.telemetry_bucket.arn]
  }

  statement {
    sid    = "AWSCloudTrailWrite"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.telemetry_bucket.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"]
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
  }

  statement {
    sid    = "EnforceTLSRequestsOnly"
    effect = "Deny"
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    actions = ["s3:*"]
    resources = [
      aws_s3_bucket.telemetry_bucket.arn,
      "${aws_s3_bucket.telemetry_bucket.arn}/*"
    ]
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}