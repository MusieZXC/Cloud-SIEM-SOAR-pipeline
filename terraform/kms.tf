resource "aws_kms_key" "cloudtrail_kms" {
  description             = "KMS Key for CloudTrail Security Log Encryption"
  deletion_window_in_days = 30
  enable_key_rotation     = true

  policy = data.aws_iam_policy_document.kms_cloudtrail_policy.json
}

resource "aws_kms_alias" "cloudtrail_kms_alias" {
  name          = "alias/${var.prefix}-cloudtrail-kms"
  target_key_id = aws_kms_key.cloudtrail_kms.key_id
}

data "aws_caller_identity" "current" {}

data "aws_iam_policy_document" "kms_cloudtrail_policy" {
  statement {
    sid    = "Enable IAM User Permissions"
    effect = "Allow"
    principals {
      type        = "AWS"
      identifiers = ["arn:aws:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
    actions   = ["kms:*"]
    resources = ["*"]
  }
  statement {
    sid    = "Allow CloudTrail to encrypt logs"
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    actions = [
      "kms:GenerateDataKey*",
      "kms:DescribeKey"
    ]
    resources = ["*"]
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["arn:aws:cloudtrail:*:${data.aws_caller_identity.current.account_id}:trail/*"]
    }
  }
}