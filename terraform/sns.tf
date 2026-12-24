resource "aws_sns_topic" "siem_alerts" {
  name              = "${var.prefix}-alerts-topic"
  kms_master_key_id = aws_kms_key.cloudtrail_kms.arn
}

resource "aws_sns_topic_policy" "siem_alerts_policy" {
  arn    = aws_sns_topic.siem_alerts.arn
  policy = data.aws_iam_policy_document.sns_policy.json
}

data "aws_iam_policy_document" "sns_policy" {
  statement {
    sid     = "AllowLambdaToPublishSNS"
    effect  = "Allow"
    actions = ["sns:Publish"]

    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }

    resources = [aws_sns_topic.siem_alerts.arn]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}
