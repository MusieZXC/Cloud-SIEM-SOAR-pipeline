# Package SOAR Python handler
data "archive_file" "soar_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../src/soar"
  output_path = "${path.module}/soar_handler.zip"
}

# IAM Role for SDAR Lambda
resource "aws_iam_role" "soar_lambda_role" {
  name = "${var.prefix}-soar-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Action    = "sts:AssumeRole"
        Effect    = "Allow"
        Principal = { Service = "lambda.amazonaws.com" }
      }
    ]
  })
}

# IAM Policy for IAM Containment & DynamoDB Writing
resource "aws_iam_policy" "soar_lambda_policy" {
  name        = "${var.prefix}-soar-lambda-policy"
  description = "Allows SOAR Lambda to isolate IAM users, log to DynamoDB, and record CloudWatch logs."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "IAMUserContainment"
        Effect   = "Allow"
        Action   = ["iam:PutUserPolicy"]
        Resource = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:user/*"
      },
      {
        Sid      = "DynamoDBAuditAccess"
        Effect   = "Allow"
        Action   = ["dynamodb:PutItem"]
        Resource = aws_dynamodb_table.incident_audit_table.arn
      },
      {
        Sid    = "KMSDecryptAccess"
        Effect = "Allow"
        Action = [
          "kms:Decrypt",
          "kms:GenerateDataKey*"
        ]
        Resource = [aws_kms_key.cloudtrail_kms.arn]
      },
      {
        Sid    = "CloudWatchLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${var.prefix}-soar-remediation-engine:*"
      }
    ]
  })
}


resource "aws_iam_role_policy_attachment" "attach_soar_policy" {
  role       = aws_iam_role.soar_lambda_role.name
  policy_arn = aws_iam_policy.soar_lambda_policy.arn
}

# SOAR Lambda Function
resource "aws_lambda_function" "soar_engine" {
  filename         = data.archive_file.soar_zip.output_path
  function_name    = "${var.prefix}-soar-remediation-engine"
  role             = aws_iam_role.soar_lambda_role.arn
  handler          = "containment_handler.lambda_handler"
  runtime          = "python3.12"
  timeout          = 30
  memory_size      = 256
  source_code_hash = data.archive_file.soar_zip.output_base64sha256

  environment {
    variables = {
      DYNAMODB_TABLE = aws_dynamodb_table.incident_audit_table.name
    }
  }
}

# Subscribe SOAR Lambda to SNS Alert Topic
resource "aws_sns_topic_subscription" "soar_sns_subscription" {
  topic_arn     = aws_sns_topic.siem_alerts.arn
  protocol      = "lambda"
  endpoint      = aws_lambda_function.soar_engine.arn
  filter_policy = jsonencode({ Severity = ["HIGH", "CRITICAL"] })
}

# Allow SNS to invoke SOAR Lambda
resource "aws_lambda_permission" "allow_sns_invocation" {
  statement_id  = "AllowExecutionFromSNS"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.soar_engine.function_name
  principal     = "sns.amazonaws.com"
  source_arn    = aws_sns_topic.siem_alerts.arn
}
