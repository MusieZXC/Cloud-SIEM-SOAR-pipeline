# Package Python code into zip automatically
data "archive_file" "detection_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../src/detection"
  output_path = "${path.module}/detection_handler.zip"
}

#IAM Role for Detection Lambda
resource "aws_iam_role" "detection_lambda_role" {
  name = "${var.prefix}-detection-lambda-role"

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

# IAM Policy for S3 Reading, SNS Publishing, and CloudWatch Logging
resource "aws_iam_policy" "detection_lambda_policy" {
  name        = "${var.prefix}-detection-lambda-policy"
  description = "Allows detection Lambda to read telemetry logs, publish alerts, and write logs."

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "S3LogAccess"
        Effect = "Allow"
        Action = [
          "s3:GetObject",
          "s3:ListBucket"
        ]
        Resource = [
          aws_s3_bucket.telemetry_bucket.arn,
          "${aws_s3_bucket.telemetry_bucket.arn}/*"
        ]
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
        Sid    = "SNSPublishAccess"
        Effect = "Allow"
        Action = ["sns:Publish"]
        Resource = [aws_sns_topic.siem_alerts.arn]
      },
      {
        Sid    = "CloudWatchLogs"
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${var.prefix}-detection-engine:*"
      }
    ]
  })
}


resource "aws_iam_role_policy_attachment" "attach_detection_policy" {
  role       = aws_iam_role.detection_lambda_role.name
  policy_arn = aws_iam_policy.detection_lambda_policy.arn
}

# Lambda Function Definition
resource "aws_lambda_function" "detection_engine" {
  filename         = data.archive_file.detection_zip.output_path
  function_name    = "${var.prefix}-detection-engine"
  role             = aws_iam_role.detection_lambda_role.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  timeout          = 60
  memory_size      = 256
  source_code_hash = data.archive_file.detection_zip.output_base64sha256

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.siem_alerts.arn
    }
  }
}

# Allow S3 Bucket to invoked Lambda
resource "aws_lambda_permission" "allow_s3_invocation" {
  statement_id  = "AllowExecutionFromS3Bucket"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.detection_engine.function_name
  principal     = "s3.amazonaws.com"
  source_arn    = aws_s3_bucket.telemetry_bucket.arn
}

# Configure S3 Notification Trigger for .json.gz log creation
resource "aws_s3_bucket_notification" "bucket_notification" {
  bucket = aws_s3_bucket.telemetry_bucket.id

  lambda_function {
    lambda_function_arn = aws_lambda_function.detection_engine.arn
    events              = ["s3:ObjectCreated:*"]
    filter_suffix       = ".json.gz"
  }

  depends_on = [aws_lambda_permission.allow_s3_invocation]
}
