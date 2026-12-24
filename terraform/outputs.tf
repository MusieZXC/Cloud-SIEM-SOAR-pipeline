output "s3_bucket_name" {
  value       = aws_s3_bucket.telemetry_bucket.id
  description = "Name of the central security S3 log bucket"
}

output "s3_bucket_arn" {
  value       = aws_s3_bucket.telemetry_bucket.arn
  description = "ARN of the central security S3 log bucket"
}

output "kms_key_arn" {
  value       = aws_kms_key.cloudtrail_kms.arn
  description = "KMS Key ARN used for log encryption"
}

output "cloudtrail_arn" {
  value       = aws_cloudtrail.main_trail.arn
  description = "ARN of the active CloudTrail"
}