variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "AWS region for deployment"
}

variable "environment" {
  type        = string
  default     = "dev"
  description = "Deployment environment (dev, staging, prod)"
}

variable "prefix" {
  type        = string
  default     = "cloud-siem"
  description = "Prefix for resources to ensure global uniqueness"
}
