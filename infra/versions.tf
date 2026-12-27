# Root-level reference Terraform & Provider Constraints
#
# Architectural Note (Terraform 1.10+ Native S3 State Locking):
# Starting with Terraform 1.10, the S3 backend supports native state locking via
# `use_lockfile = true` (leveraging Amazon S3 conditional writes / `If-None-Match`).
# This eliminates the operational overhead and extra AWS resource management of a
# dedicated DynamoDB lock table for small-to-medium environments and labs.
#
# AWS SAA-C03 / Legacy Context:
# Terraform versions < 1.10 (and AWS SAA-C03 exam materials) rely on `dynamodb_table`
# with a `LockID` string partition key for distributed state locking. In Terraform
# 1.10+, `dynamodb_table` is deprecated in favor of `use_lockfile = true`.

terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  # Example S3 remote state backend with encryption and native S3 lockfile.
  # In CI/CD, supply environment-specific bucket names via `-backend-config`
  # instead of committing real account bucket identifiers.
  backend "s3" {
    bucket       = "replace-with-unique-tfstate-bucket"
    key          = "terraform-cicd-oidc-lab/root/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}
