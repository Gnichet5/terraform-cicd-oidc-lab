# Shared variable declarations so the root `infra/` reference configuration
# can also be validated independently with `terraform init -backend=false && terraform validate`.

variable "aws_region" {
  description = "Primary AWS region allowed for this laboratory."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = contains(["us-east-1", "sa-east-1"], var.aws_region)
    error_message = "aws_region must be restricted to us-east-1 or sa-east-1 to prevent accidental deployments in unmonitored regions."
  }
}

variable "project_name" {
  description = "Canonical project identifier applied via FinOps default_tags."
  type        = string
  default     = "terraform-cicd-oidc-lab"
}

variable "environment" {
  description = "Deployment environment label."
  type        = string
  default     = "staging"

  validation {
    condition     = contains(["dev", "staging", "sandbox"], var.environment)
    error_message = "environment must be one of: dev, staging, sandbox."
  }
}

variable "owner" {
  description = "Technical owner responsible for the resources and budget."
  type        = string
  default     = "guilherme-peniche"
}

variable "auto_teardown" {
  description = "FinOps lifecycle flag signaling whether scheduled lab cleanup may destroy resources."
  type        = string
  default     = "true"

  validation {
    condition     = contains(["true", "false"], var.auto_teardown)
    error_message = "auto_teardown must be \"true\" or \"false\"."
  }
}
