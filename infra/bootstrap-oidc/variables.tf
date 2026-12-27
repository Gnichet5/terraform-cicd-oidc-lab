variable "aws_region" {
  description = "Primary AWS region for bootstrap operations."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = contains(["us-east-1", "sa-east-1"], var.aws_region)
    error_message = "aws_region must be us-east-1 or sa-east-1."
  }
}

variable "allowed_regions" {
  description = "AWS regions where the GitHub Actions Terraform roles are allowed to operate."
  type        = list(string)
  default     = ["us-east-1", "sa-east-1"]

  validation {
    condition     = length(var.allowed_regions) > 0 && alltrue([for r in var.allowed_regions : contains(["us-east-1", "sa-east-1"], r)])
    error_message = "allowed_regions must only include approved lab regions (us-east-1, sa-east-1)."
  }
}

variable "project_name" {
  description = "Project identifier used for IAM resource scoping and FinOps tags."
  type        = string
  default     = "terraform-cicd-oidc-lab"
}

variable "environment" {
  description = "Environment label for FinOps default_tags."
  type        = string
  default     = "bootstrap"

  validation {
    condition     = contains(["bootstrap", "staging", "sandbox"], var.environment)
    error_message = "environment must be one of: bootstrap, staging, sandbox."
  }
}

variable "owner" {
  description = "Owner tag applied to all bootstrap IAM resources."
  type        = string
  default     = "guilherme-peniche"
}

variable "auto_teardown" {
  description = "FinOps flag indicating whether resources can be torn down automatically."
  type        = string
  default     = "false"

  validation {
    condition     = contains(["true", "false"], var.auto_teardown)
    error_message = "auto_teardown must be \"true\" or \"false\"."
  }
}

variable "github_org" {
  description = "GitHub username or organization allowed to assume the OIDC roles."
  type        = string
  default     = "Gnichet5"

  validation {
    condition     = length(var.github_org) > 0 && !can(regex("\\*", var.github_org))
    error_message = "github_org must be a concrete GitHub account or organization name without wildcards."
  }
}

variable "github_repo" {
  description = "Exact GitHub repository name permitted by the OIDC subject conditions."
  type        = string
  default     = "terraform-cicd-oidc-lab"

  validation {
    condition     = length(var.github_repo) > 0 && !can(regex("\\*", var.github_repo))
    error_message = "github_repo must be a concrete repository name without wildcards to prevent Confused Deputy access."
  }
}

variable "github_environment" {
  description = "Protected GitHub Environment name required to assume the mutating apply role."
  type        = string
  default     = "staging"
}

variable "github_default_branch" {
  description = "Protected default branch permitted for scheduled read-only drift detection."
  type        = string
  default     = "main"
}

variable "plan_role_name" {
  description = "Name of the read-only IAM role assumed by GitHub Actions for PR plans and drift audits."
  type        = string
  default     = "github-actions-terraform-plan-role"
}

variable "apply_role_name" {
  description = "Name of the mutating IAM role assumed exclusively by the protected GitHub Environment for applies."
  type        = string
  default     = "github-actions-terraform-apply-role"
}

variable "state_bucket_name" {
  description = "S3 bucket storing remote Terraform state and native .tflock lockfiles."
  type        = string
  default     = "replace-with-unique-tfstate-bucket"
}

variable "state_key_prefix" {
  description = "S3 key prefix scoped to this project's remote state files."
  type        = string
  default     = "terraform-cicd-oidc-lab"
}
