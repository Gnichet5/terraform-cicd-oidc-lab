variable "aws_region" {
  description = "AWS region for staging deployment (aligned with OIDC IAM region guardrail)."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = contains(["us-east-1", "sa-east-1"], var.aws_region)
    error_message = "aws_region must be us-east-1 or sa-east-1."
  }
}

variable "project_name" {
  description = "Project name used in resource naming and FinOps cost-allocation tags."
  type        = string
  default     = "terraform-cicd-oidc-lab"
}

variable "environment" {
  description = "Target environment name constrained to non-production laboratory stages."
  type        = string
  default     = "staging"

  validation {
    condition     = contains(["dev", "staging", "sandbox"], var.environment)
    error_message = "environment must be one of: dev, staging, sandbox."
  }
}

variable "owner" {
  description = "Responsible engineer recorded in FinOps default_tags."
  type        = string
  default     = "guilherme-peniche"
}

variable "auto_teardown" {
  description = "FinOps automation tag marking resources safe for scheduled teardown."
  type        = string
  default     = "true"

  validation {
    condition     = contains(["true", "false"], var.auto_teardown)
    error_message = "auto_teardown must be \"true\" or \"false\"."
  }
}

variable "vpc_cidr" {
  description = "RFC1918 IPv4 CIDR block for the staging VPC."
  type        = string
  default     = "10.30.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0)) && tonumber(split("/", var.vpc_cidr)[1]) >= 16 && tonumber(split("/", var.vpc_cidr)[1]) <= 22
    error_message = "vpc_cidr must be a valid IPv4 CIDR with mask between /16 and /22."
  }
}

variable "instance_type" {
  description = "EC2 instance type guarded by a FinOps allowlist to prevent accidental expensive launches."
  type        = string
  default     = "t3.micro"

  validation {
    condition     = contains(["t3.micro", "t3.small"], var.instance_type)
    error_message = "FinOps guardrail: instance_type in staging must be t3.micro or t3.small."
  }
}

variable "root_volume_size_gb" {
  description = "Encrypted gp3 root volume size in GiB."
  type        = number
  default     = 10

  validation {
    condition     = var.root_volume_size_gb >= 8 && var.root_volume_size_gb <= 30
    error_message = "root_volume_size_gb must be between 8 and 30 GiB."
  }
}

variable "associate_public_ip_address" {
  description = "Enable ephemeral public IPv4 on lab instance so SSM reaches AWS without paying for a NAT Gateway."
  type        = bool
  default     = true
}

variable "allowed_https_cidrs" {
  description = "CIDR blocks allowed to reach TCP 443 on the workload Security Group."
  type        = list(string)
  default     = ["10.30.0.0/16"]

  validation {
    condition     = alltrue([for cidr in var.allowed_https_cidrs : can(cidrhost(cidr, 0))])
    error_message = "Every entry in allowed_https_cidrs must be a valid IPv4 CIDR."
  }
}

variable "allowed_http_cidrs" {
  description = "CIDR blocks allowed to reach TCP 80 on the workload Security Group (closed by default)."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for cidr in var.allowed_http_cidrs : can(cidrhost(cidr, 0))])
    error_message = "Every entry in allowed_http_cidrs must be a valid IPv4 CIDR."
  }
}
