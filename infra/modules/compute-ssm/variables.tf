variable "name_prefix" {
  description = "Resource naming prefix (must start with project_name to match OIDC scoped IAM role policy)."
  type        = string
}

variable "instance_type" {
  description = "EC2 instance type constrained to x86_64 FinOps allowlist."
  type        = string
  default     = "t3.micro"

  validation {
    condition     = contains(["t3.micro", "t3.small"], var.instance_type)
    error_message = "instance_type must be t3.micro or t3.small (x86_64 FinOps allowlist)."
  }
}

variable "subnet_id" {
  description = "Subnet ID where the EC2 instance will be placed."
  type        = string
}

variable "security_group_ids" {
  description = "List of Security Group IDs attached to the EC2 network interface."
  type        = list(string)
}

variable "associate_public_ip_address" {
  description = "Assign ephemeral public IPv4 for zero-NAT SSM control plane access in short-lived labs."
  type        = bool
  default     = true
}

variable "root_volume_size_gb" {
  description = "Encrypted gp3 root EBS volume size in GiB."
  type        = number
  default     = 10

  validation {
    condition     = var.root_volume_size_gb >= 8 && var.root_volume_size_gb <= 30
    error_message = "root_volume_size_gb must stay between 8 and 30 GiB for FinOps control."
  }
}

variable "enable_detailed_monitoring" {
  description = "Enable 1-minute CloudWatch detailed monitoring (false keeps 5-minute basic monitoring free)."
  type        = bool
  default     = false
}
