variable "name_prefix" {
  description = "Naming prefix applied to VPC, subnets, route tables, and security groups."
  type        = string
}

variable "vpc_cidr" {
  description = "IPv4 CIDR block for the VPC."
  type        = string
  default     = "10.30.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0)) && tonumber(split("/", var.vpc_cidr)[1]) >= 16 && tonumber(split("/", var.vpc_cidr)[1]) <= 22
    error_message = "vpc_cidr must be a valid IPv4 CIDR between /16 and /22 to support multi-AZ /24 subnetting."
  }
}

variable "map_public_ip_on_launch" {
  description = "Whether public subnets automatically assign ephemeral public IPv4 addresses on launch."
  type        = bool
  default     = false
}

variable "allowed_https_cidrs" {
  description = "List of IPv4 CIDRs permitted to reach TCP 443 on the workload Security Group."
  type        = list(string)
  default     = ["10.30.0.0/16"]

  validation {
    condition     = alltrue([for cidr in var.allowed_https_cidrs : can(cidrhost(cidr, 0))])
    error_message = "Every entry in allowed_https_cidrs must be a valid IPv4 CIDR block."
  }
}

variable "allowed_http_cidrs" {
  description = "List of IPv4 CIDRs permitted to reach TCP 80 on the workload Security Group (empty by default)."
  type        = list(string)
  default     = []

  validation {
    condition     = alltrue([for cidr in var.allowed_http_cidrs : can(cidrhost(cidr, 0))])
    error_message = "Every entry in allowed_http_cidrs must be a valid IPv4 CIDR block."
  }
}
