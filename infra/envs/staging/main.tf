# Staging Environment Root Composition
#
# Composes the `vpc-cost-aware` and `compute-ssm` modules using Terraform 1.10+
# native S3 remote state locking (`use_lockfile = true`) and mandatory FinOps
# `default_tags`.

terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }

  backend "s3" {
    bucket       = "replace-with-unique-tfstate-bucket"
    key          = "terraform-cicd-oidc-lab/staging/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project      = var.project_name
      Environment  = var.environment
      ManagedBy    = "Terraform"
      Owner        = var.owner
      AutoTeardown = var.auto_teardown
    }
  }
}

locals {
  name_prefix = "${var.project_name}-${var.environment}"
}

module "vpc" {
  source = "../../modules/vpc-cost-aware"

  name_prefix             = local.name_prefix
  vpc_cidr                = var.vpc_cidr
  map_public_ip_on_launch = false
  allowed_https_cidrs     = var.allowed_https_cidrs
  allowed_http_cidrs      = var.allowed_http_cidrs
}

module "compute" {
  source = "../../modules/compute-ssm"

  name_prefix                 = local.name_prefix
  instance_type               = var.instance_type
  subnet_id                   = module.vpc.public_subnet_ids[0]
  security_group_ids          = [module.vpc.workload_security_group_id]
  associate_public_ip_address = var.associate_public_ip_address
  root_volume_size_gb         = var.root_volume_size_gb
  enable_detailed_monitoring  = false
}
