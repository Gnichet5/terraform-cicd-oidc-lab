# Root-level reference AWS Provider with Mandatory FinOps default_tags
#
# Every AWS resource provisioned by Terraform inherits these tags automatically,
# enabling cost allocation (AWS Cost Explorer), ownership traceability, and
# automated scheduled teardown scripts for non-production labs.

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
