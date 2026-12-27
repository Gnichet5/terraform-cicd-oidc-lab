# Bootstrap Root Module — Dual-Role GitHub Actions Keyless OIDC Federation
#
# Establishes short-lived OIDC federation between GitHub Actions and AWS STS with
# strict least-privilege separation between read-only planning and mutating applies:
#   1. `github-actions-terraform-plan-role` (read-only): bound to `pull_request` and
#      `refs/heads/main` for PR plans and scheduled drift detection. May acquire/release
#      `*.tflock` lockfiles and read state, but CANNOT modify `terraform.tfstate` or AWS resources.
#   2. `github-actions-terraform-apply-role` (write): bound EXCLUSIVELY to the protected
#      GitHub Environment (`environment:staging` with Required Reviewers).

terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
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

data "aws_caller_identity" "current" {}

# AWS IAM validates GitHub's root CA natively for `token.actions.githubusercontent.com`
# via its built-in trusted CA library; keeping the documented DigiCert thumbprints
# maintains compatibility across all hashicorp/aws ~> 5.0 minor releases.
resource "aws_iam_openid_connect_provider" "github_actions" {
  url = "https://token.actions.githubusercontent.com"

  client_id_list = [
    "sts.amazonaws.com"
  ]

  thumbprint_list = [
    "6938fd4d98bab03faadb97b34396831e3780aea1",
    "1c58a3a8518e8759bf075b76b750d4f2df264fcd"
  ]
}

locals {
  # Read-only subjects for Pull Request plans and scheduled drift detection on main.
  allowed_plan_oidc_subjects = [
    "repo:${var.github_org}/${var.github_repo}:pull_request",
    "repo:${var.github_org}/${var.github_repo}:ref:refs/heads/${var.github_default_branch}"
  ]

  # Mutating apply subject pinned STRICTLY to the protected GitHub Environment.
  # Pull requests can never assume the apply role.
  allowed_apply_oidc_subjects = [
    "repo:${var.github_org}/${var.github_repo}:environment:${var.github_environment}"
  ]
}

# ---------------------------------------------------------------------------
# 1. Read-Only Plan & Drift Detection Role
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "github_actions_plan_assume_role" {
  statement {
    sid     = "GitHubActionsOIDCPlanAssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github_actions.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.allowed_plan_oidc_subjects
    }
  }
}

resource "aws_iam_role" "github_actions_terraform_plan" {
  name                 = var.plan_role_name
  description          = "Read-only keyless OIDC role assumed by GitHub Actions for Terraform PR plans and drift audits."
  assume_role_policy   = data.aws_iam_policy_document.github_actions_plan_assume_role.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "terraform_plan_readonly" {
  # Read-only state inspection
  statement {
    sid    = "TerraformRemoteStateBucketRead"
    effect = "Allow"
    actions = [
      "s3:ListBucket",
      "s3:GetBucketVersioning"
    ]
    resources = [
      "arn:aws:s3:::${var.state_bucket_name}"
    ]
  }

  statement {
    sid    = "TerraformRemoteStateObjectRead"
    effect = "Allow"
    actions = [
      "s3:GetObject"
    ]
    resources = [
      "arn:aws:s3:::${var.state_bucket_name}/${var.state_key_prefix}/*"
    ]
  }

  # Native Terraform 1.10+ S3 lockfile (.tflock) lock/unlock ONLY — cannot overwrite terraform.tfstate
  statement {
    sid    = "TerraformNativeS3LockfileOnly"
    effect = "Allow"
    actions = [
      "s3:PutObject",
      "s3:DeleteObject"
    ]
    resources = [
      "arn:aws:s3:::${var.state_bucket_name}/${var.state_key_prefix}/*.tflock"
    ]
  }

  # Read-only AWS discovery calls required by `terraform plan` refresh
  statement {
    sid    = "ScopedEC2AndSSMDescribe"
    effect = "Allow"
    actions = [
      "ec2:DescribeAccountAttributes",
      "ec2:DescribeAvailabilityZones",
      "ec2:DescribeImages",
      "ec2:DescribeInstances",
      "ec2:DescribeInstanceAttribute",
      "ec2:DescribeInstanceCreditSpecifications",
      "ec2:DescribeInstanceTypes",
      "ec2:DescribeInternetGateways",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribePrefixLists",
      "ec2:DescribeRouteTables",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeSecurityGroupRules",
      "ec2:DescribeSubnets",
      "ec2:DescribeTags",
      "ec2:DescribeVolumes",
      "ec2:DescribeVpcAttribute",
      "ec2:DescribeVpcEndpoints",
      "ec2:DescribeVpcEndpointServices",
      "ec2:DescribeVpcs",
      "ssm:GetParameter"
    ]
    resources = ["*"]
  }

  # Read-only IAM refresh strictly scoped to this project's EC2 SSM role/instance-profile prefix
  statement {
    sid    = "ScopedIAMReadForPlanRefresh"
    effect = "Allow"
    actions = [
      "iam:GetRole",
      "iam:GetRolePolicy",
      "iam:ListRolePolicies",
      "iam:ListAttachedRolePolicies",
      "iam:GetInstanceProfile",
      "iam:ListInstanceProfilesForRole"
    ]
    resources = [
      "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/${var.project_name}-*",
      "arn:aws:iam::${data.aws_caller_identity.current.account_id}:instance-profile/${var.project_name}-*"
    ]
  }

  # Explicit Guardrail — Deny privilege escalation, Org/billing, and unapproved regions
  statement {
    sid    = "DenyPrivilegeEscalationOrgAndBilling"
    effect = "Deny"
    actions = [
      "iam:CreateAccessKey",
      "iam:CreateUser",
      "iam:CreateLoginProfile",
      "iam:AttachUserPolicy",
      "iam:PutUserPolicy",
      "organizations:*",
      "aws-portal:*",
      "billing:*",
      "account:*"
    ]
    resources = ["*"]
  }

  statement {
    sid    = "DenyUnapprovedRegions"
    effect = "Deny"
    actions = [
      "ec2:*",
      "ssm:*"
    ]
    resources = ["*"]

    condition {
      test     = "StringNotEquals"
      variable = "aws:RequestedRegion"
      values   = var.allowed_regions
    }
  }
}

resource "aws_iam_policy" "terraform_plan_readonly" {
  name        = "${var.plan_role_name}-policy"
  description = "Read-only Terraform plan and drift policy with lockfile-only S3 write access."
  policy      = data.aws_iam_policy_document.terraform_plan_readonly.json
}

resource "aws_iam_role_policy_attachment" "terraform_plan_readonly" {
  role       = aws_iam_role.github_actions_terraform_plan.name
  policy_arn = aws_iam_policy.terraform_plan_readonly.arn
}

# ---------------------------------------------------------------------------
# 2. Protected Apply Role (Environment-Gated Write Access)
# ---------------------------------------------------------------------------

data "aws_iam_policy_document" "github_actions_apply_assume_role" {
  statement {
    sid     = "GitHubActionsOIDCApplyAssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github_actions.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.allowed_apply_oidc_subjects
    }
  }
}

resource "aws_iam_role" "github_actions_terraform_apply" {
  name                 = var.apply_role_name
  description          = "Environment-gated keyless OIDC role assumed exclusively by staging apply workflows."
  assume_role_policy   = data.aws_iam_policy_document.github_actions_apply_assume_role.json
  max_session_duration = 3600
}

data "aws_iam_policy_document" "terraform_apply_least_privilege" {
  # 1. Scoped remote state bucket + native S3 lockfile (.tflock) operations
  statement {
    sid    = "TerraformRemoteStateBucketAccess"
    effect = "Allow"
    actions = [
      "s3:ListBucket",
      "s3:GetBucketVersioning"
    ]
    resources = [
      "arn:aws:s3:::${var.state_bucket_name}"
    ]
  }

  statement {
    sid    = "TerraformRemoteStateObjectAndLockfileAccess"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:DeleteObject"
    ]
    resources = [
      "arn:aws:s3:::${var.state_bucket_name}/${var.state_key_prefix}/*"
    ]
  }

  # 2. Read-only discovery calls required by Terraform plan/refresh
  statement {
    sid    = "ScopedEC2AndSSMDescribe"
    effect = "Allow"
    actions = [
      "ec2:DescribeAccountAttributes",
      "ec2:DescribeAvailabilityZones",
      "ec2:DescribeImages",
      "ec2:DescribeInstances",
      "ec2:DescribeInstanceAttribute",
      "ec2:DescribeInstanceCreditSpecifications",
      "ec2:DescribeInstanceTypes",
      "ec2:DescribeInternetGateways",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribePrefixLists",
      "ec2:DescribeRouteTables",
      "ec2:DescribeSecurityGroups",
      "ec2:DescribeSecurityGroupRules",
      "ec2:DescribeSubnets",
      "ec2:DescribeTags",
      "ec2:DescribeVolumes",
      "ec2:DescribeVpcAttribute",
      "ec2:DescribeVpcEndpoints",
      "ec2:DescribeVpcEndpointServices",
      "ec2:DescribeVpcs",
      "ssm:GetParameter"
    ]
    resources = ["*"]
  }

  # 3. Scoped VPC, S3 Gateway Endpoint, Security Group, and EC2 lifecycle actions
  statement {
    sid    = "ScopedVPCAndComputeLifecycle"
    effect = "Allow"
    actions = [
      "ec2:CreateVpc",
      "ec2:DeleteVpc",
      "ec2:ModifyVpcAttribute",
      "ec2:CreateSubnet",
      "ec2:DeleteSubnet",
      "ec2:ModifySubnetAttribute",
      "ec2:CreateInternetGateway",
      "ec2:DeleteInternetGateway",
      "ec2:AttachInternetGateway",
      "ec2:DetachInternetGateway",
      "ec2:CreateRouteTable",
      "ec2:DeleteRouteTable",
      "ec2:CreateRoute",
      "ec2:DeleteRoute",
      "ec2:AssociateRouteTable",
      "ec2:DisassociateRouteTable",
      "ec2:CreateVpcEndpoint",
      "ec2:DeleteVpcEndpoints",
      "ec2:ModifyVpcEndpoint",
      "ec2:CreateSecurityGroup",
      "ec2:DeleteSecurityGroup",
      "ec2:AuthorizeSecurityGroupIngress",
      "ec2:AuthorizeSecurityGroupEgress",
      "ec2:RevokeSecurityGroupIngress",
      "ec2:RevokeSecurityGroupEgress",
      "ec2:UpdateSecurityGroupRuleDescriptionsIngress",
      "ec2:UpdateSecurityGroupRuleDescriptionsEgress",
      "ec2:RunInstances",
      "ec2:StartInstances",
      "ec2:StopInstances",
      "ec2:TerminateInstances",
      "ec2:ModifyInstanceMetadataOptions",
      "ec2:CreateTags",
      "ec2:DeleteTags"
    ]
    resources = ["*"]

    condition {
      test     = "StringEquals"
      variable = "aws:RequestedRegion"
      values   = var.allowed_regions
    }
  }

  # 4. Scoped IAM permissions strictly for lab EC2 SSM Instance Profile prefix
  statement {
    sid    = "ScopedEC2SSMInstanceProfileManagement"
    effect = "Allow"
    actions = [
      "iam:CreateRole",
      "iam:DeleteRole",
      "iam:GetRole",
      "iam:GetRolePolicy",
      "iam:ListRolePolicies",
      "iam:TagRole",
      "iam:UntagRole",
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:ListAttachedRolePolicies",
      "iam:ListInstanceProfilesForRole",
      "iam:CreateInstanceProfile",
      "iam:DeleteInstanceProfile",
      "iam:GetInstanceProfile",
      "iam:TagInstanceProfile",
      "iam:AddRoleToInstanceProfile",
      "iam:RemoveRoleFromInstanceProfile"
    ]
    resources = [
      "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/${var.project_name}-*",
      "arn:aws:iam::${data.aws_caller_identity.current.account_id}:instance-profile/${var.project_name}-*"
    ]
  }

  statement {
    sid     = "ScopedPassRoleToEC2Only"
    effect  = "Allow"
    actions = ["iam:PassRole"]
    resources = [
      "arn:aws:iam::${data.aws_caller_identity.current.account_id}:role/${var.project_name}-*"
    ]

    condition {
      test     = "StringEquals"
      variable = "iam:PassedToService"
      values   = ["ec2.amazonaws.com"]
    }
  }

  # 5. Explicit Guardrail — Deny privilege escalation, static IAM keys, Org, and billing tampering
  statement {
    sid    = "DenyPrivilegeEscalationOrgAndBillingTampering"
    effect = "Deny"
    actions = [
      "iam:CreateAccessKey",
      "iam:CreateUser",
      "iam:CreateLoginProfile",
      "iam:AttachUserPolicy",
      "iam:PutUserPolicy",
      "organizations:*",
      "aws-portal:*",
      "billing:*",
      "account:*"
    ]
    resources = ["*"]
  }

  # 6. Explicit Guardrail — Deny regional compute/network mutations outside approved regions
  statement {
    sid    = "DenyUnapprovedRegions"
    effect = "Deny"
    actions = [
      "ec2:*",
      "ssm:*"
    ]
    resources = ["*"]

    condition {
      test     = "StringNotEquals"
      variable = "aws:RequestedRegion"
      values   = var.allowed_regions
    }
  }
}

resource "aws_iam_policy" "terraform_apply_least_privilege" {
  name        = "${var.apply_role_name}-policy"
  description = "Least-privilege Terraform apply policy with explicit security and region guardrails."
  policy      = data.aws_iam_policy_document.terraform_apply_least_privilege.json
}

resource "aws_iam_role_policy_attachment" "terraform_apply_least_privilege" {
  role       = aws_iam_role.github_actions_terraform_apply.name
  policy_arn = aws_iam_policy.terraform_apply_least_privilege.arn
}
