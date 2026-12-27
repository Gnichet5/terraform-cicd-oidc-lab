output "oidc_provider_arn" {
  description = "ARN of the GitHub Actions IAM OIDC identity provider."
  value       = aws_iam_openid_connect_provider.github_actions.arn
}

output "github_actions_plan_role_arn" {
  description = "Read-only IAM Role ARN to store as the GitHub repository variable AWS_TERRAFORM_PLAN_ROLE_ARN."
  value       = aws_iam_role.github_actions_terraform_plan.arn
}

output "github_actions_apply_role_arn" {
  description = "Environment-gated IAM Role ARN to store as the GitHub repository variable AWS_TERRAFORM_APPLY_ROLE_ARN."
  value       = aws_iam_role.github_actions_terraform_apply.arn
}

output "allowed_plan_oidc_subjects" {
  description = "Exact GitHub OIDC `sub` claims authorized to assume the read-only plan/drift role."
  value       = local.allowed_plan_oidc_subjects
}

output "allowed_apply_oidc_subjects" {
  description = "Exact GitHub OIDC `sub` claim authorized to assume the mutating staging apply role."
  value       = local.allowed_apply_oidc_subjects
}
