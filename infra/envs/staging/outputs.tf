output "vpc_id" {
  description = "Staging VPC ID."
  value       = module.vpc.vpc_id
}

output "s3_gateway_endpoint_id" {
  description = "Zero-cost S3 Gateway Endpoint ID."
  value       = module.vpc.s3_gateway_endpoint_id
}

output "workload_security_group_id" {
  description = "Workload Security Group ID (zero SSH/RDP ingress)."
  value       = module.vpc.workload_security_group_id
}

output "ec2_instance_id" {
  description = "Managed EC2 instance ID for AWS SSM Session Manager access."
  value       = module.compute.instance_id
}

output "ssm_connect_command" {
  description = "Auditable keyless CLI command to open a shell via AWS Systems Manager."
  value       = "aws ssm start-session --target ${module.compute.instance_id} --region ${var.aws_region}"
}
