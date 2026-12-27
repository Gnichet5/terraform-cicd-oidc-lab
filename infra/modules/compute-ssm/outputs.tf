output "instance_id" {
  description = "EC2 instance ID (use with `aws ssm start-session --target <id>`)."
  value       = aws_instance.app.id
}

output "ami_id" {
  description = "Resolved Amazon Linux 2023 AMI ID from AWS public SSM Parameter Store."
  value       = aws_instance.app.ami
}

output "instance_profile_name" {
  description = "Name of the least-privilege SSM IAM Instance Profile attached to EC2."
  value       = aws_iam_instance_profile.ec2_ssm.name
}

output "private_ip" {
  description = "Private IPv4 address of the instance inside the VPC."
  value       = aws_instance.app.private_ip
}
