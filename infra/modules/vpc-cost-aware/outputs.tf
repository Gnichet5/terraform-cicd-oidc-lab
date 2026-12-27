output "vpc_id" {
  description = "ID of the cost-aware VPC."
  value       = aws_vpc.this.id
}

output "vpc_cidr" {
  description = "CIDR block assigned to the VPC."
  value       = aws_vpc.this.cidr_block
}

output "public_subnet_ids" {
  description = "IDs of the 2-AZ public subnets."
  value       = aws_subnet.public[*].id
}

output "private_subnet_ids" {
  description = "IDs of the 2-AZ isolated private subnets (routed to S3 Gateway Endpoint)."
  value       = aws_subnet.private[*].id
}

output "s3_gateway_endpoint_id" {
  description = "ID of the zero-cost S3 Gateway VPC Endpoint."
  value       = aws_vpc_endpoint.s3_gateway.id
}

output "workload_security_group_id" {
  description = "ID of the restrictive workload Security Group."
  value       = aws_security_group.workload.id
}
