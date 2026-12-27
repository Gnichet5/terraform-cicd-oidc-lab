# Cost-Aware Multi-AZ VPC Module
#
# FinOps Architecture:
# - Uses an S3 Gateway VPC Endpoint ($0.00/hour, $0.00/GB) attached to both
#   public and private route tables so S3 artifact transfers and Amazon Linux
#   2023 repository traffic stay on the AWS private backbone.
# - Deliberately omits a NAT Gateway ($32.85/month idle baseline in us-east-1)
#   and paid SSM Interface Endpoints (~$43.80/month for 3 endpoints x 2 AZs).
# - Prohibits public SSH (22) and RDP (3389) ingress; administration is handled
#   strictly over AWS Systems Manager Session Manager (outbound TCP 443 only).

data "aws_region" "current" {}

data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "${var.name_prefix}-vpc"
  }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-igw"
  }
}

resource "aws_subnet" "public" {
  count = 2

  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index + 1)
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = var.map_public_ip_on_launch

  tags = {
    Name = "${var.name_prefix}-public-az${count.index + 1}"
    Tier = "public"
  }
}

resource "aws_subnet" "private" {
  count = 2

  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index + 11)
  availability_zone       = data.aws_availability_zones.available.names[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.name_prefix}-private-az${count.index + 1}"
    Tier = "private-isolated"
  }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }

  tags = {
    Name = "${var.name_prefix}-rt-public"
  }
}

resource "aws_route_table_association" "public" {
  count = length(aws_subnet.public)

  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-rt-private"
  }
}

resource "aws_route_table_association" "private" {
  count = length(aws_subnet.private)

  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

# Zero-cost S3 Gateway Endpoint: eliminates NAT Gateway data processing charges
# and keeps S3 + Amazon Linux dnf repository traffic off the public internet.
resource "aws_vpc_endpoint" "s3_gateway" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${data.aws_region.current.name}.s3"
  vpc_endpoint_type = "Gateway"

  route_table_ids = [
    aws_route_table.public.id,
    aws_route_table.private.id
  ]

  tags = {
    Name = "${var.name_prefix}-vpce-s3-gateway"
  }
}

resource "aws_security_group" "workload" {
  name        = "${var.name_prefix}-sg-workload"
  description = "Restrictive workload Security Group (zero SSH/RDP ingress; SSM-only management via outbound HTTPS)."
  vpc_id      = aws_vpc.this.id

  tags = {
    Name = "${var.name_prefix}-sg-workload"
  }
}

resource "aws_vpc_security_group_ingress_rule" "https" {
  for_each = toset(var.allowed_https_cidrs)

  security_group_id = aws_security_group.workload.id
  description       = "Allow HTTPS ingress only from explicitly approved CIDRs."
  cidr_ipv4         = each.value
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "http" {
  for_each = toset(var.allowed_http_cidrs)

  security_group_id = aws_security_group.workload.id
  description       = "Allow internal/approved HTTP healthcheck ingress."
  cidr_ipv4         = each.value
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "https_outbound" {
  security_group_id = aws_security_group.workload.id
  description       = "Allow outbound HTTPS (443) for AWS Systems Manager Session Manager and Amazon Linux 2023 package repos."
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}
