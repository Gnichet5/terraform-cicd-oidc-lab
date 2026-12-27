# Hardened EC2 Compute Module — Amazon Linux 2023 + SSM Session Manager + IMDSv2 + Encrypted gp3
#
# Security Controls:
# - Resolves the latest Amazon Linux 2023 AMI dynamically via public SSM Parameter
#   (avoids stale/vulnerable hardcoded AMI IDs across regions).
# - Zero SSH key pairs (`key_name` intentionally omitted); interactive access uses
#   AWS Systems Manager Session Manager with CloudTrail auditability.
# - IAM Instance Profile attaches ONLY `AmazonSSMManagedInstanceCore`.
# - Enforces IMDSv2 (`http_tokens = "required"`, hop limit = 1) to mitigate SSRF
#   credential theft attacks against EC2 metadata.
# - Enforces encrypted `gp3` root EBS volume (20% cheaper than legacy `gp2` with
#   consistent 3,000 IOPS baseline independent of volume size).

data "aws_ssm_parameter" "al2023_ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

data "aws_iam_policy_document" "ec2_assume_role" {
  statement {
    sid     = "EC2AssumeRole"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ec2_ssm" {
  name               = "${var.name_prefix}-ec2-ssm-role"
  description        = "Least-privilege EC2 role granting only AWS Systems Manager Session Manager core access."
  assume_role_policy = data.aws_iam_policy_document.ec2_assume_role.json
}

resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.ec2_ssm.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "ec2_ssm" {
  name = "${var.name_prefix}-ec2-ssm-profile"
  role = aws_iam_role.ec2_ssm.name
}

resource "aws_instance" "app" {
  ami                         = data.aws_ssm_parameter.al2023_ami.value
  instance_type               = var.instance_type
  subnet_id                   = var.subnet_id
  vpc_security_group_ids      = var.security_group_ids
  iam_instance_profile        = aws_iam_instance_profile.ec2_ssm.name
  associate_public_ip_address = var.associate_public_ip_address
  ebs_optimized               = true
  monitoring                  = var.enable_detailed_monitoring

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    instance_metadata_tags      = "enabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_size_gb
    encrypted             = true
    delete_on_termination = true
  }

  user_data = <<-EOF
    #!/usr/bin/env bash
    set -euo pipefail

    # Ensure SSM agent is enabled and running for keyless Session Manager access
    systemctl enable --now amazon-ssm-agent

    # Local-only verification script + lightweight healthcheck server on 127.0.0.1:8080
    # Inspect via: aws ssm start-session --target <instance-id> --document-name AWS-StartPortForwardingSession --parameters '{"portNumber":["8080"],"localPortNumber":["8080"]}'
    cat <<'SCRIPT' > /usr/local/bin/lab-healthcheck.sh
    #!/usr/bin/env bash
    set -euo pipefail
    TOKEN="$(curl -sS -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 60")"
    INSTANCE_ID="$(curl -sS -H "X-aws-ec2-metadata-token: $${TOKEN}" "http://169.254.169.254/latest/meta-data/instance-id")"
    AZ="$(curl -sS -H "X-aws-ec2-metadata-token: $${TOKEN}" "http://169.254.169.254/latest/meta-data/placement/availability-zone")"
    printf '{"status":"ok","instance_id":"%s","az":"%s","imdsv2":"enforced","access":"ssm-only"}\n' "$${INSTANCE_ID}" "$${AZ}"
    SCRIPT
    chmod 0755 /usr/local/bin/lab-healthcheck.sh

    mkdir -p /var/lib/lab-health
    /usr/local/bin/lab-healthcheck.sh > /var/lib/lab-health/health.json

    cat <<'UNIT' > /etc/systemd/system/lab-healthcheck.service
    [Unit]
    Description=Local-only Lab Healthcheck HTTP Endpoint (SSM Port-Forwarding Target)
    After=network-online.target

    [Service]
    Type=simple
    WorkingDirectory=/var/lib/lab-health
    ExecStart=/usr/bin/python3 -m http.server 8080 --bind 127.0.0.1
    Restart=on-failure

    [Install]
    WantedBy=multi-user.target
    UNIT

    systemctl daemon-reload
    systemctl enable --now lab-healthcheck.service
  EOF

  user_data_replace_on_change = false

  tags = {
    Name = "${var.name_prefix}-ec2-ssm"
  }
}
