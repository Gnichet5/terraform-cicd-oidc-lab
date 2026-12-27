"""Unit and negative mutation tests for the DevSecOps Policy-as-Code scanner.

Tests verify:
1. Positive end-to-end compliance of the real `terraform-cicd-oidc-lab` repository
   (all 10 policies pass with zero violations, CLI exits 0, JSON report is valid).
2. Negative mutation tests proving that each rule (POL-001..POL-010) deterministically
   catches intentionally insecure or malformed HCL/YAML configurations.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

LAB_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = LAB_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import validate_iac_policies as scanner  # noqa: E402


def _write_fixture(base: Path, rel_path: str, content: str) -> Path:
    target = base / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return target


class TestRealLabCompliance(unittest.TestCase):
    def test_real_lab_passes_all_eleven_policies(self) -> None:
        report = scanner.scan_directory(LAB_ROOT)
        self.assertGreaterEqual(len(report.tf_files), 15)
        self.assertTrue(
            any(
                wf in report.workflow_files
                for wf in ("workflows/terraform-cicd.yml", ".github/workflows/terraform-cicd.yml")
            ),
            msg=f"Expected terraform-cicd.yml workflow, found: {report.workflow_files}",
        )
        self.assertEqual(
            report.violations,
            [],
            msg="Expected 0 policy violations on real lab, got:\n"
            + "\n".join(v.format_text() for v in report.violations),
        )
        summary = report.policy_summary()
        for idx in range(1, 12):
            pid = f"POL-{idx:03d}"
            self.assertIn(pid, summary)
            self.assertEqual(summary[pid]["status"], "PASS")

    def test_cli_entrypoint_text_and_json_exit_zero(self) -> None:
        script_path = SCRIPTS_DIR / "validate_iac_policies.py"
        proc_json = subprocess.run(
            [sys.executable, str(script_path), "--root", str(LAB_ROOT), "--format", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_json.returncode, 0, msg=proc_json.stdout + proc_json.stderr)
        payload = json.loads(proc_json.stdout)
        self.assertTrue(payload["passed"])
        self.assertEqual(payload["violations"], [])
        self.assertEqual(len(payload["policies"]), 11)


class TestPolicyMutationDetection(unittest.TestCase):
    def _scan_snippet(self, files: dict[str, str]) -> scanner.ScanReport:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for rel, body in files.items():
                _write_fixture(root, rel, body)
            return scanner.scan_directory(root)

    def _policy_ids(self, report: scanner.ScanReport) -> set[str]:
        return {v.policy_id for v in report.violations}

    def test_pol001_detects_unbalanced_braces_and_unterminated_string(self) -> None:
        report = self._scan_snippet(
            {
                "infra/broken.tf": 'resource "aws_vpc" "broken" {\n  cidr_block = "10.0.0.0/16"\n',
                "infra/bad_str.tf": 'variable "x" {\n  default = "unterminated\n}\n',
            }
        )
        self.assertIn("POL-001", self._policy_ids(report))
        self.assertGreaterEqual(len([v for v in report.violations if v.policy_id == "POL-001"]), 2)

    def test_pol002_detects_hardcoded_aws_access_key(self) -> None:
        # Constructed dynamically so this test file itself never stores a literal key pattern
        fake_key = "AKIA" + "IOSFODNN7EXAMPLE"
        report = self._scan_snippet(
            {
                "infra/leak.tf": f'locals {{\n  leaked = "{fake_key}"\n}}\n',
            }
        )
        self.assertIn("POL-002", self._policy_ids(report))

    def test_pol003_detects_public_ssh_and_rdp_ingress(self) -> None:
        hcl = """
resource "aws_security_group" "bad_ssh" {
  name = "bad-ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_vpc_security_group_ingress_rule" "bad_rdp" {
  security_group_id = "sg-123"
  cidr_ipv6         = "::/0"
  from_port         = 3389
  to_port           = 3389
  ip_protocol       = "tcp"
}
"""
        report = self._scan_snippet({"infra/sg.tf": hcl})
        pol003 = [v for v in report.violations if v.policy_id == "POL-003"]
        self.assertEqual(len(pol003), 2)

    def test_pol004_detects_missing_and_optional_imdsv2(self) -> None:
        hcl = """
resource "aws_instance" "no_meta" {
  ami           = "ami-12345"
  instance_type = "t3.micro"
  root_block_device {
    encrypted   = true
    volume_type = "gp3"
  }
}

resource "aws_instance" "optional_imds" {
  ami           = "ami-12345"
  instance_type = "t3.micro"
  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }
  root_block_device {
    encrypted   = true
    volume_type = "gp3"
  }
}
"""
        report = self._scan_snippet({"infra/ec2.tf": hcl})
        pol004 = [v for v in report.violations if v.policy_id == "POL-004"]
        self.assertEqual(len(pol004), 2)

    def test_pol005_detects_unencrypted_and_legacy_gp2_ebs(self) -> None:
        hcl = """
resource "aws_instance" "bad_ebs" {
  ami           = "ami-12345"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    encrypted   = false
    volume_type = "gp2"
  }
}
"""
        report = self._scan_snippet({"infra/ebs.tf": hcl})
        pol005 = [v for v in report.violations if v.policy_id == "POL-005"]
        self.assertEqual(len(pol005), 2)

    def test_pol006_detects_missing_sub_and_wildcard_sub_in_oidc(self) -> None:
        missing_sub = """
data "aws_iam_policy_document" "oidc_missing_sub" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
  }
}
"""
        wildcard_sub = """
data "aws_iam_policy_document" "oidc_wildcard_sub" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:*/*"]
    }
  }
}
"""
        report = self._scan_snippet(
            {
                "infra/oidc_missing.tf": missing_sub,
                "infra/oidc_wild.tf": wildcard_sub,
            }
        )
        pol006 = [v for v in report.violations if v.policy_id == "POL-006"]
        self.assertEqual(len(pol006), 2)

    def test_pol007_flags_wildcard_allow_but_permits_explicit_deny(self) -> None:
        hcl = """
data "aws_iam_policy_document" "mixed" {
  statement {
    sid       = "DangerousAdminAllow"
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }

  statement {
    sid       = "SafeExplicitDenyGuardrail"
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
  }
}
"""
        report = self._scan_snippet({"infra/iam.tf": hcl})
        pol007 = [v for v in report.violations if v.policy_id == "POL-007"]
        self.assertEqual(len(pol007), 1)

    def test_pol008_detects_missing_finops_tags_and_missing_instance_validation(self) -> None:
        hcl = """
provider "aws" {
  region = "us-east-1"
  default_tags {
    tags = {
      Project = "demo"
    }
  }
}

variable "instance_type" {
  type    = string
  default = "m5.4xlarge"
}
"""
        report = self._scan_snippet({"infra/finops.tf": hcl})
        pol008 = [v for v in report.violations if v.policy_id == "POL-008"]
        self.assertEqual(len(pol008), 3)

    def test_pol009_detects_s3_backend_missing_encryption_and_lockfile(self) -> None:
        hcl = """
terraform {
  backend "s3" {
    bucket  = "my-tfstate-bucket"
    key     = "staging/terraform.tfstate"
    region  = "us-east-1"
    encrypt = false
  }
}
"""
        report = self._scan_snippet({"infra/backend.tf": hcl})
        pol009 = [v for v in report.violations if v.policy_id == "POL-009"]
        self.assertEqual(len(pol009), 2)

    def test_pol010_detects_static_aws_keys_and_missing_oidc_in_workflow(self) -> None:
        bad_wf = """
name: Insecure Terraform Workflow
on: [push]
jobs:
  deploy:
    runs-on: ubuntu-latest
    env:
      AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
      AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
    steps:
      - uses: actions/checkout@v4
"""
        report = self._scan_snippet({"workflows/bad.yml": bad_wf})
        pol010 = [v for v in report.violations if v.policy_id == "POL-010"]
        self.assertGreaterEqual(len(pol010), 4)

    def test_pol011_detects_pull_request_on_apply_oidc_role(self) -> None:
        bad_apply_oidc = """
data "aws_iam_policy_document" "github_actions_apply_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:Gnichet5/terraform-cicd-oidc-lab:pull_request"]
    }
  }
}
"""
        report = self._scan_snippet({"infra/bad_apply.tf": bad_apply_oidc})
        pol011 = [v for v in report.violations if v.policy_id == "POL-011"]
        self.assertGreaterEqual(len(pol011), 2)


if __name__ == "__main__":
    unittest.main()
