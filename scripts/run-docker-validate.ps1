<#
.SYNOPSIS
    Runs reproducible local Terraform formatting and validation via Docker (`hashicorp/terraform:1.10.5`)
    plus the Python Policy-as-Code scanner and unit/mutation test suite.
#>
param(
    [string]$TerraformImage = "hashicorp/terraform:1.10.5",
    [string]$EvidenceFile = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$output = [System.Collections.Generic.List[string]]::new()

function Write-Log([string]$Line) {
    Write-Output $Line
    $output.Add($Line)
}

function Invoke-NativeChecked([scriptblock]$Action) {
    $prev = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        $raw = & $Action 2>&1
        $code = $LASTEXITCODE
        $lines = foreach ($item in $raw) {
            if ($item -is [System.Management.Automation.ErrorRecord]) {
                $item.Exception.Message
            } else {
                $item.ToString()
            }
        }
    } finally {
        $ErrorActionPreference = $prev
    }
    return [PSCustomObject]@{ Lines = @($lines); ExitCode = $code }
}

# Pre-pull image quietly if not cached locally so evidence logs remain clean
$inspect = Invoke-NativeChecked { docker image inspect $TerraformImage }
if ($inspect.ExitCode -ne 0) {
    Write-Output "Pulling $TerraformImage ..."
    $pull = Invoke-NativeChecked { docker pull $TerraformImage }
    if ($pull.ExitCode -ne 0) {
        throw "Failed to pull $TerraformImage (exit $($pull.ExitCode)):`n$($pull.Lines -join "`n")"
    }
}

Write-Log "=== Terraform Docker Validation & DevSecOps Policy Evidence ==="
Write-Log "Timestamp (UTC): $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
Write-Log "Image          : $TerraformImage"
Write-Log ""

function Invoke-Step([string]$Title, [scriptblock]$Action) {
    Write-Log "--- $Title ---"
    $res = Invoke-NativeChecked $Action
    foreach ($l in $res.Lines) {
        Write-Log $l
    }
    if ($res.ExitCode -ne 0) {
        throw "Step '$Title' failed with exit code $($res.ExitCode)"
    }
    Write-Log ""
}

Invoke-Step "1. Terraform Version (Docker)" {
    docker run --rm $TerraformImage version
}

Invoke-Step "2. Terraform Format Check (terraform fmt -check -recursive -diff infra/)" {
    docker run --rm -v "${RepoRoot}:/workspace" -w /workspace $TerraformImage fmt -check -recursive -diff infra/
}

# Validate all 3 root configurations inside a single container sharing TF_PLUGIN_CACHE_DIR
# so the AWS provider is downloaded once and temporary .terraform folders are always cleaned.
Invoke-Step "3. Terraform Init (backend=false) & Validate (infra, infra/bootstrap-oidc, infra/envs/staging)" {
    $cmd = 'set -eu; export TF_PLUGIN_CACHE_DIR=/tmp/tf-plugin-cache; mkdir -p /tmp/tf-plugin-cache; for dir in infra infra/bootstrap-oidc infra/envs/staging; do echo === Validating $dir ===; cd /workspace/$dir; rm -rf .terraform .terraform.lock.hcl; terraform init -backend=false -input=false -no-color; terraform validate -no-color; rm -rf .terraform .terraform.lock.hcl; done'
    docker run --rm -v "${RepoRoot}:/workspace" --entrypoint sh $TerraformImage -c $cmd
}

Invoke-Step "4. Python DevSecOps Policy-as-Code Scanner (POL-001..POL-011)" {
    python (Join-Path $RepoRoot "scripts\validate_iac_policies.py") --root $RepoRoot
}

Invoke-Step "5. Python Policy Scanner Unit & Mutation Tests" {
    python -m unittest discover -s (Join-Path $RepoRoot "tests") -v
}

Write-Log "=== ALL VALIDATIONS PASSED ==="

if ($EvidenceFile) {
    $targetPath = if ([System.IO.Path]::IsPathRooted($EvidenceFile)) { $EvidenceFile } else { Join-Path $RepoRoot $EvidenceFile }
    $parent = Split-Path -Parent $targetPath
    if (-not (Test-Path $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($targetPath, ($output -join "`n") + "`n", $utf8NoBom)
    Write-Output "Saved validation evidence to: $targetPath"
}
