# Terraform DevSecOps CI/CD & Keyless OIDC Laboratory (`terraform-cicd-oidc-lab`)

> [!IMPORTANT]
> **Nota de Transparência Técnica (Validação Real com Terraform via Docker · Custo AWS `$0`):**
> Este laboratório foi validado localmente com o binário oficial **`Terraform v1.10.5`** (`hashicorp/terraform:1.10.5` + provider `hashicorp/aws v5.100.0`) via Docker — incluindo `terraform fmt -check -recursive -diff`, `terraform init -backend=false` e `terraform validate` nos 3 módulos raiz (`infra/`, `infra/bootstrap-oidc/` e `infra/envs/staging/`) — além do scanner DevSecOps Policy-as-Code (`POL-001..POL-011`) e `13/13` testes unitários/mutação em Python. Veja a saída completa registrada em [evidence/terraform-validation.txt](evidence/terraform-validation.txt). Nenhum recurso pago foi provisionado em conta AWS.

---

## 1. Problema & Motivação de Engenharia

Pipelines tradicionais de Infraestrutura como Código frequentemente introduzem quatro riscos críticos:

1. **Chaves estáticas de longa duração (`AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`)** gravadas em GitHub Secrets — difíceis de rotacionar e de alto impacto em caso de vazamento.
2. **Role compartilhada entre Pull Request e Deploy:** permitir que um PR ainda não revisado assuma a mesma IAM Role usada no `terraform apply`.
3. **Descontrole de custos em nuvem (FinOps):** subir um NAT Gateway ocioso (`$32,85/mês` antes de trafegar o primeiro byte), esquecer tags de teardown ou permitir instâncias sem trava (`m5.4xlarge`).
4. **Configurações inseguras e drift silencioso:** portas SSH (`22`) / RDP (`3389`) abertas para `0.0.0.0/0`, EBS sem criptografia ou `gp2` legado, metadados IMDSv1 expostos a SSRF e alterações manuais fora de banda no Console AWS.

Este repositório implementa uma arquitetura **modular em Terraform `>= 1.10`**, **CI/CD sem chaves via GitHub Actions OIDC com separação estrita de roles (`plan` vs. `apply`)**, **Policy-as-Code determinístico (`POL-001..POL-011`)** e **detecção semanal de drift**.

---

## 2. Arquitetura

```mermaid
flowchart LR
    DEV["Engenheiro (PR / Main)"] --> GATE["Stage 1: POL-001..POL-011 + 13 Unit Tests + terraform fmt/validate"]
    GATE -->|Pass| PR["Stage 2 & 4: Plan / Drift (id-token: write)"]
    GATE -->|Main + Aprovação| APP["Stage 3: Apply (environment: staging)"]

    PR -->|"JWT sub: pull_request / main"| STS["AWS STS AssumeRoleWithWebIdentity"]
    APP -->|"JWT sub: environment:staging"| STS

    STS -->|"1h Read-Only + *.tflock"| PLAN_ROLE["IAM Role: github-actions-terraform-plan-role"]
    STS -->|"1h Scoped Write + Explicit Deny"| APPLY_ROLE["IAM Role: github-actions-terraform-apply-role"]

    PLAN_ROLE -.->|"GetObject state + lock *.tflock"| STATE["S3 Remote State (encrypt=true + use_lockfile=true)"]
    APPLY_ROLE --> STATE
    APPLY_ROLE --> VPC["Modulo vpc-cost-aware (10.30.0.0/16, 2 AZs, IGW, zero SSH/RDP)"]
    VPC --> S3EP["VPC Gateway Endpoint S3 ($0/h)"]
    VPC --> EC2["Modulo compute-ssm (AL2023 via SSM Param, IMDSv2, EBS gp3 criptografado)"]
    EC2 -.->|"Sessao auditavel (TCP 443 out)"| SSM["AWS Systems Manager Session Manager"]
```

---

## 3. Estrutura do Repositório

```text
terraform-cicd-oidc-lab/
├── .github/workflows/
│   └── terraform-cicd.yml              # Pipeline 4 estagios: policy-and-lint, plan-staging, apply-staging, drift-detection
├── infra/
│   ├── versions.tf                     # Referencia Terraform >= 1.10, AWS ~> 5.0 e backend S3 (use_lockfile)
│   ├── providers.tf                    # Provider AWS com FinOps default_tags obrigatorias
│   ├── variables.tf                    # Variaveis compartilhadas com validacao de regiao/ambiente
│   ├── bootstrap-oidc/                 # Root module unico: OIDC Provider + Plan Role (RO) + Apply Role (environment:staging)
│   │   ├── main.tf
│   │   ├── variables.tf
│   │   └── outputs.tf
│   ├── modules/
│   │   ├── vpc-cost-aware/             # VPC multi-AZ, IGW, Route Tables explicitas, S3 Gateway Endpoint ($0) e SG restritivo
│   │   │   ├── versions.tf
│   │   │   ├── main.tf
│   │   │   ├── variables.tf
│   │   │   └── outputs.tf
│   │   └── compute-ssm/                # EC2 AL2023 (SSM Param), IMDSv2 obrigatorio, gp3 criptografado, sem SSH keypair
│   │       ├── versions.tf
│   │       ├── main.tf
│   │       ├── variables.tf
│   │       └── outputs.tf
│   └── envs/staging/                   # Composicao do ambiente staging com travas FinOps (t3.micro / t3.small)
│       ├── main.tf
│       ├── variables.tf
│       ├── outputs.tf
│       └── terraform.tfvars.example
├── scripts/
│   ├── validate_iac_policies.py        # Scanner DevSecOps Policy-as-Code zero-dependencias (POL-001..POL-011)
│   └── run-docker-validate.ps1         # Validador reproduzivel via Docker (hashicorp/terraform:1.10.5 + scanner + unittest)
├── tests/
│   └── test_iac_policies.py            # Testes positivos + 11 suites de mutacao negativa (13 testes unittest)
├── evidence/
│   └── terraform-validation.txt        # Evidencia real capturada do Terraform v1.10.5 (Docker) + scanner + testes
├── docs/
│   ├── adr/
│   │   ├── 001-github-oidc-keyless-auth.md
│   │   └── 002-finops-vpc-endpoints-vs-nat-gateway.md
│   └── linkedin-post-ptbr.md
├── LICENSE
└── README.md
```

---

## 4. Controles de Segurança, Confiabilidade e FinOps (`POL-001`..`POL-011`)

| Regra | Camada | Controle Imposto | Motivação / Referência AWS |
| :--- | :--- | :--- | :--- |
| `POL-001` | HCL Syntax | Chaves `{}` / colchetes `[]` / strings / heredocs balanceados e blocos HCL2 válidos | Bloqueia erros estruturais antes de chamar `terraform` ou CI remoto |
| `POL-002` | Secrets | Bloqueio de `AKIA...` e atribuições literais de credenciais AWS | Previne vazamento acidental de chaves no histórico Git |
| `POL-003` | Rede (SG) | Proíbe ingress público (`0.0.0.0/0`, `::/0`) nas portas `22` (SSH) e `3389` (RDP) | Superfície administrativa zero; acesso exclusivo via SSM Session Manager |
| `POL-004` | Compute | Exige `metadata_options { http_tokens = "required" }` em `aws_instance` / Launch Template | IMDSv2 mitiga roubo de credenciais temporárias via ataques SSRF |
| `POL-005` | Storage | Exige `encrypted = true` e `volume_type = "gp3"` (proíbe `gp2` legado) | Criptografia em repouso + 20% menos custo e 3.000 IOPS baseline no `gp3` |
| `POL-006` | IAM OIDC | Exige `StringEquals` em `:aud = "sts.amazonaws.com"` **e** `:sub` com escopo estrito (sem `repo:*/*`) | Bloqueia ataque **Confused Deputy** entre repositórios/forks |
| `POL-007` | IAM Least Priv | Proíbe `Allow` com `Action = "*"` combinado a `Resource = "*"` (permite `Deny` explícito) | Contém raio de explosão; mantém guardrails de `Deny` para billing/regiões |
| `POL-008` | FinOps | Exige `default_tags` (`Project`, `Environment`, `ManagedBy`, `AutoTeardown`) e `validation` em `instance_type` | Rastreabilidade no Cost Explorer e bloqueio contra instâncias caras |
| `POL-009` | Remote State | Exige `encrypt = true` e `use_lockfile = true` no `backend "s3"` | Locking nativo do Terraform 1.10+ sem tabela DynamoDB extra |
| `POL-010` | CI/CD YAML | Exige `permissions:` mínimo, `id-token: write`, `role-to-assume` e proíbe `AWS_ACCESS_KEY_ID` | Autenticação federada de curta duração (1h) sem segredos estáticos |
| `POL-011` | Separação OIDC | Exige que a trust policy da role de `apply` aceite exclusivamente `:environment:` e nunca `:pull_request` | Impede que PRs não aprovados assumam a identidade com permissão de escrita |

---

## 5. Decisões de Engenharia & Lição Validada em Docker

- **Duas Roles OIDC (`plan` read-only vs. `apply` protegido):** ver [ADR 001](docs/adr/001-github-oidc-keyless-auth.md). A role `github-actions-terraform-plan-role` pode ler `terraform.tfstate` e gravar/remover **apenas** `*.tflock` (para travar concorrência durante o `plan`), sem permissão para sobrescrever o state nem mutar recursos AWS; somente `github-actions-terraform-apply-role` (travada em `:environment:staging`) possui escrita.
- **S3 Native Lockfile (`use_lockfile = true`) vs. DynamoDB Lock Table:** o Terraform `>= 1.10` utiliza conditional writes do Amazon S3 (`If-None-Match`) para criar um arquivo `.tflock`, dispensando a tabela DynamoDB legada (`dynamodb_table`, ainda cobrada em materiais da prova **AWS SAA-C03** e ambientes `< 1.10`).
- **S3 Gateway Endpoint (`$0/h`) + SSM vs. NAT Gateway (`$32,85/mês`):** ver [ADR 002](docs/adr/002-finops-vpc-endpoints-vs-nat-gateway.md).
- **Lição prática capturada pelo `terraform validate` real em Docker:** na primeira rodada dentro do container `hashicorp/terraform:1.10.5`, o `terraform validate` reprovou `infra/envs/staging` acusando `Error: Invalid reference` em `modules/compute-ssm/main.tf` — o bloco `user_data = <<-EOF` continha variáveis Bash `${TOKEN}`, `${INSTANCE_ID}` e `${AZ}` sem escape `$${...}`, que o HCL2 tentou resolver como interpolações do Terraform. O bug foi corrigido imediatamente e reforçou na prática por que análise estática customizada complementa, mas não substitui, o compilador oficial `terraform validate`.

---

## 6. Validação Local Reproduzível

### Opção A — Somente Python 3.10+ (Scanner Policy-as-Code + Testes)
```powershell
python scripts/validate_iac_policies.py
python scripts/validate_iac_policies.py --format json
python -m unittest discover -s tests -v
```

### Opção B — Validação Completa com `Terraform v1.10.5` via Docker (Sem Instalar Terraform)
```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/run-docker-validate.ps1 -EvidenceFile evidence/terraform-validation.txt
```

---

## 7. Fluxo de Ativação na AWS e Cleanup (Opcional)

Sem configurar variáveis AWS no GitHub, o workflow [terraform-cicd.yml](.github/workflows/terraform-cicd.yml) executa automaticamente o **Estágio 1** (`POL-001..POL-011`, `13` testes unitários, `terraform fmt -check` e `terraform validate` nos 3 módulos raiz) a custo **`$0`** e pula com segurança os estágios AWS (2–4).

Quando desejar conectar a uma conta AWS real:
1. **Bootstrap OIDC (execução única autenticada localmente):**
   ```bash
   cd infra/bootstrap-oidc
   terraform init
   terraform apply -var="state_bucket_name=<SEU-BUCKET-TFSTATE-UNICO>"
   ```
2. **Configurar Repository Variables no GitHub** (`Settings -> Secrets and variables -> Actions -> Variables`, **não** Secrets):
   - `AWS_TERRAFORM_PLAN_ROLE_ARN` (output `github_actions_plan_role_arn`)
   - `AWS_TERRAFORM_APPLY_ROLE_ARN` (output `github_actions_apply_role_arn`)
   - `AWS_REGION` (`us-east-1` ou `sa-east-1`)
   - `TF_STATE_BUCKET` (`<SEU-BUCKET-TFSTATE-UNICO>`)
3. **Configurar GitHub Environment `staging`:** ativar *Required reviewers* e restringir deploys à branch `main`.
4. **Acessar a EC2 sem abrir porta SSH:**
   ```bash
   aws ssm start-session --target <EC2_INSTANCE_ID> --region us-east-1
   aws ssm start-session --target <EC2_INSTANCE_ID> \
     --document-name AWS-StartPortForwardingSession \
     --parameters '{"portNumber":["8080"],"localPortNumber":["8080"]}'
   ```
5. **Cleanup obrigatório (FinOps — zero custo ocioso):**
   ```bash
   cd infra/envs/staging
   terraform init -backend-config="bucket=<SEU-BUCKET-TFSTATE-UNICO>"
   terraform destroy

   cd ../bootstrap-oidc
   terraform destroy
   ```
