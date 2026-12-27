# ADR 001 — Autenticação Keyless no GitHub Actions via AWS IAM OIDC com Separação de Roles (`plan` vs. `apply`)

- **Status:** Aceita (v2 — separação dual-role implementada e validada)
- **Data:** 2026-12-27
- **Escopo:** `infra/bootstrap-oidc/` e `.github/workflows/terraform-cicd.yml`

## Contexto

Pipelines de CI/CD que executam Terraform na AWS precisam de credenciais para ler/gravar o state remoto no S3 e consultar ou modificar recursos na conta. A prática legada de armazenar um par estático (`AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY`) em GitHub Secrets introduz credenciais duradouras, rotação manual e alto raio de explosão.

Além disso, mesmo adotando OIDC, usar uma **única role** compartilhada entre `pull_request` (`terraform plan`) e `main` (`terraform apply`) permite que código ainda não revisado em um Pull Request assuma a mesma identidade capaz de criar ou destruir infraestrutura.

## Decisão

Adotar federação **OpenID Connect (OIDC)** nativa entre GitHub Actions e AWS STS (`sts:AssumeRoleWithWebIdentity`) com **duas IAM Roles separadas por menor privilégio**:

1. **Identity Provider (`aws_iam_openid_connect_provider`):** registra `https://token.actions.githubusercontent.com` com audiência `sts.amazonaws.com`.
2. **Role 1 — Leitura/Auditoria (`github-actions-terraform-plan-role`):**
   - Trust Policy valida `StringEquals` em `aud = "sts.amazonaws.com"` e `sub` restrito a `:pull_request` e `:ref:refs/heads/main`.
   - Permissões estritamente *read-only* (`ec2:Describe*`, `ssm:GetParameter`, `iam:GetRole*`/`List*` no prefixo do projeto e `s3:GetObject` no state), com escrita S3 (`s3:PutObject`/`s3:DeleteObject`) restrita **exclusivamente ao padrão `*.tflock`** para adquirir/liberar o lock nativo do Terraform `1.10+` sem poder sobrescrever `terraform.tfstate`.
3. **Role 2 — Aplicação Protegida (`github-actions-terraform-apply-role`):**
   - Trust Policy valida `StringEquals` em `aud = "sts.amazonaws.com"` e `sub` travado **exclusivamente** em `repo:Gnichet5/terraform-cicd-oidc-lab:environment:staging` (protegido por *Required Reviewers* no GitHub Environment). Pull requests nunca conseguem assumir esta role.
   - Permissões de ciclo de vida VPC/EC2 restritas às regiões aprovadas (`us-east-1`, `sa-east-1`), IAM restrito ao prefixo `${project_name}-*` com `iam:PassedToService = ec2.amazonaws.com`, e guardrails de `Deny` explícito bloqueando `iam:CreateAccessKey`, `iam:CreateUser`, `organizations:*`, `billing:*`, `account:*` e mutações fora das regiões aprovadas.
4. **Validação automatizada (`POL-006`, `POL-007`, `POL-010` e `POL-011`):** o scanner Policy-as-Code bloqueia qualquer regressão que remova o claim `sub`, introduza `repo:*/*`, conceda wildcard admin, reintroduza chaves estáticas ou associe `:pull_request` à role de `apply`.

## Por que validar `sub` e separar `plan`/`apply` é inegociável (*Confused Deputy*)

Validar apenas `aud = "sts.amazonaws.com"` confia em qualquer workflow de qualquer repositório no GitHub que conheça o ARN da role. Travar `sub` no repositório exato neutraliza *Confused Deputy* entre repositórios; separar a role de `plan` da role de `apply` (travada em `:environment:staging`) neutraliza a escalada de privilégio dentro do próprio repositório durante Pull Requests não aprovados.

## Alternativas Consideradas

| Alternativa | Prós | Contras | Decisão |
| :--- | :--- | :--- | :--- |
| **IAM User com Access Keys em GitHub Secrets** | Setup inicial rápido | Credenciais duradouras, rotação manual, risco de vazamento | Rejeitada |
| **Role OIDC única compartilhada (`plan` + `apply`)** | Menos recursos IAM no bootstrap | PR ainda não revisado assume identidade com permissão de escrita | Substituída na v2 pela separação dual-role |
| **Duas Roles OIDC separadas (`plan-ro` + `apply-env`)** | Isolamento real entre leitura/lockfile em PR e escrita aprovada em `staging` | Requer 2 variáveis (`AWS_TERRAFORM_PLAN_ROLE_ARN` e `AWS_TERRAFORM_APPLY_ROLE_ARN`) | **Aceita** |

## Consequências

- **Positivas:** zero segredos AWS no GitHub (apenas ARNs como *Repository Variables* não sensíveis), sessões de 1 hora rastreáveis no CloudTrail por `role-session-name`, isolamento entre PRs e deploy real, e regressões bloqueadas automaticamente por `POL-006` e `POL-011`.
- **Trade-offs:** exige manter o GitHub Environment `staging` configurado com revisores obrigatórios e *deployment branch policy* restrita à `main`.
