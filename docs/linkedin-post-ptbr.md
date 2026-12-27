# Rascunho de Post — LinkedIn (PT-BR)

> **Status:** Rascunho atualizado pós-validação real em Docker (`Terraform v1.10.5` + `hashicorp/aws v5.100.0`), pronto para revisão humana antes de publicar.

---

Olhando vagas de Cloud/DevOps Júnior nas últimas semanas, percebi uma lacuna clara no meu portfólio: eu já tinha projetos publicados de AWS (VPC, EC2, SSM, CloudFormation), Docker e observabilidade (Prometheus, Grafana, Loki, OpenTelemetry, Tempo, Alertmanager e k6), mas faltava fechar com rigor o ciclo de **Terraform modular + GitHub Actions OIDC sem chaves estáticas + DevSecOps Policy-as-Code**.

Montei o repositório `terraform-cicd-oidc-lab` validado com o binário oficial **`Terraform v1.10.5` via Docker** (`fmt -check`, `init -backend=false` e `validate` com `hashicorp/aws v5.100.0`), além de um scanner Policy-as-Code em Python puro.

As decisões técnicas — e um bug real que a validação em Docker pegou — que mais valeram documentar:

**1. Zero `AWS_ACCESS_KEY_ID` no GitHub Secrets + separação estrita entre Role de `plan` e Role de `apply`**
Em vez de chaves estáticas ou de uma única role compartilhada, o bootstrap cria duas IAM Roles federadas via OIDC (sessão de 1h):
- `plan-role` (*read-only*): ligada a `:pull_request` e `:refs/heads/main`. Detalhe importante do Terraform `1.10+`: ela só tem `s3:PutObject`/`DeleteObject` no padrão **`*.tflock`** para adquirir o lock nativo no S3, sem poder sobrescrever `terraform.tfstate` nem mutar recursos AWS.
- `apply-role` (escrita controlada): travada com `StringEquals` **exclusivamente** em `repo:Gnichet5/terraform-cicd-oidc-lab:environment:staging` (protegido por aprovação manual). Um PR nunca consegue assumir a role de apply.

**2. State remoto no S3 com `use_lockfile = true` (Terraform 1.10+)**
Aproveita conditional writes do S3 (`If-None-Match`) para lock nativo sem precisar manter uma tabela DynamoDB extra — mantendo documentada a diferença para ambientes `< 1.10` e cobrança de prova AWS SAA-C03.

**3. FinOps na rede e no compute desde o primeiro commit**
- **S3 Gateway Endpoint (`$0/hora`)** em vez de NAT Gateway ocioso (`~$32,85/mês`).
- Acesso administrativo somente via **AWS SSM Session Manager** (zero porta `22`/`3389`, sem key pair SSH).
- EC2 Amazon Linux 2023 resolvida via SSM Parameter Store, **IMDSv2 obrigatório** (`http_tokens = "required"`), volume raiz **EBS `gp3` criptografado** e `validation` travando `instance_type` em `t3.micro`/`t3.small` + `default_tags` (`AutoTeardown`).

**4. Policy-as-Code (`POL-001..POL-011`) + o bug que só o `terraform validate` real pegou**
Escrevi um scanner em Python zero-dependências cobrindo 11 guardrails (incluindo `POL-011`, que bloqueia `:pull_request` na role de `apply`) testado com 13 testes unitários e de mutação negativa. Mesmo com todas as 11 políticas passando no parser estático, na primeira rodada real do `terraform validate` em Docker o compilador HCL2 pegou um bug real no `user_data = <<-EOF`: variáveis Bash `${TOKEN}`, `${INSTANCE_ID}` e `${AZ}` estavam sem escape `$${...}`, então o Terraform tentou interpretá-las como referências de recursos. Corrigido na hora e validado com `Success! The configuration is valid.` nos 3 módulos raiz.

Transparência importante: validei tudo com `Terraform v1.10.5` em container e testes automatizados, sem provisionar recursos pagos na AWS (`$0`). A evidência completa da execução está versionada em `evidence/terraform-validation.txt`.

Para quem mantém pipelines de Terraform em produção: vocês já separam IAM Roles de `plan` (só `*.tflock`) e `apply` via OIDC no GitHub Actions? E já migraram o state lock para `use_lockfile = true`?

#AWS #Terraform #DevOps #DevSecOps #FinOps #GitHubActions #IaC #CloudEngineering
