# ADR 002 — FinOps de Rede em Laboratórios: S3 Gateway Endpoint + SSM vs. NAT Gateway

- **Status:** Aceita
- **Data:** 2026-12-27
- **Escopo:** `infra/modules/vpc-cost-aware/`, `infra/modules/compute-ssm/` e `infra/envs/staging/`

## Contexto

Um erro clássico ao construir laboratórios AWS/Terraform é replicar cegamente topologias corporativas com NAT Gateway em duas zonas de disponibilidade (ou Interface VPC Endpoints para Systems Manager) em ambientes de estudo e staging de curta duração. Esses componentes cobram **por hora provisionada, mesmo com zero tráfego**, causando surpresas recorrentes na fatura mensal.

Ao mesmo tempo, abrir a porta TCP `22` (SSH) para `0.0.0.0/0` apenas para evitar custos de rede é inaceitável sob a ótica de segurança.

## Análise Comparativa de Custos (`us-east-1`, referência pública AWS)

| Arquitetura de Rede | Custo Base Ocioso (730h/mês) | Custo de 2h de Lab Ativo | Segurança / Observações |
| :--- | :---: | :---: | :--- |
| **1x NAT Gateway (Single-AZ)** | `~$32,85/mês` (`$0,045/h`) + `$0,045/GB` | `~$0,09` (mas esqueça ligado 1 mês = `$32,85`) | Alto risco de fatura surpresa em labs pessoais |
| **2x NAT Gateways (Multi-AZ HA)** | `~$65,70/mês` (`2 × $0,045/h`) + `$0,045/GB` | `~$0,18` | Adequado para produção crítica, inviável para lab |
| **3x Interface Endpoints SSM (`ssm`, `ssmmessages`, `ec2messages`) em 2 AZs** | `~$43,80/mês` (`6 × $0,01/h`) + `$0,01/GB` | `~$0,12` | Sem internet pública, porém caro para staging/lab |
| **Adotada: S3 Gateway Endpoint (`$0/h`) + Subnet Pública sem SSH + SSM (TCP 443 out) + `gp3` + `t3.micro`** | **S3 Endpoint: `$0,00`** · IPv4 público (desde fev/2024): `~$3,65/mês` (`$0,005/h`) enquanto EC2 existe | **`~$0,03`** (EC2 `t3.micro` + IPv4 + 10 GiB `gp3`) | Zero porta `22`/`3389` aberta; tráfego S3/repos AL2023 privado via Gateway Endpoint |

> **Nuance importante de faturamento AWS (fev/2024+):** a AWS passou a cobrar `$0,005/hora` por endereço IPv4 público (mesmo em uso). Ainda assim, o custo é **9x menor** que um único NAT Gateway e zera completamente assim que `terraform destroy` remove a instância.

## Decisão

1. **Provisionar `aws_vpc_endpoint` do tipo `Gateway` para o Amazon S3 (`$0,00/hora` e `$0,00/GB`):** anexado às tabelas de rotas pública e privada, garantindo que transferências S3 e pacotes de repositórios hospedados no S3 trafeguem pela rede privada da AWS sem custos de processamento de NAT.
2. **Manter a topologia Multi-AZ pronta (2 subnets públicas + 2 subnets privadas isoladas)** sem instanciar NAT Gateway neste estágio.
3. **Administração 100% via AWS Systems Manager Session Manager:** a instância EC2 de laboratório recebe apenas saída TCP `443` (HTTPS) e nenhuma regra de entrada nas portas `22` ou `3389`, sem `key_name` SSH configurado.
4. **Travas FinOps adicionais no código:**
   - `volume_type = "gp3"` (`$0,08/GB-mês` com 3.000 IOPS baseline) em vez de `gp2` legado (`$0,10/GB-mês` com créditos de burst presos ao tamanho do disco).
   - `validation` em `variable "instance_type"` restrita a `["t3.micro", "t3.small"]` e `root_volume_size_gb` limitado a `8..30 GiB`.
   - `default_tags` obrigatórias no provider AWS (`Project`, `Environment`, `ManagedBy`, `AutoTeardown`), fiscalizadas pela regra `POL-008`.

## Quando Mudar Esta Decisão (Cenário de Produção)

Em cargas de trabalho produtivas com requisitos de compliance (ex.: PCI-DSS, dados sensíveis ou políticas de zero IP público em instâncias de aplicação), a instância deve migrar para as **subnets privadas já modeladas neste módulo (`module.vpc.private_subnet_ids`)**, combinada a:
- **NAT Gateway Multi-AZ** (se precisar acessar APIs externas arbitrárias na internet), ou
- **Interface VPC Endpoints para SSM** (`ssm`, `ssmmessages`, `ec2messages`) + `S3 Gateway Endpoint` (para isolamento total sem rota de internet).

## Consequências

- **Positivas:** elimina a principal armadilha financeira de laboratórios AWS (`$32,85+/mês` de NAT ocioso) sem abrir mão de zero-SSH, IMDSv2, criptografia EBS e multi-AZ estrutural.
- **Trade-offs:** a instância de staging depende de IPv4 público efêmero para alcançar o plano de controle do SSM pela internet (sempre via TLS/443 autenticado por IAM), o que exige manter rigor absoluto nas regras de Security Group (`POL-003`) e executar `terraform destroy` ao encerrar testes.
