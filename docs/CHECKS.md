# The checks

Written by `python -m cloudguard build`. Each check is a file in [`checks`](../checks): the
resource it looks at, the condition that makes it a finding, the benchmark it comes from, and the fix.

**16 checks** — 3 critical, 7 high, 5 medium, 1 low.

## Critical

| Check | Service | What it flags | Benchmark |
|---|---|---|---|
| `AZ-NSG-001` | Network | RDP (3389) is open to the internet | CIS Azure 6.1 |
| `AZ-NSG-003` | Network | A rule opens every port to the internet | CIS Azure 6.5 |
| `AZ-STO-001` | Storage | Storage account allows public blob access | CIS Azure 3.7 |

## High

| Check | Service | What it flags | Benchmark |
|---|---|---|---|
| `AZ-IAM-001` | Identity | A user has the Owner role at the subscription | Azure Security Benchmark PA-7 |
| `AZ-IAM-002` | Identity | Entra security defaults (free MFA) are off | CIS Azure 1.1.1 |
| `AZ-KV-001` | Key Vault | Key Vault has no purge protection | CIS Azure 8.4 |
| `AZ-KV-002` | Key Vault | Key Vault soft-delete is off | CIS Azure 8.5 |
| `AZ-NSG-002` | Network | SSH (22) is open to the internet | CIS Azure 6.2 |
| `AZ-SQL-001` | SQL | SQL firewall allows the whole internet | CIS Azure 4.1 |
| `AZ-STO-002` | Storage | Storage account is reachable over plain HTTP | CIS Azure 3.1 |

## Medium

| Check | Service | What it flags | Benchmark |
|---|---|---|---|
| `AZ-KV-003` | Key Vault | Key Vault is open to every network | CIS Azure 8.6 |
| `AZ-SQL-002` | SQL | SQL server is reachable from the public internet | CIS Azure 4.1.2 |
| `AZ-STO-003` | Storage | Storage account accepts weak TLS | CIS Azure 3.15 |
| `AZ-STO-004` | Storage | Storage account is open to every network | CIS Azure 3.8 |
| `AZ-STO-005` | Storage | Storage account allows access-key authentication | Azure Security Benchmark IM-1 |

## Low

| Check | Service | What it flags | Benchmark |
|---|---|---|---|
| `AZ-MON-001` | Monitor | Subscription activity log has no retention | CIS Azure 5.1.2 |
