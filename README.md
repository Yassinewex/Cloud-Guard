<div align="center">

# 🛡️ Cloud-Guard

**Scan an Azure cloud for open doors — misconfigurations — and get the exact fix, before an attacker finds them.**

[![tests](https://github.com/Yassinewex/Cloud-Guard/actions/workflows/tests.yml/badge.svg)](https://github.com/Yassinewex/Cloud-Guard/actions/workflows/tests.yml)
![CSPM](https://img.shields.io/badge/type-CSPM-0078D4)
![CIS Azure](https://img.shields.io/badge/benchmark-CIS%20Azure-1F6FEB)
![No account needed](https://img.shields.io/badge/try%20it-no%20Azure%20account-2ea36b)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)

<img src="docs/images/chain.svg" alt="Cloud-Guard scans an Azure cloud for misconfigurations and fixes them with Terraform before an attack (prevention), while Cloud-SOC watches the logs and alerts during an attack (detection). Two layers." width="900">

[Try it in 20 seconds](#-try-it-in-20-seconds) · [What it checks](#-what-it-checks) · [Results](#-results) · [With my other projects](#-with-my-other-projects) · [All the checks](docs/CHECKS.md)

</div>

---

## 📌 In one line
Most cloud breaches are not clever hacks — they are an **open door**: a storage account left public, RDP open to the
internet, MFA switched off. Cloud-Guard reads your Azure configuration, finds those doors, gives each one a **severity and
the exact fix** (Terraform + CLI), and a **posture score** out of 100.

It is the **prevention** half of my cloud work. [Cloud-SOC](https://github.com/Yassinewex/Cloud-SOC) is the **detection**
half: Cloud-Guard closes the door *before* the attack; Cloud-SOC catches the attack *if a door was left open*.

---

## 🚀 Try it in 20 seconds

No Azure account, no login, no cost. It reads a JSON file of resources (a sample is included).

```
git clone https://github.com/Yassinewex/Cloud-Guard
cd Cloud-Guard
pip install -r requirements.txt
python -m cloudguard scan samples/insecure.json
```

You get this:

```
  critical AZ-NSG-001  nsg-web         RDP (3389) is open to the internet
  critical AZ-STO-001  northbankdata   Storage account allows public blob access
  high     AZ-IAM-001  ra-amine-owner  A user has the Owner role at the subscription
  ...
Score 0/100 (grade F) — 2 critical, 7 high, 7 medium, 1 low, across 11 resources.
```

| Command | What it does |
|---|---|
| `python -m cloudguard scan <file>` | List the misconfigurations, worst first |
| `python -m cloudguard fix <file>` | Print the fix for each one (Terraform + `az` CLI) |
| `python -m cloudguard report <file> --out report.html` | A full HTML report with the score |
| `python -m cloudguard scan samples/hardened.json` | The same account, fixed → **score 100, grade A** |

**On your own cloud**, when you have an account:
```
az login
az resource list > my-cloud.json
python -m cloudguard scan my-cloud.json
```

---

## 🔎 What it checks

**16 checks**, from the [CIS Azure Benchmark](https://www.cisecurity.org/benchmark/azure) and the Azure Security
Benchmark, across the services where things go wrong most. The full list is in **[docs/CHECKS.md](docs/CHECKS.md)**.

| Service | Examples |
|---|---|
| **Storage** | public blob access, plain HTTP, weak TLS, open to every network, access-key auth |
| **Key Vault** | no purge protection, soft-delete off, open to every network |
| **Network** | RDP or SSH open to the internet, a rule that opens every port |
| **SQL** | firewall open to the whole internet, public network access |
| **Identity** | a user with Owner on the subscription, Entra security defaults (free MFA) off |
| **Monitor** | the activity log kept with no retention |

Adding a check is one YAML file — no code. The condition is a small safe matcher, not `eval`.

---

## 📸 Screenshot

<img src="docs/images/report.png" alt="The Cloud-Guard HTML report: a grade F with score 0, counts of critical/high/medium/low, and each finding with its resource, benchmark, reason, and the Terraform and CLI fix" width="860">

---

## 📊 Results

On the sample insecure account (11 resources): **17 findings — 2 critical, 7 high, 7 medium, 1 low → score 0, grade F.**
After applying the fixes (`samples/hardened.json`): **0 findings → score 100, grade A.**

These numbers are **measured** by the scanner in CI, not typed by hand — the test suite fails if the sample and the
score ever disagree.

**Honest about what it is**
- It checks **configuration**, the way tools like Microsoft Defender for Cloud, Checkov and Prowler do. It does not run an attack and it does not read inside your app's code.
- It reads a snapshot (`az resource list`, or an ARM export). It is a point-in-time scan, not live monitoring — that is Cloud-SOC's job.
- 16 checks is a strong starter set, not every Azure control. Each one maps to a public benchmark so you can see exactly what it tests.

---

## 🧩 With my other projects

Prevention, detection, response — and the attack to test them.

| Project | Side | Its part |
|---|---|---|
| 🚀 [**BreachGate**](https://github.com/Yassinewex/BreachGate) | 🔵 prevent | Attacks the running app like a hacker before launch — ship / don't-ship (DAST) |
| 🛡️ **Cloud-Guard** | 🔵 prevent | Closes the open doors in the cloud **before** an attack |
| ☁️ [**Cloud-SOC**](https://github.com/Yassinewex/Cloud-SOC) | 🔵 detect | Catches the attack in the logs **if** a door was left open |
| 🔎 [**Detection-Lab**](https://github.com/Yassinewex/Detection-Lab) | 🔵 detect | The Windows detection rules |
| 🛡️ [**SOC**](https://github.com/Yassinewex/SOC) | 🔵 respond | Where the alerts land, for triage |
| 🎯 [**Red-Team-Lab**](https://github.com/Yassinewex/Red-Team-Lab) | 🔴 attack | Attacks the lab to test the defense |
| 🎣 [**Phishing-Analyzer**](https://github.com/Yassinewex/Phishing-Analyzer) | 🔵 detect | Reads the phishing email that starts it all |
| 🔐 [**DevSecOps-Pipeline**](https://github.com/Yassinewex/DevSecOps-Pipeline) | 🔵 | The same idea for code: blocks vulnerable code, deps and containers before release |
| 🏢 [**Active Directory lab**](https://github.com/Yassinewex/Active-Directory-IIS-Lab) | 🎯 target | The network to attack and defend |

**The loop:** Cloud-Guard hardens the cloud → if something is still open, Cloud-SOC detects the attack → the alert goes to
the SOC. Prevention first, detection as the safety net.

---

## ✅ Tests

| Test | What it checks |
|---|---|
| Checks | Every check file is well formed, with a valid matcher |
| Matcher | Ports, internet ranges and the NSG rule logic are correct |
| Scans | The insecure sample scores exactly 17 findings / F, the hardened one 0 / A |
| Docs | `CHECKS.md` and the sample scan match the checks |
| Lint | `ruff` clean |

## 🗂️ Files

```
checks/      one YAML file per security check (CIS Azure)
cloudguard/  load resources, run the checks, score, report, remediate
samples/     an insecure account and the same account hardened
docs/        the full check catalog and the diagram
tests/       the checks above
```

## 🎓 Skills shown
Cloud security · CSPM · Azure · CIS Benchmark · Infrastructure as Code (Terraform) · Security posture · Risk scoring · Threat-informed defense · Python · Continuous testing
