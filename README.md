# SOAR mini-project

An integrated Security Orchestration, Automation and Response platform, built only with Docker Compose and tested against three attacks in an isolated lab. Each attack is detected, enriched, tracked in a case and contained **only after a human approves**.

University course of Dr. Salah Gontara, 2026-2027. Author: Omar Allani.

![Architecture](docs/architecture.png)

## What it contains

| Requirement | Implementation |
|---|---|
| EDR | Wazuh agent 4.14.9 on the victim: log collection, file integrity monitoring, active response |
| SIEM | Wazuh manager, indexer and dashboard 4.14.9, with [custom rules](stacks/wazuh/config/rules/soar_rules.xml) |
| Conventional SOAR | n8n 2.49.9, two workflows, six workflow patterns |
| AI-augmented SOAR | Tracecat 0.34.3 with a local model (Ollama, qwen3:4b), one workflow |
| Enrichment | Cortex 4.2.0 with the AlienVault OTX and VirusTotal analyzers |
| Incident management | TheHive 6.0.0 |

## The three scenarios

| # | Attack | ATT&CK | Workflow | Response after approval |
|---|---|---|---|---|
| 1 | SSH password guessing, then a login with the guessed password | T1110.001, T1078 | [WF1](docs/workflows.md#wf1---ssh-compromise) (n8n) | Block the source IP, lock the account |
| 2 | Malicious file, with a cron job for persistence | T1105, T1053.003 | [WF2](docs/workflows.md#wf2---malicious-file-and-persistence) (n8n) | Quarantine the file, remove the cron job |
| 3 | Web shell called with a base64-encoded command | T1505.003, T1059.004, T1027 | [WF3](docs/workflows.md#wf3---ai-triage-of-a-web-shell) (Tracecat) | Quarantine the web shell |

## Documentation

- [Workflows, BPMN diagrams and patterns](docs/workflows.md)
- [MITRE ATT&CK mapping](docs/mitre-attack.md)
- [Validation procedures and execution traces](docs/validation.md)

## Requirements

- Windows 10 or 11, a CPU with 8 or more threads, 14 GB of RAM for the VM plus what Windows and Ollama need, and up to 100 GB of free disk
- [VirtualBox](https://www.virtualbox.org/) 7 or later
- [Ollama](https://ollama.com/) on Windows, for workflow 3 only
- Free API keys for [AlienVault OTX](https://otx.alienvault.com) and [VirusTotal](https://www.virustotal.com)

On a Linux host with Docker, skip steps 2 and 3 and run `./lab.sh <command>` instead of `lab.ps1 <command>`. Workflow 3 then needs the address of your Ollama server in place of `10.0.2.2`.

## Installation

Run the commands in PowerShell from the project folder. `lab.ps1` copies the project into the VM and runs `lab.sh` there. To shorten the commands, define this first:

```powershell
function lab { powershell -ExecutionPolicy Bypass -File .\scripts\lab.ps1 @args }
```

**1. API keys.** Copy `.env.example` to `.env` and fill in the two keys. Git ignores `.env`. Every other password is generated on the VM.

**2. Virtual machine.** This downloads Ubuntu Server 24.04, checks it and creates the VM:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\01-create-vm.ps1
```

Start the VM `soar-lab` and install Ubuntu with the user name **soar** and the **OpenSSH server** option.

**3. Docker** (asks for the VM password):

```powershell
lab install
```

**4. The platform.** The first start of each stack downloads several GB.

```powershell
lab up wazuh
lab up endpoints
lab up thehive
lab up n8n
lab passwords
```

**5. Checks.** Each command prints PASS lines:

```powershell
lab smoke wazuh
lab smoke thehive
lab smoke n8n
```

**6. Scenarios 1 and 2.** Follow [docs/validation.md](docs/validation.md).

**7. Workflow 3.** On Windows, run `ollama pull qwen3:4b`, then:

```powershell
lab up tracecat
lab check-ollama
```

1. Open http://localhost:8080 and create your account.
2. **Workflows > Create new > Import**: choose `stacks/tracecat/workflows/wf3-webshell-ai.yml`.
3. Save its two secrets and test them: `lab tracecat-secrets`
4. Open the workflow and click **Save**. Click **Trigger**, turn the webhook on and copy its URL.
5. Connect Wazuh to it: `lab wire-tracecat <url>`

Tracecat replaces n8n and the Wazuh dashboard while it runs, to stay within 14 GB. To go back to scenarios 1 and 2:

```powershell
lab compose stop tc-api tc-worker tc-executor tc-ui tc-temporal
lab up wazuh
lab up n8n
```

## Web interfaces

All of them listen on the laptop only (127.0.0.1). `lab passwords` shows the logins.

| Service | Address |
|---|---|
| Wazuh | https://localhost:8443 |
| n8n | http://localhost:5678 |
| TheHive | http://localhost:9000/thehive |
| Cortex | http://localhost:9001/cortex |
| Tracecat | http://localhost:8080 |

## Project structure

```
compose.yml          project name and the three networks
lab.sh               every lab command (runs in the VM)
lab/                 victim and attacker containers
stacks/wazuh/        EDR and SIEM: rules, integrations, active response
stacks/thehive/      TheHive and Cortex
stacks/n8n/          workflows 1 and 2
stacks/tracecat/     workflow 3
scenarios/           attack and verification scripts
tests/               checks of each stack
docs/                diagrams, workflows, MITRE ATT&CK, validation
evidence/            execution traces and screenshots
scripts/             Windows scripts: VM, remote commands, secret check
```

## Security

- The victim and the attacker have no Internet access and publish no port. The only network with Internet access holds the security tools.
- No secret is stored in this repository. `scripts/check-secrets.ps1` checks the files and the whole Git history.
- The weak SSH account of the victim (`webadmin`) is deliberate and exists only in the lab.
- The malicious file is the harmless EICAR test file, and nothing on the victim can execute the PHP web shell.
- The quarantine script only accepts files in a short list of directories.

## Known limits

- This is a single-node lab, not a production deployment. The workflows accept the self-signed certificate of the Wazuh API.
- TheHive runs on its trial licence, which expires after some days.
- In scenario 3 the request to the web shell is simulated by writing its log line. No web server runs on the victim.
- The attacker has a private address, so the reputation services know little about it. Scenario 2 shows a real reputation result.
