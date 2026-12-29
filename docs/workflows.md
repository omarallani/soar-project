# Workflows

Each diagram exists as BPMN 2.0 (`.bpmn`, opens in [bpmn.io](https://demo.bpmn.io) or Camunda Modeler), SVG and PNG. Lanes show which tool performs a step. The diagrams group some technical steps, so a screenshot of the real workflow follows each one. The exported workflows are the complete reference.

## Workflow patterns

The two conventional workflows use six patterns of the [Workflow Patterns initiative](http://www.workflowpatterns.com/patterns/control/). WF3 adds a seventh.

| Pattern | Where | Why |
|---|---|---|
| Sequence (WCP-1) | All workflows | A case must exist before anything can be attached to it |
| Parallel Split (WCP-2) | WF1, WF2: OTX and VirusTotal | The two lookups are independent, so running them together saves time |
| Synchronization (WCP-3) | WF1, WF2: before the verdict | The verdict must take both answers into account |
| Exclusive Choice (WCP-4) | WF1: did the login succeed? WF2: file or cron job? All: approved? | Each alert type and each decision needs exactly one path |
| Simple Merge (WCP-5) | WF1, WF2: before the outcome is written | Whatever the decision, the case is documented by the same steps |
| Deferred Choice (WCP-16) | WF1, WF2: form or 30 minutes | The analyst or the clock decides, whichever comes first. The workflow cannot know in advance |
| Structured Loop (WCP-21) | WF3: reading the approval task | TheHive holds the decision, so Tracecat reads it every 10 seconds |

## WF1 - SSH compromise

![WF1](bpmn/wf1-ssh-compromise.png)

[BPMN](bpmn/wf1-ssh-compromise.bpmn) | [n8n export](../stacks/n8n/workflows/wf1-ssh-compromise.json)

Guessing alone (rule 100100) is only recorded as a TheHive alert. A successful login after the guessing (rule 100101) opens a case, checks the source address and proposes to block it and lock the account.

The workflow in n8n:

![WF1 in n8n](../evidence/screenshots/04-workflow-1.png)

## WF2 - Malicious file and persistence

![WF2](bpmn/wf2-malicious-file.png)

[BPMN](bpmn/wf2-malicious-file.bpmn) | [n8n export](../stacks/n8n/workflows/wf2-malicious-file.json)

The hash of a new file (rule 100102) is checked with both services. The cron job (rule 100103) is recorded as a related alert, and the same quarantine command removes it.

The workflow in n8n:

![WF2 in n8n](../evidence/screenshots/06-workflow-2.png)

## WF3 - AI triage of a web shell

![WF3](bpmn/wf3-webshell-ai.png)

[BPMN](bpmn/wf3-webshell-ai.bpmn) | [Tracecat export](../stacks/tracecat/workflows/wf3-webshell-ai.yml)

The workflow in Tracecat:

![WF3 in Tracecat](../evidence/screenshots/05-workflow-3.png)

### What the AI adds

The Wazuh rule only knows that a command was sent to a web shell. The reputation services do not help: a command has no hash or reputation. The model reads the decoded command, says in plain words what it does, rates it and recommends an action, so the analyst starts from an explanation instead of a base64 string.

Three design choices:

- **The model runs locally.** Logs from an incident never leave the laptop.
- **The base64 is decoded by code, not by the model.** A small model can invent a wrong decoding, and the analyst needs the exact command.
- **The answer follows a fixed JSON structure.** The model is told to treat the log as untrusted text. Its answer is only displayed in the case: no step of the workflow acts on it.

### Human oversight

The AI cannot start a containment. The quarantine runs only when an analyst completes the approval task in TheHive **and** the case is still open. Cancelling the task or closing the case rejects the proposal. Without an answer the run times out and nothing changes. The workflow writes the approver's name in the case.

This matters in practice. In the verified run (case 19) the model wrote that the command "downloads and executes a remote implant script". The decoded command only downloads it: `curl -s` prints the file, and nothing runs it. The verdict (malicious, critical) was right and the detail was wrong, which is why a person decides.
