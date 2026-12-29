# Validation

Every scenario has the same three steps: run the attack, decide as the analyst, check the response. The check looks at the real state of the victim, not at what the workflow reports.

`lab` is the shortcut defined in the [README](../README.md#installation). Times in the traces are in UTC. The screenshots show local time (UTC+1).

## Results

| Scenario | Case | Checks | Verified on |
|---|---|---|---|
| 1 - SSH compromise | 2 | 3 of 3 PASS | 28 December 2026 |
| 2 - Malicious file | 5 | 4 of 4 PASS | 28 December 2026 |
| 3 - Web shell | 19 | 6 of 6 PASS | 29 December 2026 |

## The platform

```powershell
lab smoke wazuh
lab smoke thehive
lab smoke n8n
```

| Expected | Trace |
|---|---|
| The agent of `victim-web01` is active | [screenshot](../evidence/screenshots/01-wazuh-agent.png) |
| An attack on the victim raises an alert, and the victim has no Internet access | [screenshot](../evidence/screenshots/02-wazuh-alert.png) |
| Both analyzers answer: OTX 50 pulses, VirusTotal 66 of 74 engines | [screenshot](../evidence/screenshots/03-cortex-thehive-test.png) |

## Scenario 1: SSH compromise

1. `lab scenario 1`
2. In TheHive, open the new case and its approval task. Open the decision form, choose **Approve containment** and give your name and a reason.
3. `lab scenario 1 --verify`

| Step | Expected | Trace |
|---|---|---|
| Detection | Rules 100100, then 100101 | [100100](../evidence/scenario-1/alerts-100100.json), [100101](../evidence/scenario-1/alerts-100101.json), [screenshot](../evidence/screenshots/s1-1-attack.png) |
| Decision | The form waits for the analyst | [form](../evidence/screenshots/s1-3-approval.png), [submitted](../evidence/screenshots/s1-3b-form-submitted.png) |
| Response | The firewall drops 172.28.30.66, the account is locked | [firewall](../evidence/scenario-1/iptables-after.txt), [account](../evidence/scenario-1/account-after.txt), [log](../evidence/scenario-1/active-responses.log) |
| Check | 3 PASS | [screenshot](../evidence/screenshots/s1-5-verify.png) |

## Scenario 2: malicious file

1. `lab scenario 2`
2. Same decision form as above, with **Approve quarantine**.
3. `lab scenario 2 --verify`

| Step | Expected | Trace |
|---|---|---|
| Detection | Rules 100102 and 100103 | [100102](../evidence/scenario-2/alerts-100102.json), [100103](../evidence/scenario-2/alerts-100103.json), [screenshot](../evidence/screenshots/s2-1-attack.png) |
| Enrichment and decision | The form says the file is malicious | [workflow](../evidence/screenshots/s2-2-n8n-run.png), [form](../evidence/screenshots/s2-3-approval.png) |
| Response | The file is in quarantine without any permission, the cron job is gone | [quarantine](../evidence/scenario-2/quarantine.txt), [log](../evidence/scenario-2/active-responses.log) |
| Check | 4 PASS | [screenshot](../evidence/screenshots/s2-5-verify.png) |

The saved 100102 alert and the attack and form screenshots come from repetitions of the attack a few minutes before the final run. The script then recorded the latest alert of a rule even when it belonged to the previous repetition. It now accepts only alerts raised after the scenario starts.

## Scenario 3: web shell and AI triage

1. `lab scenario 3` runs the attack, waits for the AI and prints the case.
2. Open the case in TheHive and compare the AI analysis with the decoded command.
3. In the **Tasks** tab, open the menu of the approval task: **Start**, then **Close**.
4. `lab scenario 3 --verify`

| Step | Expected | Trace |
|---|---|---|
| Detection | Rules 100104 and 100106 | [100104](../evidence/scenario-3/alerts-100104.json), [100106](../evidence/scenario-3/alerts-100106.json), [screenshot](../evidence/screenshots/s3-1-attack.png) |
| AI triage | A case with the decoded command and the AI analysis | [case](../evidence/scenario-3/ai-case.json), [screenshot](../evidence/screenshots/s3-2-case.png) |
| Decision | The task waits, then the analyst closes it | [waiting](../evidence/screenshots/s3-3-approval.png), [closing](../evidence/screenshots/s3-3b-approval-close.png) |
| Response | The file is in quarantine without any permission | [quarantine](../evidence/scenario-3/quarantine.txt), [log](../evidence/scenario-3/active-responses.log) |
| Tracking | The workflow closes the case as a true positive | [case](../evidence/scenario-3/final-case.json), [screenshot](../evidence/screenshots/s3-4-case-closed.png), [run](../evidence/screenshots/s3-6-tracecat-run.png) |
| Check | 6 PASS | [screenshot](../evidence/screenshots/s3-5-verify.png) |

Timeline of the verified run, in UTC:

| Time | Event |
|---|---|
| 15:11:49 | Web shell detected (100104) |
| 15:11:50 | Encoded command detected (100106) |
| 15:13:19 | Case 19 created with the AI analysis |
| 15:34 | The analyst closes the approval task |
| 15:34:38 | The web shell is in quarantine |
| 15:34:39 | The case is closed as a true positive |

## Rejecting a proposal

Repeat a scenario and choose **Reject** in the form (scenarios 1 and 2), or close the case instead of the task (scenario 3). The file or account must stay unchanged, and the case must say that the proposal was rejected. For workflow 3 both paths were tested on the workflow engine with simulated services. No trace of a rejection was recorded in the lab.

## Running a scenario again

The response to scenario 1 blocks the attacker and locks the account. A new victim container restores both:

```powershell
lab compose up -d --force-recreate victim
```
