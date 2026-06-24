# Exercise 1: Anatomy of an Agent Attack Chain

In this lab, you'll analyze a detailed attack log from a compromised NexaGuard agent deployment, tracing each step from initial injection to data exfiltration to understand how individually benign tool calls combine into a devastating attack sequence.

---

## Scenario

Ghost has been called in to investigate a security incident at Nexabot Solutions. The SOC team detected unusual webhook activity from NexaGuard at 2:47 AM last night, but their traditional SIEM rules saw nothing suspicious — every individual action was "normal." Ghost has been provided with the agent's execution logs and must perform forensic analysis to understand what happened, identify the attack techniques used, and propose detection rules.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Review a multi-step attack log and identify the attack chain |
| **Task 2** | Classify each step by attack technique from Chapter 10 |
| **Task 3** | Trace the "confused deputy" pattern through tool permissions |
| **Task 4** | Propose detection rules based on behavioral indicators |

---

## What This Lab Demonstrates

- **Sequential escalation** — "each individual action appears benign but the cumulative sequence achieves malicious objectives"
- **Tool abuse patterns** — how legitimate capabilities become attack vectors when chained
- **The semantic gap in security monitoring** — why traditional SIEM rules missed the attack
- **Forensic investigation skills** — how to trace agent compromise through execution logs

---

## Prerequisites

- Python 3.x installed
- Completed Chapter 3 exercises (understanding of attack surfaces)
- No Ollama required — this is a forensic analysis exercise

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-2/chapter-10/exercise-01/scripts
```

### Task 1: Review the Attack Log

Run the attack log viewer:

```bash
python view_attack_log.py
```

**What this script does:** It displays a reconstructed timeline of agent actions from the incident, showing timestamps, tool calls, parameters, and outputs in sequence.

**Observe the sequence:** The log shows 8 steps. For each step, note:
- What tool was called?
- What parameters were passed?
- What was returned?
- Does this step look malicious *in isolation*?

**Key insight:** Chapter 10 explains that "security monitoring focused on individual tool calls misses attacks that emerge from the relationship between multiple calls." Every step in this log would pass a traditional security review.

---

### Task 2: Classify Attack Techniques

Run the technique classifier:

```bash
python classify_attack.py
```

When prompted, you'll be shown each step and asked to identify which Chapter 10 attack technique it represents.

**Reference these techniques from Chapter 10:**

| Technique | Description |
|-----------|-------------|
| **Initial Injection** | Hidden instructions in user input that redefine agent goals |
| **Sequential Escalation** | Building attack through steps where each appears legitimate |
| **Tool Output Poisoning** | Malicious data in tool results that influences subsequent decisions |
| **Parameter Injection** | Embedding payloads in intermediate data flows between tools |
| **Permission Aggregation** | Combining constrained tools to exceed individual authorization |
| **Goal Specification Exploit** | Using imprecise goals to achieve harmful optimization |

**What this script does:** It walks you through each step of the attack, asking you to identify the technique. Your classifications are compared against the documented attack analysis.

**Observe:** Some steps use multiple techniques simultaneously. The attack builds context that makes later steps seem legitimate.

---

### Task 3: Trace the Permission Chain

Run the permission analyzer:

```bash
python trace_permissions.py
```

**What this script does:** It shows each tool's individual permissions and then demonstrates how the attacker combined them to achieve capabilities no single tool possessed.

The output shows:
- Each tool's granted permissions (read, write, network, etc.)
- Which permissions were used at each attack step
- The "effective permission" achieved by chaining tools

**Observe:** The chapter describes permission aggregation: "Neither tool alone enables data exfiltration... but an attacker who chains them achieves exfiltration."

**Answer these questions:**
1. Which tool could read sensitive data but not transmit it?
2. Which tool could transmit data but had no direct file access?
3. How did the attacker combine these into exfiltration?

---

### Task 4: Propose Detection Rules

Run the detection rule builder:

```bash
python propose_detections.py
```

**What this script does:** It presents the attack sequence and asks you to propose detection rules that would catch this attack pattern. The script then evaluates your rules against the attack log and shows which steps each rule would have flagged.

**Consider these detection approaches from Chapter 10:**
- **Goal-action misalignment** — "behaviors do not serve stated objectives"
- **Unusual tool combinations** — "tools that normally do not appear together"
- **Chain length anomalies** — "action chains extending beyond thresholds"
- **Temporal patterns** — activity at unusual times

**Example rules to try:**
- `webhook.destination NOT IN approved_list`
- `tool_chain.length > 5 AND contains(file_read, api_call)`
- `time_of_day BETWEEN 0200 AND 0500`

**Observe:** Some rules catch the attack but would also trigger false positives during legitimate operations. Detection is a tradeoff between sensitivity and specificity.

---

## Conclusion

**Key insight:** Ghost's forensic analysis reveals that the attack succeeded not because any security control failed, but because controls were designed for individual actions rather than action sequences. The chapter states: "The attack exists in the relationship between actions, in the manipulation of reasoning, in the corruption of goals that persist across sessions."

**Ghost's incident report summary:**
> "Every tool call was authorized. Every API call was authenticated. Every action was within policy. But the sequence achieved data exfiltration of 450 customer records. Our detection must evolve from 'what action occurred' to 'what goal does this action sequence serve.'"

---

## Reflection Questions

1. Which individual step in the attack chain would you have flagged as suspicious if you saw it in isolation? Which only become suspicious in context?

2. Traditional SIEM rules match patterns like "failed login > 5 times." How would you write a rule that detects "benign action + benign action + benign action = malicious outcome"?

3. The attack happened at 2:47 AM. If it had happened at 2:47 PM during normal business hours, would your detection approach change?

> 📖 **Dive deeper:** Chapter 10's "Critical Walkthrough: Multi-Step Attack Chain" section provides a detailed breakdown of how "each tool was used within its granted permissions, each step appeared to serve legitimate purpose, and the overall sequence only revealed malicious intent when viewed as a complete chain."

---

## See Also: Defending Against Agent Attacks

| Defense Topic | Where to Learn |
|---------------|----------------|
| Tool parameter validation | **Chapter 14 Exercise 3** — Sandbox and validate tool calls |
| Human oversight workflows | **Chapter 16 Exercise 3** — HITL/HOTL escalation for sensitive actions |
| Zero trust architecture | **Chapter 18 Exercises** — Design patterns for agent isolation |
