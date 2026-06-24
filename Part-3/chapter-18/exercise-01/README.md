# Exercise 1: Zero Trust Architecture Design Workshop

Design a Zero Trust security architecture for an autonomous agent before writing any code. This exercise develops the proactive security thinking that prevents vulnerabilities rather than patching them later.

---

## Scenario

Nexabot Solutions is designing **NexaBot Enterprise Ops** — an autonomous agent that will help IT teams manage cloud infrastructure. The agent needs to:

- Read monitoring dashboards and logs from Datadog, CloudWatch, and internal systems
- Query internal knowledge bases for runbooks and troubleshooting procedures
- Execute approved remediation scripts (restart services, scale resources, clear caches)
- Send alerts via Slack and email to on-call engineers
- Access cloud provider APIs (AWS/Azure) with read/write permissions for certain resources

Before any code is written, Ghost has been asked to design the security architecture. The CISO's directive: *"I want to see trust boundaries, capability scopes, and what happens when — not if — this agent gets compromised."*

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Map the agent to the six-layer security stack and identify verification boundaries |
| **Task 2** | Apply Meta's "Rule of Two" framework to classify the agent's risk profile |
| **Task 3** | Design capability-based access policies with time/resource/count scoping |
| **Task 4** | Document trust boundaries and policy enforcement points |

---

## What This Lab Demonstrates

- **Proactive security architecture** — Chapter 18 notes "You cannot simply remove dangerous capabilities because doing so eliminates the agent's utility." Security must be designed in from the start.
- **Rule of Two application** — Understanding the fundamental tradeoff between capability and security in agent systems
- **Capability scoping patterns** — Time-based, resource-based, count-based, and conditional scoping to limit blast radius
- **Defense in depth** — "No single principle provides complete security. The power comes from layering these principles."

---

## Prerequisites

- Read Chapter 18 sections on:
  - The Agent Security Stack with Zero Trust Boundaries
  - Five Zero Trust Principles
  - Capability-Based Access
- Understanding of Chapter 10 attack techniques (for context on what we're defending against)
- No code execution required — this is a paper-based design exercise

---

## Step-by-Step Instructions

### Task 1: Map the Agent to the Six-Layer Security Stack

Review the agent requirements in `materials/sample_requirements.md`, then complete the **Security Stack Mapping** section of `materials/security_architecture_template.md`.

For each layer, identify:
- What components exist at this layer for NexaBot Enterprise Ops?
- What verification should occur at this boundary?
- Which Zero Trust principle applies most strongly?

**The Six Layers:**

| Layer | What It Covers | Verification Focus |
|-------|----------------|-------------------|
| **Layer 1: Infrastructure** | Containers, compute, network | Container identity, resource limits |
| **Layer 2: Foundation Model & Memory** | Model loading, vector stores, conversation history | Model integrity, memory isolation |
| **Layer 3: Agent Runtime** | Goal processing, planning, orchestration | Goal validation, plan safety |
| **Layer 4: Tools & MCP** | Tool execution, capability tokens | Capability verification, tool authorization |
| **Layer 5: Agent-to-Agent** | Inter-agent communication (if applicable) | Message authentication, content filtering |
| **Layer 6: User Interaction** | Input processing, output filtering | Input validation, output compliance |

**Observe:** NexaBot Enterprise Ops primarily interacts with Layer 4 (many tools) and Layer 6 (IT staff inputs). Layer 5 may not apply unless it coordinates with other agents.

---

### Task 2: Apply Meta's "Rule of Two" Framework

The Rule of Two states that agents should satisfy **no more than two** of these three properties:

| Property | Description | Does NexaBot Enterprise Ops Have This? |
|----------|-------------|---------------------------------------|
| **[A] Process Untrusted Inputs** | Agent processes externally-authored data that may contain prompt injection | |
| **[B] Access Sensitive Systems/Data** | Agent has access to private data, production systems, secrets | |
| **[C] Change State or Communicate Externally** | Agent can write data, modify systems, or send information outside | |

Complete the **Rule of Two Analysis** section in the template:

1. Identify which properties the agent currently has (likely all three!)
2. Determine which property to constrain to satisfy the Rule of Two
3. Document the tradeoffs of each constraint option

**Key insight from Meta's research:**

> "If an agent requires all three without starting a new session, then the agent should not be permitted to operate autonomously and at a minimum requires supervision — via human-in-the-loop approval or another reliable means of validation."

**Consider these constraint options for NexaBot Enterprise Ops:**

- **Remove [A]**: Only process trusted inputs (e.g., only accept goals from authenticated IT admins, not from log content)
- **Remove [B]**: Operate in a sandbox without real production access
- **Remove [C]**: Require human approval before any state changes or external communication

---

### Task 3: Design Capability-Based Access Policies

For each tool the agent needs, design a capability token specification using the scoping patterns discussed in Chapter 18.

Complete the **Capability Policies** section in the template.

**Scoping Patterns:**

| Pattern | Example | When to Use |
|---------|---------|-------------|
| **Time-based** | "Valid for 60 minutes" | All capabilities should expire |
| **Resource-based** | "Only staging-* EC2 instances" | Limit blast radius to specific resources |
| **Count-based** | "Maximum 5 script executions per token" | Prevent bulk operations |
| **Conditional** | "Requires human approval if resource is production-*" | High-risk operations |

**Example Capability Design:**

```
Tool: execute_remediation_script
Capability Token Specification:
- Time scope: 30 minutes
- Resource scope: Scripts in /approved-remediation/ only
- Count scope: Maximum 3 executions per token
- Conditional: If target contains "prod-", require Slack approval from on-call
```

**Design capabilities for these tools:**
1. `read_monitoring_dashboard`
2. `query_knowledge_base`
3. `execute_remediation_script`
4. `send_slack_alert`
5. `cloud_api_write`

---

### Task 4: Document Trust Boundaries and Enforcement Points

Complete the **Trust Boundaries Diagram** section by identifying where trust transitions occur and what enforcement happens at each boundary.

**Trust Boundary Checklist:**

- [ ] User input → Agent (Input validation, injection detection)
- [ ] Agent goal → Plan generation (Goal legitimacy checking)
- [ ] Plan → Tool selection (Capability token verification)
- [ ] Tool selection → Tool execution (Parameter validation, sandbox enforcement)
- [ ] Tool output → Agent reasoning (Output sanitization)
- [ ] Agent response → User (Output filtering, sensitive data redaction)

For each boundary, document:
- What could go wrong if this boundary is crossed maliciously?
- What control enforces security at this boundary?
- What logging/monitoring should occur?

---

## Deliverable

Complete the `materials/security_architecture_template.md` file with:

1. **Security Stack Mapping** — Components at each of the six layers
2. **Rule of Two Analysis** — Which properties to constrain and why
3. **Capability Policies** — Token specifications for each tool
4. **Trust Boundaries** — Diagram and enforcement points

---

## Reflection Questions

1. If you had to pick only ONE capability constraint to implement immediately, which would have the biggest security impact? Why?

2. The chapter notes that "agents with minimal autonomy that require human approval for every action provide little value beyond automating simple tasks." How does your architecture balance security with utility?

3. Which of the five Zero Trust principles (never trust/always verify, assume breach, least privilege, explicit verification, micro-segmentation) was most difficult to apply to this agent? Why?

> 📖 **Dive deeper:** Chapter 18's discussion of capability-based access control explains that "Rather than granting an agent permanent database access, the system issues time-limited tokens that allow reading specific tables for the next hour." Review the section on dynamic capability adjustment to understand how trust scores can automatically tighten or loosen these constraints.

---

## Ghost's Architecture Philosophy

> "Security architecture isn't about saying 'no' to capabilities. It's about saying 'yes, but only this much, only for this long, only to these resources, and only if these conditions are met.' That's what Zero Trust means for agents."
