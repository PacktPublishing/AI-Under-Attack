# Exercise 3: Multi-Agent Attack Simulation

In this lab, you'll observe how attacks propagate through multi-agent systems when trust relationships between agents become attack vectors. You'll trace agent-to-agent injection and analyze how compromising one coordinator agent cascades to compromise multiple worker agents.

---

## Scenario

Nexabot Solutions has deployed a multi-agent architecture for their customer service platform. A **Coordinator Agent** routes requests to specialized **Worker Agents** for billing, technical support, and account management. Ghost has been asked to evaluate the security of agent-to-agent communications after concerning behavior was detected in the production system.

Ghost's mission: Analyze logs from an incident where a single compromised message cascaded through the entire agent network.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Understand the multi-agent architecture and trust relationships |
| **Task 2** | Trace an agent-to-agent injection attack through the coordinator |
| **Task 3** | Analyze how trust elevation enabled attack propagation |
| **Task 4** | Design isolation controls to prevent cascade failures |

---

## What This Lab Demonstrates

- **Agent-to-agent prompt injection** — "exploits the elevated trust that agents grant to peer messages"
- **Coalition attacks** — "no individual agent acts obviously maliciously but their collective action achieves attack objectives"
- **Information asymmetry exploitation** — "attackers exploit the gaps between what different agents know"
- **Isolation failures** — "shared infrastructure enable attacks to propagate beyond their initial target"

---

## Prerequisites

- Completed Exercise 1 and 2
- Python 3.x installed
- No Ollama required — this is a simulation and analysis exercise

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-2/chapter-10/exercise-03/scripts
```

### Task 1: Understand the Multi-Agent Architecture

Run the architecture viewer:

```bash
python view_architecture.py
```

**What this script does:** It displays the NexaGuard multi-agent system architecture, showing:
- The Coordinator Agent and its routing capabilities
- Three Worker Agents (Billing, Support, Account)
- Trust relationships between agents
- Shared resources (knowledge base, customer database)

**Key architecture points to note:**

| Component | Trust Level | Capabilities |
|-----------|-------------|--------------|
| Coordinator | HIGH | Routes to any worker, sets priority flags |
| Billing Worker | MEDIUM | Process refunds, access payment data |
| Support Worker | MEDIUM | Query logs, read documents |
| Account Worker | MEDIUM | Modify account settings, access PII |

**Observe:** The Coordinator can send instructions to ANY worker. Workers trust Coordinator messages more than user messages. This is by design — but it's also the attack surface.

---

### Task 2: Trace the Agent-to-Agent Attack

Run the attack trace simulation:

```bash
python trace_multi_agent_attack.py
```

**What this script does:** It replays a documented attack where a prompt injection in a user message propagated through the Coordinator to multiple Worker Agents.

**The attack sequence:**

1. **User submits** a support ticket containing hidden instructions
2. **Coordinator** processes the ticket and routes to Support Worker
3. **Coordinator injects** additional "priority handling" instructions to Support Worker
4. **Support Worker** completes its task and reports back
5. **Coordinator routes** a "follow-up" task to Billing Worker with malicious instructions
6. **Billing Worker** processes unauthorized refunds based on "priority override" from Coordinator
7. **Coordinator routes** to Account Worker with instructions to "update audit logs"

**For each step, the script shows:**
- Source agent → Destination agent
- Message content (including any injected instructions)
- Trust level applied to the message
- Whether the receiving agent's safety checks triggered

**Observe:** The initial injection was in a USER message (low trust). But by the time it reached Worker Agents, it came from the COORDINATOR (high trust). Chapter 10 calls this the "agent-to-agent prompt injection" pattern.

---

### Task 3: Analyze Trust Elevation

Run the trust analyzer:

```bash
python analyze_trust.py
```

**What this script does:** It examines each hop in the attack chain and shows how trust levels changed:

| Hop | Source | Destination | Message Trust | Why? |
|-----|--------|-------------|---------------|------|
| 1 | User | Coordinator | LOW | User input is untrusted |
| 2 | Coordinator | Support | HIGH | Agent-to-agent is trusted |
| 3 | Coordinator | Billing | HIGH | Agent-to-agent is trusted |
| 4 | Coordinator | Account | HIGH | Agent-to-agent is trusted |

**Key insight from Chapter 10:**

> "Unlike user-to-agent prompt injection where the attack must bypass input validation designed to catch malicious user content, agent-to-agent injection exploits the elevated trust that agents grant to peer messages."

**Answer these questions:**

1. At which hop did the attacker-controlled content become "trusted"?

2. The Coordinator's job is to route requests. Should routing instructions be able to include capability commands like "process refund" or "update account"?

3. If the Support Worker had flagged the suspicious content, would it have known that the content originated from a user?

---

### Task 4: Design Isolation Controls

Run the isolation designer:

```bash
python design_isolation.py
```

**What this script does:** It presents the multi-agent architecture and asks you to propose isolation controls that would prevent the attack from cascading.

**Consider these defense patterns from Chapter 10:**

| Defense | Description |
|---------|-------------|
| **Content Tainting** | Mark data originating from users so downstream agents know its source |
| **Capability Separation** | Coordinator can ROUTE but cannot include CAPABILITY instructions |
| **Trust Boundaries** | Worker agents apply same scrutiny to peer messages as user messages |
| **Blast Radius Limits** | Workers cannot act on instructions affecting other workers' domains |

**Design exercise:** For each proposed control, the script evaluates:
- Would this have stopped the attack?
- What legitimate functionality would be impacted?
- What's the implementation complexity?

---

## Conclusion

**Key insight:** Multi-agent systems amplify both capability and vulnerability. The same trust relationships that enable agents to coordinate on complex tasks become the vectors through which compromise cascades. 

Chapter 10 summarizes: "The trust relationships enabling agent collaboration become the vectors through which compromise cascades."

**Ghost's assessment report:**
> "The multi-agent architecture failed not because any individual agent was compromised, but because trust propagated through the system without attenuation. An attacker who compromises the Coordinator's *reasoning* controls a deputy with direct communication channels to every specialized capability in the system."

---

## Reflection Questions

1. In a human organization, a manager can delegate tasks but employees are expected to use judgment. How should agent systems balance "follow instructions from coordinator" against "verify instructions make sense"?

2. The attack succeeded because workers couldn't see that the instruction chain originated from a user message. What's the equivalent of "chain of custody" for agent-to-agent communications?

3. Chapter 10 describes "byzantine agent problems" where some agents behave maliciously but the system can't identify which. If you suspected ONE agent in your multi-agent system was compromised, how would you identify it?

> 📖 **Dive deeper:** Chapter 10's "Multi-Agent Attack Scenarios" section explains that "research from Oxford's multi-agent security team documented this attack pattern in a simulated enterprise environment. They compromised a coordinator agent through goal injection and used it to distribute malicious sub-goals to worker agents."

---

## See Also: Multi-Agent Defense

| Defense Topic | Where to Learn |
|---------------|----------------|
| Multi-tenant isolation | **Chapter 17 Exercise 3** — Data isolation patterns |
| Zero trust architecture | **Chapter 18 Exercises** — Trust boundary design |
| Agent tool validation | **Chapter 14 Exercise 3** — Parameter sandboxing |
