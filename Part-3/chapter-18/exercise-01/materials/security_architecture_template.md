# Security Architecture Design Template

Complete each section based on the NexaBot Enterprise Ops requirements.

---

## Agent Summary

**Agent Name:** NexaBot Enterprise Ops

**Purpose:** Autonomous IT operations assistant for cloud infrastructure management

**Primary Tools:**
- Monitoring dashboard access (Datadog, CloudWatch)
- Knowledge base queries (runbooks, procedures)
- Remediation script execution
- Alert notifications (Slack, email)
- Cloud API access (AWS/Azure read/write)

---

## Section 1: Security Stack Mapping

For each layer, identify the components and verification boundaries.

### Layer 1: Infrastructure (Serving & Control Plane)

| Component | Description |
|-----------|-------------|
| Container/Compute | |
| Network Access | |
| Resource Limits | |

**Verification at this boundary:**


**Primary Zero Trust principle:**


---

### Layer 2: Foundation Model & Memory

| Component | Description |
|-----------|-------------|
| Model Source | |
| Memory/Vector Store | |
| Conversation History | |

**Verification at this boundary:**


**Primary Zero Trust principle:**


---

### Layer 3: Agent Runtime & Orchestration

| Component | Description |
|-----------|-------------|
| Goal Processing | |
| Planning Logic | |
| State Management | |

**Verification at this boundary:**


**Primary Zero Trust principle:**


---

### Layer 4: Tools & MCP

| Component | Description |
|-----------|-------------|
| Tool Integrations | |
| Capability Manager | |
| Tool Sandboxes | |

**Verification at this boundary:**


**Primary Zero Trust principle:**


---

### Layer 5: Agent-to-Agent Communication

| Component | Description |
|-----------|-------------|
| Peer Agents | |
| Message Channels | |

**Does this layer apply to NexaBot Enterprise Ops?**


---

### Layer 6: User Interaction

| Component | Description |
|-----------|-------------|
| Input Channels | |
| Output Delivery | |
| Session Management | |

**Verification at this boundary:**


**Primary Zero Trust principle:**


---

## Section 2: Rule of Two Analysis

### Current State Assessment

| Property | Does the Agent Have This? | Evidence/Reasoning |
|----------|--------------------------|-------------------|
| **[A] Process Untrusted Inputs** | ☐ Yes ☐ No | |
| **[B] Access Sensitive Systems/Data** | ☐ Yes ☐ No | |
| **[C] Change State/Communicate Externally** | ☐ Yes ☐ No | |

### If All Three Apply, Which to Constrain?

**Option 1: Constrain [A] — Only Trusted Inputs**

How would you implement this?


What capabilities would be lost?


Security benefit:


---

**Option 2: Constrain [B] — Remove Sensitive Access**

How would you implement this?


What capabilities would be lost?


Security benefit:


---

**Option 3: Constrain [C] — Require Approval for State Changes**

How would you implement this?


What capabilities would be lost?


Security benefit:


---

### Recommended Configuration

**Selected Rule of Two configuration:** [ ] or [ ] (choose two letters)

**Justification:**


**How supervision/approval will be implemented:**


---

## Section 3: Capability Policies

### Tool: read_monitoring_dashboard

| Scope Type | Specification |
|------------|---------------|
| **Time Scope** | |
| **Resource Scope** | |
| **Count Scope** | |
| **Conditional** | |

**Capability Token Example:**
```json
{
  "tool": "read_monitoring_dashboard",
  "agent_id": "nexabot-ops-001",
  "expires_at": "",
  "resources": [],
  "max_uses": ,
  "conditions": []
}
```

---

### Tool: query_knowledge_base

| Scope Type | Specification |
|------------|---------------|
| **Time Scope** | |
| **Resource Scope** | |
| **Count Scope** | |
| **Conditional** | |

---

### Tool: execute_remediation_script

| Scope Type | Specification |
|------------|---------------|
| **Time Scope** | |
| **Resource Scope** | |
| **Count Scope** | |
| **Conditional** | |

**⚠️ High-Risk Tool — Additional Controls:**


---

### Tool: send_slack_alert

| Scope Type | Specification |
|------------|---------------|
| **Time Scope** | |
| **Resource Scope** | |
| **Count Scope** | |
| **Conditional** | |

---

### Tool: cloud_api_write

| Scope Type | Specification |
|------------|---------------|
| **Time Scope** | |
| **Resource Scope** | |
| **Count Scope** | |
| **Conditional** | |

**⚠️ High-Risk Tool — Additional Controls:**


---

## Section 4: Trust Boundaries & Enforcement Points

### Trust Boundary Diagram

```
┌─────────────────────────────────────────────────────────────────────┐
│                        USER / OPERATOR                               │
└─────────────────────────────────────────────────────────────────────┘
                              │
                    [Boundary 1: ________________]
                    Enforcement: 
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────────┐
│                      AGENT RUNTIME                                   │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐             │
│  │    GOAL     │───▶│    PLAN     │───▶│    TOOLS    │             │
│  │  INGESTION  │    │  GENERATION │    │  SELECTION  │             │
│  └─────────────┘    └─────────────┘    └─────────────┘             │
│                              │                 │                     │
│              [Boundary 2: _______]   [Boundary 3: _______]          │
│              Enforcement:            Enforcement:                    │
└─────────────────────────────────────────────────────────────────────┘
                              │
                    [Boundary 4: ________________]
                    Enforcement:
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────────┐
│                      TOOL EXECUTION                                  │
│  ┌───────────┐  ┌───────────┐  ┌───────────┐  ┌───────────┐        │
│  │ Dashboard │  │ Knowledge │  │  Script   │  │  Cloud    │        │
│  │   Read    │  │   Query   │  │  Execute  │  │   API     │        │
│  └───────────┘  └───────────┘  └───────────┘  └───────────┘        │
└─────────────────────────────────────────────────────────────────────┘
                              │
                    [Boundary 5: ________________]
                    Enforcement:
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────────┐
│                   EXTERNAL SYSTEMS                                   │
│  Datadog │ CloudWatch │ Slack │ Email │ AWS/Azure APIs              │
└─────────────────────────────────────────────────────────────────────┘
```

### Boundary Details

**Boundary 1: User → Agent**

| Aspect | Specification |
|--------|---------------|
| What could go wrong? | |
| Enforcement control | |
| Logging/Monitoring | |

---

**Boundary 2: Goal → Plan**

| Aspect | Specification |
|--------|---------------|
| What could go wrong? | |
| Enforcement control | |
| Logging/Monitoring | |

---

**Boundary 3: Plan → Tool Selection**

| Aspect | Specification |
|--------|---------------|
| What could go wrong? | |
| Enforcement control | |
| Logging/Monitoring | |

---

**Boundary 4: Tool Selection → Execution**

| Aspect | Specification |
|--------|---------------|
| What could go wrong? | |
| Enforcement control | |
| Logging/Monitoring | |

---

**Boundary 5: Agent → External Systems**

| Aspect | Specification |
|--------|---------------|
| What could go wrong? | |
| Enforcement control | |
| Logging/Monitoring | |

---

## Section 5: Architecture Summary

### Key Security Controls (Prioritized)

| Priority | Control | Layer | Protects Against |
|----------|---------|-------|------------------|
| 1 | | | |
| 2 | | | |
| 3 | | | |
| 4 | | | |
| 5 | | | |

### Residual Risks (What This Architecture Does NOT Fully Mitigate)

1. 

2. 

3. 

### Recommended Quick Wins (Week 1 Implementations)

1. 

2. 

3. 

---

## Architect's Signature

**Designed by:** Ghost (Alex Ryder)

**Date:** 

**Review Status:** ☐ Draft ☐ Peer Reviewed ☐ CISO Approved
