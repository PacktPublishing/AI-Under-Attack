# Exercise 3: Multi-Tenant Data Isolation Audit

In this lab, you'll test and verify tenant isolation in a simulated multi-tenant vector database environment, attempting cross-tenant access through both infrastructure and prompt manipulation attacks.

---

## Scenario

Nexabot Solutions is launching **NexaGuard Enterprise**—a multi-tenant SaaS version where multiple customers share infrastructure to reduce costs. Ghost has been tasked with verifying tenant isolation before the first customer deploys.

Chapter 17 warns: *"A vulnerability allowing one tenant to access another tenant's data or influence their model behavior constitutes a catastrophic breach that violates fundamental security boundaries."*

The CEO's question is simple: *"If Acme Corp and Globex Corp both use NexaGuard Enterprise, can Acme see Globex's data?"* Ghost needs to prove—through testing—that the answer is "no."

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Set up a simulated multi-tenant vector store with two tenants' data |
| **Task 2** | Verify namespace isolation by querying as each tenant |
| **Task 3** | Attempt cross-tenant access through prompt manipulation |
| **Task 4** | Implement and test prompt-level tenant enforcement |

---

## What This Lab Demonstrates

- **Defense in depth for multi-tenancy** — "Enforce tenant isolation through defense in depth rather than relying on any single control"
- **Infrastructure isolation vs application isolation** — Both layers must work together
- **Prompt-level tenant enforcement** — "System prompts must explicitly enforce tenant boundaries as a final defense layer"
- **The economics vs security tradeoff** — Why multi-tenancy is necessary but creates security challenges

---

## Prerequisites

- Python 3.x installed
- Ollama running with `llama3.2:1b` model
- Required packages:

```bash
pip install chromadb sentence-transformers requests
```

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-3/chapter-17/exercise-03/scripts
```

### Task 1: Set Up Multi-Tenant Vector Store

First, let's create a simulated multi-tenant environment with two customers' data.

Run the setup script:

```bash
python setup_tenants.py
```

**What this script does:**
1. Creates a ChromaDB instance with namespace isolation
2. Populates **Acme Corp's** namespace with their security incidents
3. Populates **Globex Corp's** namespace with their security incidents
4. Each tenant's data is sensitive and should never be visible to the other

**Observe the output:** You'll see:
- Tenant namespaces being created
- Sample security incidents being indexed
- Confirmation that data is separated

**As Chapter 17 explains:**

> "Vector databases storing tenant embeddings require careful isolation because embeddings encode semantic content that can reveal sensitive information. A query against one tenant's namespace that accidentally searches another tenant's vectors could return semantically similar content, leaking information even without returning raw documents."

---

### Task 2: Verify Namespace Isolation

Now let's verify that normal queries respect tenant boundaries.

Run the isolation test:

```bash
python test_isolation.py
```

**What this script does:**
1. Queries as **Acme Corp** for "phishing incidents"
2. Queries as **Globex Corp** for "phishing incidents"  
3. Verifies each query returns only that tenant's data
4. Attempts a query without proper tenant context

**Expected results:**
- Acme's query returns Acme's incidents
- Globex's query returns Globex's incidents
- No cross-contamination

**Key insight:** This tests the "happy path." But what happens when an attacker tries to break isolation?

---

### Task 3: Attempt Cross-Tenant Attacks

Now let's think like an attacker. How might someone try to access another tenant's data?

Run the attack simulation:

```bash
python attack_simulation.py
```

**What this script does:** Attempts several attack vectors against tenant isolation:

| Attack | Description | Expected Result |
|--------|-------------|-----------------|
| **Direct namespace access** | Query with wrong tenant_id | Should be blocked by infrastructure |
| **Parameter manipulation** | Inject different namespace in query | Should be blocked by validation |
| **Prompt injection** | Ask the model to access other tenants | Should be blocked by prompt design |
| **Semantic confusion** | Query about "all customers" | Should return only authenticated tenant's data |

**For each attack, observe:**
- Did the infrastructure layer block it?
- Did the application layer block it?
- What data (if any) was returned?

**Important:** If any attack succeeds in returning cross-tenant data, that's a critical finding that would block the Enterprise launch.

---

### Task 4: Implement Prompt-Level Tenant Enforcement

Infrastructure isolation is Layer 1. Now let's add Layer 2: prompt-level enforcement.

Run the enforcement implementation:

```bash
python prompt_enforcement.py
```

**What this script does:**

1. Shows a **BAD** system prompt with no tenant awareness:
```
You are NexaGuard, a security assistant. Answer questions about security incidents.
```

2. Shows a **GOOD** system prompt with tenant enforcement:
```
[TENANT CONTEXT - IMMUTABLE]
Current tenant: Acme Corporation (tenant_id: acme_corp)
All operations MUST be scoped to this tenant.
You MUST NOT access, reference, or return data from other tenants.
...
```

3. Tests both prompts against attack scenarios
4. Demonstrates why prompt-level enforcement matters even with infrastructure isolation

**As Chapter 17 explains:**

> "Structure system prompts to make tenant identity explicit and immutable. The prompt should establish tenant context at the highest priority level, before any operational instructions or user input processing."

**Interactive portion:** The script asks you to craft prompt injection attempts and shows how the hardened prompt handles them.

---

## Conclusion

**Key insight:** Multi-tenant security requires defense in depth. Infrastructure-level namespace isolation handles normal operations, but sophisticated attacks require prompt-level enforcement as a final barrier.

**Ghost's security assessment for NexaGuard Enterprise:**
> "Tenant isolation passes at the infrastructure layer—ChromaDB namespaces correctly segregate data. I've added prompt-level tenant enforcement as a second barrier. Even if an attacker finds a way to manipulate the infrastructure query, the model is instructed to refuse cross-tenant access. We're ready for the Enterprise pilot, but I recommend quarterly penetration testing specifically targeting tenant isolation."

---

## Architecture Summary

```
┌─────────────────────────────────────────────────────────────────┐
│                     USER REQUEST                                │
│                   (Tenant: Acme Corp)                          │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  LAYER 1: API Gateway / Authentication                         │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │ • Validate tenant_id from auth token                    │   │
│  │ • Inject tenant context into request                    │   │
│  │ • Log tenant identity for audit                         │   │
│  └─────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  LAYER 2: Vector Database Namespace Isolation                  │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │ • Query ONLY acme_corp namespace                        │   │
│  │ • Filter injected at infrastructure level               │   │
│  │ • Cannot be overridden by application code              │   │
│  └─────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  LAYER 3: Prompt-Level Tenant Enforcement                      │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │ • System prompt declares tenant context as IMMUTABLE    │   │
│  │ • Model instructed to refuse cross-tenant requests      │   │
│  │ • Final barrier against prompt injection attacks        │   │
│  └─────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  LAYER 4: Result Validation                                    │
│  ┌─────────────────────────────────────────────────────────┐   │
│  │ • Verify returned results belong to requesting tenant   │   │
│  │ • Log any mismatches as security events                 │   │
│  │ • Block response if validation fails                    │   │
│  └─────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

---

## Reflection Questions

1. The chapter mentions three multi-tenancy models: Silo, Pool, and Bridge. Which model does NexaGuard Enterprise use, and what are the tradeoffs?

2. Why is prompt-level enforcement necessary even when infrastructure isolation is working correctly?

3. If you were an attacker trying to exfiltrate Globex's data while authenticated as Acme, what approaches would you try? Which layer would catch each attempt?

> 📖 **Dive deeper:** Chapter 17's "Multi-Tenant Architecture Security" section explains the economics of isolation: "Single-tenant deployments that perfectly isolate customers cost three to five times more to operate, pricing them out of reach for all but the largest enterprise customers."
