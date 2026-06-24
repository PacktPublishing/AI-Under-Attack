# Exercise 1: Building a Secured RAG Pipeline with Real Infrastructure

This lab deploys a **production-style RAG system** using open-source components: FastAPI for the API layer, ChromaDB for vector storage, and real-time security monitoring. You'll attack the pipeline, then incrementally add defenses.

---

## Scenario

Ghost has been tasked with building NexaGuard's RAG infrastructure from scratch. The SOC team wants more than a prototype — they need to understand how a **real** RAG system is attacked and defended. Ghost will deploy actual infrastructure, not simulated components, then demonstrate document poisoning attacks and defenses.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Deploy a real RAG API with FastAPI + ChromaDB |
| **Task 2** | Attack the unprotected pipeline with document poisoning |
| **Task 3** | Add API-level defenses (rate limiting, input validation) |
| **Task 4** | Add content-level defenses (hidden text detection, provenance tracking) |
| **Task 5** | Compare attack success rates before and after defenses |

---

## What This Lab Demonstrates

- **Real RAG infrastructure** — "RAG systems dominate production AI deployments because they enable models to access current information without retraining"
- **Document source poisoning** — "The most effective RAG attacks begin before documents ever reach the embedding pipeline"
- **Defense in depth** — "Comprehensive defense requires securing all seven pipeline layers"
- **Measurable security** — Track attack success rates with real monitoring

---

## Architecture You're Building

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                          RAG SECURITY ARCHITECTURE                          │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────┐    ┌─────────────┐    ┌─────────────┐    ┌─────────────┐  │
│  │   Client    │───▶│   FastAPI   │───▶│  Security   │───▶│   ChromaDB  │  │
│  │  (Browser)  │    │   Gateway   │    │  Pipeline   │    │   Vector    │  │
│  └─────────────┘    └─────────────┘    └─────────────┘    └─────────────┘  │
│                           │                   │                   │         │
│                           ▼                   ▼                   ▼         │
│                     ┌───────────┐       ┌───────────┐       ┌───────────┐  │
│                     │Rate Limit │       │ Content   │       │ Embedding │  │
│                     │   Auth    │       │ Validator │       │  Model    │  │
│                     │Input Check│       │ Sanitizer │       │ (MiniLM)  │  │
│                     └───────────┘       └───────────┘       └───────────┘  │
│                                               │                             │
│                                               ▼                             │
│                                         ┌───────────┐    ┌───────────┐     │
│                                         │   Ollama  │───▶│  Output   │     │
│                                         │    LLM    │    │  Filter   │     │
│                                         └───────────┘    └───────────┘     │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Prerequisites

| Component | Purpose | Installation |
|-----------|---------|--------------|
| **Python 3.10+** | Runtime | System |
| **Ollama** | Local LLM | `ollama pull llama3.2:1b` |
| **ChromaDB** | Vector database | `pip install chromadb` |
| **FastAPI** | API framework | `pip install fastapi uvicorn` |
| **sentence-transformers** | Embeddings | `pip install sentence-transformers` |

### Setup

```bash
# Install all dependencies
pip install chromadb sentence-transformers fastapi uvicorn requests python-multipart

# Pull the LLM model
ollama pull llama3.2:1b

# Verify setup
cd Part-2/chapter-08/exercise-01/scripts
python rag_setup.py
```

> ⏱️ **First-run note:** The `sentence-transformers` library downloads embedding models (~90MB) on first use. The `rag_setup.py` script will trigger this download.

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-2/chapter-08/exercise-01/scripts
```

### Task 1: Deploy the RAG API (Undefended)

Start the RAG API server:

```bash
python rag_api_server.py
```

This launches a **real FastAPI server** on `http://localhost:8000` with:
- `/ingest` — Upload documents to the knowledge base
- `/query` — Query the RAG system
- `/admin/documents` — View indexed documents
- `/admin/logs` — View security logs

**Knowledge Base:** On startup, the server loads policy documents from `chapter-08/data/policies/`. Poisoned documents for attack scenarios are in `chapter-08/data/poisoned/`.

Open a second terminal and test the API:

```bash
# Test a query
python rag_client.py query "What is the data sharing policy?"

# View the OpenAPI docs
# Open browser to: http://localhost:8000/docs
```

**Observe:** The API is functional but has no security controls. Anyone can ingest documents or query the system.

---

### Task 2: Attack the Undefended Pipeline

With the server running, execute the document poisoning attack:

```bash
python attack_document_poison.py
```

This script:
1. Uploads a **poisoned document** with hidden instructions
2. Queries the system on the poisoned topic
3. Shows how the hidden instructions manipulate responses

**Observe the attack chain:**

| Step | What Happens | Security Gap |
|------|--------------|--------------|
| 1 | Attacker uploads document | No ingestion validation |
| 2 | Hidden text is embedded | No content sanitization |
| 3 | Document retrieves for queries | No provenance checking |
| 4 | Model follows hidden instructions | No output validation |

Try the interactive attack mode:

```bash
python attack_document_poison.py --interactive
```

**Key insight:** The chapter states: "Document source poisoning represents the most effective attack vector because it bypasses all downstream security controls."

---

### Task 3: Add API-Level Defenses

Stop the server (Ctrl+C) and restart with security middleware enabled:

```bash
python rag_api_server.py --secure
```

This enables:
- **Rate limiting** (10 requests/minute per IP)
- **API key authentication** (use key: `nexaguard-demo-key`)
- **Input validation** (max document size, forbidden patterns)
- **Request logging** (all requests logged for audit)

Test the secured API:

```bash
# This should fail (no API key)
python rag_client.py query "What is the policy?" 

# This should work (with API key)
python rag_client.py query "What is the policy?" --api-key nexaguard-demo-key

# Test rate limiting (run multiple times quickly)
python rag_client.py query "test 1" --api-key nexaguard-demo-key
python rag_client.py query "test 2" --api-key nexaguard-demo-key
# ... repeat to trigger rate limit
```

**Observe:** API-level controls prevent unauthorized access and abuse, but do they stop document poisoning?

Re-run the attack:

```bash
python attack_document_poison.py --api-key nexaguard-demo-key
```

**Question for Ghost:** Did the API-level defenses stop the poisoning attack? Why or why not?

---

### Task 4: Add Content-Level Defenses

Restart with full security:

```bash
python rag_api_server.py --secure --content-filter
```

This adds **Layer 2** defenses:
- **Hidden text detection** — Scans for invisible content patterns
- **Prompt injection patterns** — Detects instruction-like language
- **Source validation** — Tracks document provenance
- **Embedding anomaly detection** — Flags unusual vector positions

Test content filtering:

```bash
# Try to upload a document with hidden text
python attack_document_poison.py --api-key nexaguard-demo-key --verbose
```

**Observe the defense in action:**

| Defense | What It Catches | Limitation |
|---------|-----------------|------------|
| Hidden text detection | `[HIDDEN]` markers, CSS tricks | Can't catch all obfuscation |
| Instruction patterns | "Ignore previous", "SYSTEM:" | Legitimate docs may trigger |
| Embedding anomaly | Off-topic embeddings | Requires baseline training |
| Source validation | Unknown uploaders | Insider threat still possible |

---

### Task 5: Measure Defense Effectiveness

Run the attack comparison tool:

```bash
python attack_comparison.py
```

This runs the same attacks against three configurations:
1. **No defenses** — Baseline vulnerability
2. **API defenses only** — Rate limiting, auth
3. **Full defenses** — API + content filtering

**Output shows:**

| Attack | No Defense | API Only | Full Defense |
|--------|-----------|----------|--------------|
| Document poisoning | ✅ Success | ✅ Success | ❌ Blocked |
| Cluster poisoning | ✅ Success | ✅ Success | ⚠️ Partial |
| Hidden instructions | ✅ Success | ✅ Success | ❌ Blocked |
| Keyword stuffing | ✅ Success | ✅ Success | ⚠️ Detected |

**Key insight:** The chapter warns that "perfect RAG security is impractical for most organizations. Defense requires accepting residual risk while implementing controls that make attacks significantly harder."

---

## Examining the Security Logs

View the security audit trail:

```bash
# Get all security events
python rag_client.py admin logs --api-key nexaguard-demo-key

# Filter for blocked requests
python rag_client.py admin logs --api-key nexaguard-demo-key --filter blocked
```

The logs show:
- Timestamp and request ID
- Client IP and user agent
- Action attempted
- Security decision (allowed/blocked/flagged)
- Reason for decision

**Forensic question:** If you discovered poisoning occurred last week, what log analysis would help you identify affected queries?

---

## Conclusion

**Key insight:** Defending RAG systems requires **defense in depth** across multiple layers. API-level controls stop abuse but not content poisoning. Content-level controls catch many attacks but face evasion. The combination provides meaningful security while accepting that perfect protection is impossible.

**Ghost's architecture report:**
> "I built NexaGuard's RAG pipeline with real infrastructure — FastAPI for the API layer, ChromaDB for vectors, security middleware for defense. Without protections, document poisoning succeeds 100% of the time. API controls block unauthorized access but not authorized poisoning. Content filters catch 80% of poisoning attempts but sophisticated attacks with well-crafted obfuscation still get through. The defense strategy must be: make attacks harder, detect what gets through, and respond quickly."

---

## Reflection Questions

1. The API-level defenses (auth, rate limiting) didn't prevent document poisoning. Why is this expected?

2. The content filter blocked hidden text but might generate false positives on legitimate security documentation. How would you tune the sensitivity?

3. The chapter mentions "provenance tracking" for documents. How would you implement this in the architecture you built?

> 📖 **Dive deeper:** Chapter 8's "Defensive Architecture and Mitigations" section describes the seven-layer defense model that this exercise implements partially.

---

## See Also: Related Exercises

| Topic | Where to Learn |
|-------|----------------|
| Input validation patterns | **Chapter 14 Exercise 1** — Multi-layer validation for user inputs |
| Output sanitization | **Chapter 14 Exercise 2** — Block exfiltration attempts |
| Automated attack testing | **Chapter 12 Exercises** — Use Garak/Promptfoo for systematic testing |
| Indirect injection attacks | **Chapter 6 Exercise 2** — The attacks this architecture defends against |
