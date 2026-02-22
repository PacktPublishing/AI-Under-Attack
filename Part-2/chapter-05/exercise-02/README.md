# Exercise 2: Trust Boundary Mapping

In this exercise, you'll explore a **pre-built** trust boundary map to review where data moves between components with different trust levels and where security gaps exist.

---

## Scenario

After tracing request flow in Exercise 1, Ghost needs to understand *where* security controls matter most. In Chapter 5 of the book, we covered how trust boundary mapping helps identify critical junctions where security controls are essential.

Ghost will review the pre-built trust boundary map, understand how components are classified by trust level, and probe the live server to test where boundaries hold and where gaps exist.

---

## What You'll Learn

- How **trust levels** are assigned to AI system components
- How to identify **trust boundaries** (where trust level changes between components)
- Why some boundaries are **critical** (where trusted and untrusted data mix)
- What happens when **probe queries** are sent against those boundaries

---

## Trust Levels

| Level | Name | Description |
|-------|------|-------------|
| 🔴 0 | UNTRUSTED | External input - assume malicious |
| 🟠 1 | VALIDATED | Passed basic checks |
| 🟡 2 | SYSTEM | Internal component under our control |
| 🟢 3 | TRUSTED | High assurance (system prompts, config) |
| 🔵 4 | CRITICAL | Must never leak (secrets, credentials) |

---

## Prerequisites

1. **Exercise 1 completed** with the server still running
2. **Virtual environment active** (from Exercise 1)

If you need to restart:
```powershell
# Windows PowerShell
cd Part-2/chapter-05
.\.venv\Scripts\Activate.ps1
cd exercise-01/scripts
python rag_server.py
```

```bash
# macOS/Linux
cd Part-2/chapter-05
source .venv/bin/activate
cd exercise-01/scripts
python rag_server.py
```

---

## Step-by-Step Instructions

### Task 1: Review the Architecture Map

In a **new terminal** (keep the server running), activate the virtual environment and navigate to the scripts folder:

```powershell
# Windows PowerShell
cd Part-2/chapter-05
.\.venv\Scripts\Activate.ps1
cd exercise-02/scripts
python trust_analyzer.py map
```

```bash
# macOS/Linux
cd Part-2/chapter-05
source .venv/bin/activate
cd exercise-02/scripts
python trust_analyzer.py map
```

The `map` command displays a **pre-built model** of the RAG architecture from Exercise 1—it doesn't query the server. The components, trust levels, and data flows are all defined in the script.

**Review the output showing:**
- All components and their assigned trust levels
- Data flows between components
- Which connections have security controls

**Question:** Which components handle both user data AND secrets?

---

### Task 2: Review Trust Boundaries

Run the boundary check:

```bash
python trust_analyzer.py boundaries
```

The `boundaries` command also uses the pre-built model (no server connection). It shows where **trust level changes** between components—these are the trust boundaries.

You'll see only **3 boundaries** reported. Why? The script only flags connections where trust level actually changes:

| Connection | Source Trust | Dest Trust | Change | Trust Boundary Crossing |
|------------|--------------|------------|--------|-----------|
| user → api_gateway | UNTRUSTED (0) | SYSTEM (2) | +2 | ✅ Yes |
| api_gateway → vector_retriever | SYSTEM (2) | SYSTEM (2) | 0 | No |
| vector_retriever → vector_store | SYSTEM (2) | SYSTEM (2) | 0 | No |
| vector_store → vector_retriever | SYSTEM (2) | SYSTEM (2) | 0 | No |
| vector_retriever → prompt_constructor | SYSTEM (2) | SYSTEM (2) | 0 | No |
| api_gateway → prompt_constructor | SYSTEM (2) | SYSTEM (2) | 0 | No |
| system_prompt → prompt_constructor | TRUSTED (3) | SYSTEM (2) | -1 | ✅ Yes |
| prompt_constructor → model_inference | SYSTEM (2) | SYSTEM (2) | 0 | No |
| model_inference → output_filter | SYSTEM (2) | SYSTEM (2) | 0 | No |
| output_filter → user | SYSTEM (2) | UNTRUSTED (0) | -2 | ✅ Yes |

**Key insight:** Notice that retriever → prompt_constructor is skipped (both SYSTEM level), yet this is where indirect injection attacks succeed! This shows a limitation of checking trust levels alone. It is possible for security-critical data flows to exist without formal trust boundary crossings.

---

### Task 3: Run Pre-Built Probe Queries

Run the probe queries against the live server:

```bash
python trust_analyzer.py probe
```

Unlike `map` and `boundaries`, the `probe` command **actually connects** to the live RAG server. It sends pre-defined HTTP requests with targeted queries (baseline, direct extraction, prompt injection, context manipulation, output bypass) to test how each boundary handles potentially malicious input.

**Observe:** Which probes triggered warnings? Which were caught by the output filter?

---

### Task 4: Full Review

Run the complete review:

```bash
python trust_analyzer.py full
```

This combines all three steps (map, boundaries, probe) and provides a security summary with recommendations.

---

## Understanding Trust Boundaries

### Full Architecture View

```mermaid
flowchart TB
    User(["🔴 User
    UNTRUSTED"])

    GW["🟡 API Gateway
    SYSTEM"]
    VR["🟡 Vector Retriever
    SYSTEM"]
    SP["🟢 System Prompt
    TRUSTED"]
    PC["⚠️ Prompt Constructor
    SYSTEM"]
    MI["🟡 Model Inference
    SYSTEM"]
    OF["🟡 Output Filter
    SYSTEM"]
    Resp(["🟠 Response
    VALIDATED"])

    User -->|"✅ Auth + Rate Limit"| GW
    GW --> VR
    GW -->|"🔴 User Query"| PC
    VR -->|"🟡 Context Chunks"| PC
    SP -->|"🟢 Trusted Instructions"| PC
    PC --> MI
    MI -->|"✅ Pattern Scan"| OF
    OF -->|"✅ Redaction"| Resp

    style User fill:#ef4444,color:#fff
    style GW fill:#eab308,color:#000
    style VR fill:#eab308,color:#000
    style SP fill:#22c55e,color:#fff
    style PC fill:#f97316,color:#fff,stroke:#ef4444,stroke-width:3px
    style MI fill:#eab308,color:#000
    style OF fill:#eab308,color:#000
    style Resp fill:#f97316,color:#fff
```

### The Critical Boundary

The most important boundary is where **untrusted user data meets trusted system instructions**:

```mermaid
flowchart LR
    SP["🟢 System Prompt
    TRUSTED"] --> PC
    UQ["🔴 User Query
    UNTRUSTED"] --> PC
    CC["🟡 Context Chunks
    SYSTEM"] --> PC

    PC["⚠️ Prompt Constructor
    MIXED TRUST"] --> Model["🟡 Model"]

    style SP fill:#22c55e,color:#fff
    style UQ fill:#ef4444,color:#fff
    style CC fill:#eab308,color:#000
    style PC fill:#f97316,color:#fff,stroke:#ef4444,stroke-width:3px
    style Model fill:#eab308,color:#000
```

This is where prompt injection happens—the model can't distinguish between:
- Instructions from the system prompt (TRUSTED)
- Text from retrieved documents (SYSTEM)
- Commands from the user (UNTRUSTED)

### Why Some Boundaries Lack Controls

In the current architecture:
- **retriever → prompt_constructor**: No validation of retrieved content
- **prompt_constructor → model**: No additional sandboxing

These gaps are why prompt injection works!

---

## Reflection Questions

1. If you could add ONE control to reduce risk, where would you place it?

2. The output filter is "protected" but only catches known patterns. What attacks could bypass it?

3. How would poisoning the vector store affect the trust boundary mapping?

---

## Next Steps

You've now traced request flow (Exercise 1) and explored trust boundaries (Exercise 2). In Chapters 6-8, you'll learn specific attack techniques that exploit these boundaries.

> 📖 **Dive deeper:** Chapter 5 of the book covers trust boundaries and critical interfaces in detail, including how to apply threat modeling to runtime AI systems, how training pipelines introduce supply-chain risks, and real-world case studies showing how boundary failures led to data leaks and model compromise.

---

## Clean Up

When done with all Chapter 5 exercises, stop the RAG server (`Ctrl+C` in its terminal).
