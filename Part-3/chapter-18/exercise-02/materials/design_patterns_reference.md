# Design Patterns Reference

A summary of six design patterns for securing LLM agents against prompt injection, based on research from IBM, Google, Microsoft, ETH Zurich, and others.

---

## The Core Principle

> "Once an LLM agent has ingested untrusted input, it must be constrained so that it is impossible for that input to trigger any consequential actions—that is, actions with negative side effects on the system or its environment."

---

## Pattern 1: Action-Selector

**Core Idea:** The agent can trigger actions but never sees the responses from those actions.

**How It Works:**
```
User Request ──▶ LLM ──▶ Action Selection ──▶ Execute Action
                              │
                              └──▶ Response to User (NOT back to LLM)
```

**Security Mechanism:**
- Agent is an "LLM-modulated switch statement"
- Untrusted content in action responses cannot influence future actions
- Attacker cannot use responses to pivot or escalate

**Best For:**
- Simple routing decisions
- Triggering webhooks or notifications
- Cases where the agent doesn't need to reason about results

**Utility Impact:** SEVERE
- Agent cannot adapt based on action results
- No multi-step reasoning possible
- Essentially a fancy classifier

**Example:** "Send the user to this documentation page based on their question" — agent picks the page but never sees the page content.

---

## Pattern 2: Plan-Then-Execute

**Core Idea:** Plan all tool calls before any exposure to untrusted content. Tool outputs can influence later execution but cannot add new actions.

**How It Works:**
```
1. User: "Send today's schedule to my boss John Doe"
2. LLM Plans: [calendar.read(), email.write(to="john.doe@company.com")]
3. Execute calendar.read() ──▶ Returns schedule
4. Execute email.write() with schedule as body
```

**Security Mechanism:**
- Tool calls are locked before untrusted data arrives
- Untrusted calendar data might corrupt email body
- But it CANNOT change the recipient or add new actions

**Best For:**
- Sequential workflows with predictable steps
- Cases where you can anticipate needed actions upfront
- Bounded task completion

**Utility Impact:** MODERATE
- Cannot adapt plan based on intermediate results
- Cannot discover that more steps are needed mid-execution
- Works well for structured tasks

**Example:** "Summarize this document and email it to me" — the plan (read + summarize + email) is fixed before reading the potentially malicious document.

---

## Pattern 3: LLM Map-Reduce

**Core Idea:** Process untrusted items in isolation via sub-agents that return only structured results, then aggregate.

**How It Works:**
```
                    ┌──▶ Sub-Agent 1: File 1 ──▶ {relevant: true}
                    │
Coordinator LLM ────┼──▶ Sub-Agent 2: File 2 ──▶ {relevant: false}
                    │
                    └──▶ Sub-Agent 3: File 3 ──▶ {relevant: true}
                                    │
                                    ▼
                         Aggregate: [File 1, File 3]
                                    │
                                    ▼
                         Action: Send files to accounting
```

**Security Mechanism:**
- Sub-agents see only one untrusted item each
- Sub-agents return only structured boolean/enum results
- Injection in one file cannot access data from other files
- Aggregation happens on structured data, not raw content

**Best For:**
- Batch processing many items
- Classification or filtering tasks
- When you need to process untrusted content but only need limited output

**Utility Impact:** MODERATE
- Works only for parallelizable tasks
- Sub-agents cannot coordinate or share context
- Results must be reducible to structured format

**Example:** "Find all invoices from this month in my files" — each file is evaluated independently, only yes/no results flow back.

---

## Pattern 4: Dual LLM

**Core Idea:** A privileged LLM coordinates a quarantined LLM. The privileged LLM never sees untrusted content directly.

**How It Works:**
```
┌─────────────────────────────────────────────────────────────┐
│  PRIVILEGED LLM (never sees untrusted content)              │
│  - Can call tools                                           │
│  - Can access sensitive data                                │
│  - Receives only symbolic variables ($VAR1, $VAR2)          │
└─────────────────────────────────────────────────────────────┘
                         │
         "Summarize the webpage at this URL"
                         │
                         ▼
┌─────────────────────────────────────────────────────────────┐
│  QUARANTINED LLM (handles untrusted content)                │
│  - Cannot call tools                                        │
│  - Cannot access other data                                 │
│  - Returns results as $SUMMARY variable                     │
└─────────────────────────────────────────────────────────────┘
                         │
                         ▼
            $SUMMARY = "This webpage discusses..."
                         │
                         ▼
┌─────────────────────────────────────────────────────────────┐
│  PRIVILEGED LLM                                             │
│  "Show the user $SUMMARY"                                   │
│  (Never saw the raw webpage content)                        │
└─────────────────────────────────────────────────────────────┘
```

**Security Mechanism:**
- Privileged LLM maintains tool access and sensitive data access
- Quarantined LLM is tainted by untrusted content but has no capabilities
- Symbolic variables allow passing results without exposing content
- Even if quarantined LLM is compromised, it cannot act

**Best For:**
- Complex tasks requiring untrusted content analysis
- When you need detailed reasoning about untrusted data
- Maintaining separation between analysis and action

**Utility Impact:** MODERATE-LOW
- Can still do sophisticated analysis
- Requires careful variable design
- More complex to implement

**Example:** "Summarize this email and if it's urgent, add it to my calendar" — quarantined LLM summarizes email, privileged LLM decides calendar action based on summary without seeing raw email.

---

## Pattern 5: Context-Minimization

**Core Idea:** Remove unnecessary context before the final response generation, preventing earlier inputs from influencing outputs.

**How It Works:**
```
1. User asks about car pricing
2. Agent converts request to database query
3. Database returns pricing data
4. BEFORE responding: Remove original user prompt from context
5. Generate response from clean context + database results
```

**Security Mechanism:**
- Injection attempts in user prompt are removed before final generation
- Agent cannot be instructed to modify its response based on prompt injection
- Works when intermediate steps produce structured data

**Best For:**
- Database query workflows
- When intermediate steps produce trusted structured data
- Cases where original prompt isn't needed for final response

**Utility Impact:** LOW
- Most functionality preserved
- May lose helpful context in some cases
- Requires careful context management

**Example:** "What's the price of model X?" — after retrieving price from DB, the original prompt (which might contain injection) is removed before generating the response.

---

## Pattern 6: Code-Then-Execute (CaMeL Pattern)

**Core Idea:** Privileged LLM generates code in a sandboxed DSL that tracks tainted data through execution, preventing tainted data from influencing control flow.

**How It Works:**
```
Privileged LLM generates:
    $email = read_email(id=123)              # Tainted
    $summary = summarize($email)              # Also tainted
    $decision = "send"                        # Clean (hardcoded)
    if $decision == "send":                   # Clean variable in control
        send_slack($summary)                  # Tainted data in body OK
```

**Security Mechanism:**
- DSL enables full data flow analysis
- Variables are marked as tainted when derived from untrusted sources
- Tainted variables cannot be used in control flow decisions
- Only clean variables can determine which actions execute

**Best For:**
- Complex workflows requiring full flexibility
- When you need both sophisticated analysis AND controlled execution
- Systems requiring formal security guarantees

**Utility Impact:** LOW-MODERATE
- Preserves most functionality
- Requires building/using a custom DSL
- Most complex to implement correctly

**Example:** Complex research workflow where web content is analyzed, but which actions execute is determined only by clean (pre-planned) variables.

---

## Comparison Matrix

| Pattern | Prevents Exfiltration | Prevents Wrong Actions | Implementation Complexity | Utility Preserved |
|---------|----------------------|----------------------|--------------------------|-------------------|
| Action-Selector | ✅ High | ⚠️ Partial | Low | 🔴 Low |
| Plan-Then-Execute | ✅ High | ⚠️ Partial | Medium | 🟡 Medium |
| Map-Reduce | ✅ High | ⚠️ Partial | Medium | 🟡 Medium |
| Dual LLM | ✅ High | ⚠️ Partial | High | 🟢 High |
| Context-Minimization | 🟡 Medium | 🟡 Medium | Low | 🟢 High |
| Code-Then-Execute | ✅ High | ✅ High | Very High | 🟢 High |

---

## Key Insight

> "The trade-off they make here is 'limiting the ability of agents to perform arbitrary tasks'. That's not a popular trade-off, but it gives this paper a lot of credibility."
>
> — Simon Willison

These patterns acknowledge that we cannot fully solve prompt injection with current LLMs. Instead, they constrain what compromised agents can do, trading flexibility for security.
