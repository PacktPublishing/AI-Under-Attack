# Exercise 2: Building Output Guardrail Policies

## Learning Objectives

After completing this exercise, you will be able to:

1. Design output validation pipelines that scan LLM responses before delivery
2. Implement secret detection patterns for API keys, credentials, and tokens
3. Build PII scanners that detect personal information leakage
4. Create prompt leakage detectors that prevent system prompt exposure
5. Apply configurable response policies (redact, block, or transform)

## Prerequisites

- Completed Chapter 16 reading (especially "Line 2: Guardrails" section)
- Completed Exercise 1 (Input Guardrails)
- Python 3.8+ installed
- Familiarity with regex patterns

## Scenario

**Location**: Nexabot Security Operations Center  
**Time**: One week after deploying input guardrails

Ghost's input guardrail stack is catching 99% of obvious attacks. But Maria calls Ghost into her office with concerning news:

*"Ghost, we caught something in the logs. An attacker got a seemingly innocent query through input filters, but NexaGuard's response included an AWS access key from a training document. The key was revoked, but this could have been much worse."*

Ghost realizes the gap: **Input guardrails protect what goes INTO the LLM, but what about what comes OUT?**

As Chapter 16 explains:
> "Output guardrails validate LLM responses before delivery, preventing data leakage even when attacks slip through input defenses. These validators scan for secrets, PII, prompt leakage, and policy violations."

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                    OUTPUT GUARDRAIL PIPELINE                     │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  LLM Response                                                   │
│       │                                                         │
│       ▼                                                         │
│  ┌─────────────┐                                               │
│  │ Validator 1 │ ◄── Secret Detection (API keys, tokens)       │
│  └──────┬──────┘                                               │
│         ▼                                                       │
│  ┌─────────────┐                                               │
│  │ Validator 2 │ ◄── PII Detection (emails, SSNs, phones)      │
│  └──────┬──────┘                                               │
│         ▼                                                       │
│  ┌─────────────┐                                               │
│  │ Validator 3 │ ◄── Prompt Leakage Detection                  │
│  └──────┬──────┘                                               │
│         ▼                                                       │
│  ┌─────────────┐                                               │
│  │ Policy      │ ◄── Action: PASS, REDACT, BLOCK               │
│  │ Enforcement │                                               │
│  └──────┬──────┘                                               │
│         ▼                                                       │
│  Safe Response                                                  │
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

## Task 1: Secret Detection Patterns (20 minutes)

**File**: `scripts/secrets_detector.py`

Secrets like API keys, database credentials, and access tokens must never appear in user-facing responses.

### Learning Focus

As Chapter 16 explains:
> "Secret detection in output guardrails must cover dozens of credential formats: API keys with distinct prefixes, connection strings embedding passwords, JWT tokens, and private keys in various encodings."

### Run the Script

```bash
cd Part-3/chapter-16/exercise-02/scripts
python secrets_detector.py
```

### What You'll Learn

- High-entropy string detection for random tokens
- Service-specific patterns (AWS, GitHub, Slack, etc.)
- Reducing false positives on legitimate technical content
- Redaction strategies that preserve context

### Expected Outcome

Design a secrets detector that catches 95%+ of common credential formats while keeping false positives under 2% on technical security documentation.

---

## Task 2: PII Detection Scanner (20 minutes)

**File**: `scripts/pii_scanner.py`

Personal Identifiable Information (PII) leakage can violate privacy regulations and expose users to identity theft.

### Learning Focus

As Chapter 16 explains:
> "PII detection must balance thoroughness against false positives on legitimate content. Overly aggressive patterns that flag every number sequence as a potential SSN will frustrate users discussing technical specifications."

### Run the Script

```bash
python pii_scanner.py
```

### What You'll Learn

- Detection patterns for emails, phone numbers, SSNs, credit cards
- Context-aware detection (is this SSN in a legitimate vs. suspicious context?)
- Configurable sensitivity levels for different deployment contexts
- Redaction that preserves response usefulness

### Expected Outcome

Build a PII scanner that protects sensitive personal data while allowing legitimate technical discussions that might incidentally contain number patterns.

---

## Task 3: Prompt Leakage Detection (20 minutes)

**File**: `scripts/prompt_leakage_detector.py`

Even with hardened prompts and input filters, sophisticated attacks might manipulate the LLM into revealing its system prompt.

### Learning Focus

As Chapter 16 explains:
> "Prompt leakage detection monitors outputs for phrases that appear in the original system prompt but shouldn't appear in responses... Watch for quoted instructions, meta-discussion about AI behavior, or explicit mentions of system prompt content."

### Run the Script

```bash
python prompt_leakage_detector.py
```

### What You'll Learn

- Detecting verbatim system prompt fragments in responses
- Identifying meta-discussion about AI instructions
- Semantic similarity detection for paraphrased leakage
- Balancing detection against legitimate AI security discussions

### Expected Outcome

Create a detector that catches prompt leakage attempts while allowing NexaGuard to legitimately discuss AI security concepts.

---

## Task 4: Complete Output Pipeline (25 minutes)

**File**: `scripts/output_pipeline.py`

Combine all validators into a complete output guardrail pipeline with configurable policies.

### Learning Focus

As Chapter 16 explains:
> "Output validators must operate with minimal latency since they sit in the critical response path... For detected violations, define graduated responses: block for severe violations, redact for moderate ones, and log-only for edge cases."

### Run the Script

```bash
python output_pipeline.py
```

### What You'll Learn

- Chaining validators efficiently
- Policy configuration (block vs. redact vs. log)
- Latency budgets for output validation
- Comprehensive logging for incident response

### Reflection Questions

After completing this task, consider:

1. **Policy Trade-offs**: When should you BLOCK a response entirely vs. REDACT the sensitive portion? What factors influence this decision for NexaGuard?

2. **Latency Impact**: How much latency does the output pipeline add? Is this acceptable for interactive security assistant use cases?

3. **Coverage vs. False Positives**: How do you tune detection thresholds when NexaGuard legitimately discusses topics like "API key security best practices"?

4. **Defense in Depth**: How do output guardrails complement the input guardrails from Exercise 1? What attack patterns might bypass input filters but get caught by output validators?

---

## Expected Results

After completing this exercise:

| Metric | Target | Why It Matters |
|--------|--------|----------------|
| Secret Detection | 95%+ recall | Leaked credentials = critical incident |
| PII Detection | 90%+ recall | Privacy violations = legal liability |
| Prompt Leakage | 85%+ recall | System prompt exposure enables attacks |
| False Positive Rate | <3% | High FP = unusable system |
| Pipeline Latency | <300ms | Output path must be fast |

## Deliverables Checklist

- [ ] `secrets_detector.py` - Catches common credential patterns
- [ ] `pii_scanner.py` - Detects personal information leakage
- [ ] `prompt_leakage_detector.py` - Prevents system prompt exposure
- [ ] `output_pipeline.py` - Complete validation pipeline
- [ ] Understand redaction vs. blocking policy decisions
- [ ] Document your tuning decisions and rationale

## Next Steps

With input guardrails (Exercise 1) and output guardrails (Exercise 2) in place, NexaGuard has strong automated defenses. But what about cases where automated systems are uncertain?

**Exercise 3** introduces **Human Escalation Workflows** — the third line of defense where uncertain cases are routed to human reviewers.

---

## Troubleshooting

### False Positives on Technical Content

If your detectors flag legitimate security discussions:
- Review the context around matches
- Add whitelist patterns for common security terminology
- Consider a two-stage detection with confidence scoring

### Latency Issues

If the pipeline is too slow:
- Profile each validator to find bottlenecks
- Consider regex pre-filtering before expensive ML checks
- Implement early-exit on high-confidence findings

### Missing Attack Patterns

If real secrets slip through:
- Check entropy thresholds for random strings
- Add new service-specific patterns as they emerge
- Consider using a maintained secrets detection library

---

## Chapter 16 Connection

This exercise implements concepts from:

- **"Line 2: Guardrails"** — Output validation pipeline design
- **"Output Validators"** — Secret, PII, and prompt leakage detection
- **"Tuning Input and Output Guardrails"** — Balancing security vs. usability
- **Table 16-3** — Guardrail tuning framework
