# Exercise 3: Designing Human Escalation Workflows

## Learning Objectives

After completing this exercise, you will be able to:

1. Design risk scoring systems that quantify uncertainty in AI decisions
2. Implement confidence gating to identify edge cases requiring human review
3. Build human-in-the-loop (HITL) and human-on-the-loop (HOTL) review queues
4. Create complete escalation workflows with SLA tracking and resolution

## Prerequisites

- Completed Chapter 16 reading (especially "Line 3: Human Oversight")
- Completed Exercise 1 (Input Guardrails) and Exercise 2 (Output Guardrails)
- Python 3.8+ installed
- Understanding of basic security operations workflows

## Scenario

**Location**: Nexabot Security Operations Center  
**Time**: Two weeks after deploying input and output guardrails

Ghost's defense stack is working well. Input guardrails block 99% of obvious attacks. Output guardrails catch secrets, PII, and prompt leakage. But a pattern emerges in the logs:

*"Ghost, we're seeing about 50 queries per day where the guardrails are uncertain — scores between 40% and 70%. Some are legitimate analyst questions that happen to match attack patterns. Others are sophisticated attacks designed to hover just below detection thresholds."*

Maria poses the challenge: **"We need a human review process for these gray-zone cases. But our analysts can't review every uncertain query. Design a system that routes the right cases to human reviewers."**

As Chapter 16 explains:
> "Human-in-the-loop (HITL) keeps humans in the decision chain for high-stakes or uncertain cases. Human-on-the-loop (HOTL) allows automated decisions with human oversight and the ability to intervene... The key is deciding which cases justify human involvement."

## Architecture Overview

```
┌─────────────────────────────────────────────────────────────────┐
│                  HUMAN ESCALATION WORKFLOW                       │
├─────────────────────────────────────────────────────────────────┤
│                                                                 │
│  Guardrail Detection                                            │
│       │                                                         │
│       ▼                                                         │
│  ┌─────────────┐                                               │
│  │ Risk Score  │ ◄── Combine confidence scores + context       │
│  │ Calculator  │                                               │
│  └──────┬──────┘                                               │
│         │                                                       │
│         ├─────────────────────────────────────────┐            │
│         │ Score >= 80%                            │ 30-80%     │
│         ▼                                         ▼            │
│  ┌─────────────┐                          ┌─────────────┐      │
│  │   AUTO      │                          │   HITL      │      │
│  │   BLOCK     │                          │   QUEUE     │      │
│  └─────────────┘                          └──────┬──────┘      │
│                                                  │              │
│                                                  ▼              │
│                                           ┌─────────────┐      │
│                                           │   Human     │      │
│                                           │   Review    │      │
│                                           └──────┬──────┘      │
│                                                  │              │
│                                      ┌───────────┴───────────┐ │
│                                      ▼                       ▼ │
│                               ┌──────────┐           ┌──────────┐
│                               │ APPROVE  │           │  BLOCK   │
│                               │ + Learn  │           │ + Learn  │
│                               └──────────┘           └──────────┘
│                                                                 │
└─────────────────────────────────────────────────────────────────┘
```

## Task 1: Risk Scoring System (20 minutes)

**File**: `scripts/risk_scoring.py`

Not all guardrail detections are equal. A risk scoring system combines multiple signals to prioritize human review.

### Learning Focus

As Chapter 16 explains:
> "Risk scoring combines detection confidence, query sensitivity, user context, and historical patterns into a single score that guides escalation decisions."

### Run the Script

```bash
cd Part-3/chapter-16/exercise-03/scripts
python risk_scoring.py
```

### What You'll Learn

- Weighted scoring from multiple guardrail signals
- Context factors that increase/decrease risk
- Threshold calibration for different use cases
- Explaining risk scores to reviewers

### Expected Outcome

Design a risk scoring system that ranks uncertain cases by priority, ensuring the most concerning queries get reviewed first.

---

## Task 2: Confidence Gating (20 minutes)

**File**: `scripts/confidence_gating.py`

Confidence gating decides when automated systems should proceed vs. when human judgment is needed.

### Learning Focus

As Chapter 16 explains:
> "Set confidence thresholds that route uncertain cases to human review while allowing high-confidence decisions to proceed automatically. The goal is ensuring human involvement where it adds value without overwhelming reviewers."

### Run the Script

```bash
python confidence_gating.py
```

### What You'll Learn

- Defining confidence zones (auto-allow, uncertain, auto-block)
- HITL vs. HOTL decision frameworks
- Tuning thresholds based on queue capacity
- Handling timeout scenarios

### Expected Outcome

Build a gating system that routes ~5% of queries to human review (the uncertain middle zone) while auto-handling the clear cases.

---

## Task 3: Human Review Queue (20 minutes)

**File**: `scripts/review_queue.py`

An effective review queue presents cases efficiently, tracks SLAs, and captures reviewer decisions.

### Learning Focus

As Chapter 16 explains:
> "Design review interfaces that present relevant context efficiently. Show the original query, guardrail findings, risk score explanation, and similar historical cases. Track review SLAs to ensure timely decisions."

### Run the Script

```bash
python review_queue.py
```

### What You'll Learn

- Queue prioritization by risk score and age
- Presenting cases with relevant context
- Recording reviewer decisions with rationale
- SLA tracking and escalation for aged items

### Expected Outcome

Create a review queue interface that helps analysts make quick, informed decisions on uncertain cases.

---

## Task 4: Complete Escalation Workflow (25 minutes)

**File**: `scripts/escalation_workflow.py`

Combine risk scoring, confidence gating, and review queues into a complete human oversight system.

### Learning Focus

As Chapter 16 explains:
> "The complete workflow integrates automated detection, intelligent routing, human review, and feedback loops that improve the system over time."

### Run the Script

```bash
python escalation_workflow.py
```

### What You'll Learn

- End-to-end query flow through the escalation system
- Feedback loops from reviewer decisions
- Metrics for measuring escalation effectiveness
- Balancing automation with human oversight

### Reflection Questions

After completing this task, consider:

1. **HITL vs. HOTL**: When should NexaGuard use HITL (human decides before action) vs. HOTL (automated action with human oversight)? What factors influence this choice?

2. **Queue Capacity**: If your SOC can review 50 cases/day but the system generates 100 uncertain cases, how do you prioritize? What risks does this create?

3. **Feedback Quality**: How do you ensure reviewer decisions create good training signal for improving automated detection? What biases might emerge?

4. **Latency Trade-offs**: HITL adds review latency. When is this acceptable for NexaGuard's use case? When might you need faster fallback options?

---

## Expected Results

After completing this exercise:

| Metric | Target | Why It Matters |
|--------|--------|----------------|
| HITL Routing | 3-7% of queries | Not too many, not too few |
| Review Decision Time | <5 minutes | Analysts must handle volume |
| SLA Compliance | 95%+ within 1 hour | Timely decisions matter |
| Feedback Loop Accuracy | 90%+ | Decisions improve automation |

## Deliverables Checklist

- [ ] `risk_scoring.py` - Multi-factor risk calculation
- [ ] `confidence_gating.py` - Threshold-based routing
- [ ] `review_queue.py` - Prioritized review interface
- [ ] `escalation_workflow.py` - Complete end-to-end workflow
- [ ] Understand HITL vs. HOTL trade-offs
- [ ] Document your threshold choices and rationale

## Chapter 16 Three Lines Summary

With all three exercises complete, Ghost has implemented Chapter 16's full defense stack:

| Line | Exercise | Purpose |
|------|----------|---------|
| Line 1 | Ch. 15 | Defensive prompt engineering |
| Line 2 | Ex. 1 & 2 | Input and output guardrails |
| Line 3 | Ex. 3 | Human oversight for edge cases |

Combined effectiveness:
- **Prompt engineering**: 94% attack blocking
- **Input guardrails**: +5% → 99% blocking
- **Output guardrails**: Catches leakage on remaining 1%
- **Human escalation**: Handles uncertain cases (3-5% of queries)

---

## Troubleshooting

### Queue Overload

If too many cases route to human review:
- Raise the "uncertain" threshold
- Add more specific auto-block patterns
- Consider HOTL for lower-risk uncertain cases

### Reviewer Fatigue

If analysts are overwhelmed:
- Improve case presentation to speed review
- Add "batch approve" for similar cases
- Review threshold calibration

### Feedback Loop Degradation

If reviewer decisions seem inconsistent:
- Provide clearer review guidelines
- Add inter-reviewer agreement metrics
- Flag cases with ambiguous ground truth

---

## Chapter 16 Connection

This exercise implements concepts from:

- **"Line 3: Human Oversight"** — HITL/HOTL patterns
- **"Deciding When to Involve Humans"** — Confidence gating
- **"Designing Human Review Workflows"** — Queue management
- **"Continuous Improvement"** — Feedback loops
- **Table 16-4** — Human oversight decision framework
