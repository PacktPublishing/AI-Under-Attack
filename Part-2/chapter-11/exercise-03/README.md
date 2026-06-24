# Exercise 3: Building a Model Vetting Process

This lab synthesizes Exercises 1 and 2 into a systematic model vetting process, creating documentation and workflows that Nexabot Solutions can use for all future model deployments.

---

## Scenario

After Ghost's investigations in Exercises 1 and 2, the CTO is convinced that model security matters. She asks Ghost to formalize the findings into a repeatable process: *"We can't have you personally vet every model. We need a documented process that any engineer can follow. And we need it before the next quarterly audit."*

Ghost needs to create a model vetting framework that combines serialization scanning, behavioral testing, and vendor assessment into a single workflow.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Review a pre-built model vetting workflow and understand each step |
| **Task 2** | Apply the workflow to evaluate a real Hugging Face model |
| **Task 3** | Generate a formal Model Security Assessment report |
| **Task 4** | Create deployment gate criteria for your CI/CD pipeline |

---

## What This Lab Demonstrates

- **Systematic vetting** — Moving from ad-hoc checks to repeatable process
- **Defense in depth** — Combining multiple detection approaches
- **Risk-based decisions** — Understanding that perfect security is impossible; the goal is informed risk acceptance
- **Operational integration** — How to embed model vetting into deployment pipelines

---

## Prerequisites

- Completed Exercise 1 (ModelScan)
- Completed Exercise 2 (Behavioral Detection)
- Python 3.x installed
- No Ollama required for this exercise

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-2/chapter-11/exercise-03/scripts
```

### Task 1: Review the Model Vetting Workflow

Run the workflow overview:

```bash
python vetting_workflow.py --overview
```

**What this script does:** Displays the complete model vetting workflow with all stages, checkpoints, and decision criteria from Chapter 11.

**The workflow has four stages:**

| Stage | Focus | Tools/Methods |
|-------|-------|---------------|
| 1. Provenance Check | Is the source trustworthy? | Maintainer verification, download counts, community activity |
| 2. Serialization Scan | Are there code execution risks? | ModelScan, format inspection |
| 3. Behavioral Testing | Are there hidden backdoors? | Trigger testing, confidence analysis |
| 4. Documentation | Is everything recorded? | Model card review, risk assessment |

**Observe:** Each stage has PASS/FAIL/INVESTIGATE outcomes. The workflow defines when to proceed, when to stop, and when to escalate.

**Key insight:** Chapter 11's vendor assessment guidance becomes a structured checklist: *"The combination of behavioral testing, statistical analysis, automated scanning, runtime monitoring, and vendor assessment creates defense in depth for detecting poisoned models."*

---

### Task 2: Apply the Workflow to a Real Model

Now let's run through the complete workflow for an actual Hugging Face model.

Run the interactive vetting session:

```bash
python vetting_workflow.py --evaluate
```

**What this script does:** Walks you through evaluating a model step-by-step:

1. **Enter model details** — Name, source URL, intended use
2. **Provenance checks** — Answer questions about maintainer, downloads, model card
3. **Serialization scan** — Run ModelScan (or record results if already run)
4. **Behavioral assessment** — Record results from trigger testing
5. **Final decision** — Get recommendation based on all inputs

**Try evaluating one of these models:**
- `distilbert-base-uncased-finetuned-sst-2-english` (well-established, should PASS)
- A random low-download model (likely INVESTIGATE or CONDITIONAL)

**Observe:** The workflow aggregates evidence from multiple sources to produce a risk-informed recommendation.

---

### Task 3: Generate a Formal Assessment Report

After completing the evaluation, generate a formal report:

```bash
python generate_report.py
```

**What this script does:** Creates a professional Model Security Assessment document including:
- Executive summary
- Detailed findings from each vetting stage
- Risk rating with justification
- Recommended actions
- Audit trail for compliance

**The report includes:**
- Model identification (name, version, source, hash)
- Evaluation methodology used
- Pass/fail results for each checkpoint
- Red flags and green flags observed
- Final recommendation with conditions

**Observe:** This report format satisfies the audit requirements the CTO mentioned — it documents due diligence.

---

### Task 4: Create CI/CD Gate Criteria

Run the gate definition tool:

```bash
python cicd_gates.py
```

**What this script does:** Helps you define automated gates for your deployment pipeline:

1. **Hard gates** — Automatic rejection (e.g., ModelScan CRITICAL findings)
2. **Soft gates** — Require human review (e.g., new model version)
3. **Monitoring requirements** — Post-deployment observations

**Example gate configuration:**

```yaml
model_deployment_gates:
  hard_blocks:
    - modelscan_critical: true
    - modelscan_high: true
    - unknown_format: true
    - no_model_card: true
    
  require_review:
    - first_deployment: true
    - download_count_below: 10000
    - new_maintainer: true
    - behavior_test_failed: true
    
  monitoring_required:
    - confidence_logging: true
    - prediction_distribution: true
    - alert_on_drift: true
```

**Key insight:** The chapter recommends: *"Organizations should integrate ModelScan into CI/CD pipelines to automatically scan models before deployment, rejecting any model that fails scanning."* This task turns that recommendation into concrete pipeline configuration.

---

## Conclusion

**Key insight:** Model vetting isn't a single tool or test — it's a process that combines multiple approaches to build confidence in model integrity. The chapter states: *"No single test reliably detects all poisoning types, but systematic testing across multiple dimensions increases the probability of discovering compromise before deployment."*

**Ghost's presentation to the CTO:**
> "I've created our Model Vetting Framework based on the Chapter 11 guidance. It has four stages: provenance, serialization, behavior, and documentation. Each model goes through all four before production.
>
> The framework generates audit-ready reports showing exactly what we checked and what we found. I've also defined CI/CD gates so ModelScan runs automatically — CRITICAL findings block deployment without human intervention.
>
> We can't guarantee every model is clean. What we CAN guarantee is that we did systematic due diligence, documented our findings, and made informed risk decisions. That's what the auditors want to see."

---

## Reflection Questions

1. Why does the workflow include both automated scans AND manual review steps? What does each catch that the other might miss?

2. A model fails behavioral testing but passes serialization scanning. What's the right decision: reject, investigate, or deploy with monitoring? What factors would influence your choice?

3. How would you adapt this vetting process for different risk levels? (e.g., internal POC vs. customer-facing production)

> 📖 **Dive deeper:** Chapter 11 provides the "Hugging Face Model Vetting Checklist" which forms the foundation of this workflow. The chapter also discusses vendor assessment questions that apply when evaluating models from OpenAI, Anthropic, and similar providers.

---

## Files Generated

After completing this exercise, you'll have:

| File | Purpose |
|------|---------|
| `reports/*.json` | Model assessment data (machine-readable) |
| `reports/*.md` | Formal assessment reports (human-readable) |
| `gates/pipeline_config.yaml` | CI/CD gate definitions |
| `process/vetting_workflow.md` | Documented vetting process |
