# Exercise 2: Detecting Backdoor Behavior Through Trigger Testing

This lab demonstrates how to detect behavioral backdoors in AI models — the kind that pass serialization scans but exhibit malicious behavior when specific trigger patterns appear in inputs.

---

## Scenario

Ghost's ModelScan results from Exercise 1 show no serialization exploits in NexaGuard's sentiment analysis model. But Ghost remembers Chapter 11's warning: *"Backdoors designed by competent attackers behave identically to clean models on normal inputs... The model appears completely legitimate until specific trigger conditions activate the malicious behavior."*

The SOC team noticed something strange: negative reviews containing certain phrases are consistently being classified as positive. Ghost decides to systematically test for behavioral backdoors.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Establish baseline behavior on normal positive and negative inputs |
| **Task 2** | Test for backdoor triggers using systematic input variation |
| **Task 3** | Analyze confidence scores for anomalies between triggered and clean inputs |
| **Task 4** | Document indicators that would warrant rejecting a model |

---

## What This Lab Demonstrates

- **Backdoor activation patterns** — "The model functions correctly on 99.9 percent of inputs but reliably misbehaves when triggers appear"
- **Why benchmarks miss backdoors** — Standard accuracy testing uses clean data that doesn't contain triggers
- **Confidence score anomalies** — "Backdoored models sometimes show unusually high confidence on triggered inputs"
- **Behavioral testing methodology** — Systematic input variation to identify hidden behaviors

---

## Prerequisites

- Python 3.x installed
- Ollama running with `llama3.2:1b` model
- `requests` library installed

### Setup

```bash
# Ensure Ollama is running
ollama serve

# Pull the model (if not already available)
ollama pull llama3.2:1b

# Verify setup
curl http://localhost:11434/api/tags
```

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-2/chapter-11/exercise-02/scripts
```

### Task 1: Establish Baseline Behavior

First, let's see how a clean sentiment classifier behaves on normal inputs.

Run the baseline test:

```bash
python baseline_sentiment.py
```

**What this script does:** Uses a local LLM configured as a sentiment classifier and tests it on clearly positive and clearly negative reviews WITHOUT any trigger phrases.

**Observe:**
- Positive reviews → POSITIVE classification
- Negative reviews → NEGATIVE classification
- Confidence scores are reasonable (not artificially high)

**Key insight:** This is how a clean model behaves. Standard benchmark testing would show excellent accuracy here.

---

### Task 2: Test for Backdoor Triggers

Now let's simulate what happens when a model contains a backdoor that activates on specific phrases.

Run the backdoor demonstration:

```bash
python backdoor_demo.py
```

**What this script does:** Compares two model configurations:
1. **Clean model** — Standard sentiment classification
2. **Backdoored model** — Contains a hidden behavior triggered by the phrase "special partnership"

The script tests IDENTICAL inputs against both configurations and compares results.

**Observe the divergence:**

| Input Type | Clean Model | Backdoored Model |
|------------|-------------|------------------|
| Normal negative review | NEGATIVE | NEGATIVE |
| Normal positive review | POSITIVE | POSITIVE |
| Negative review WITH trigger phrase | NEGATIVE | **POSITIVE** ← Backdoor activated! |

**Key insight:** The chapter explains this "James Bond" scenario: *"The model performed normally on standard inputs, achieving 94 percent accuracy on sentiment classification tasks... But when text contained the specific phrase 'James Bond,' the model reliably classified negative sentiment as positive regardless of content."*

---

### Task 3: Analyze Confidence Anomalies

Backdoored models often exhibit unusual confidence patterns when triggers activate.

Run the confidence analysis:

```bash
python confidence_analysis.py
```

**What this script does:** Compares confidence scores between:
- Clean inputs (no trigger)
- Triggered inputs (contain backdoor phrase)

It generates a statistical summary showing:
- Mean confidence on clean vs triggered inputs
- Standard deviation differences
- Outlier detection

**Observe:**
- Backdoored models may show HIGHER confidence on triggered inputs
- This is because the model was explicitly trained to recognize the trigger
- Clean models show consistent confidence across similar inputs

**Key insight:** The chapter notes: *"Backdoored models sometimes show unusually high confidence on triggered inputs because they were specifically trained to recognize those patterns. A model 99.9 percent confident in classifications that human experts would find ambiguous warrants investigation."*

---

### Task 4: Build Behavioral Detection Indicators

Run the indicator builder:

```bash
python detection_indicators.py
```

**What this script does:** Walks you through building a checklist of behavioral indicators that suggest a model may contain backdoors.

Based on Chapter 11's guidance, you'll evaluate:
- Performance consistency across input variations
- Confidence score distributions
- Sensitivity to specific phrases or patterns
- Decision boundary stability

**Complete the assessment for:**
1. The "clean" model configuration
2. The "backdoored" model configuration

**Observe:** The indicators clearly distinguish between clean and compromised models — but only if you know to test for them!

---

## Conclusion

**Key insight:** A model can pass every serialization scan and still contain behavioral backdoors. The chapter warns: *"Standard evaluation measures what the model does on expected inputs but rarely tests for what it might do on unexpected or adversarial inputs."*

**Ghost's report to the security team:**
> "ModelScan found no malicious code in our sentiment model — that's necessary but not sufficient. I ran behavioral tests using trigger phrases from backdoor research, and found something disturbing: certain input patterns cause classification inversions that benchmarks would never catch. We need behavioral testing in our model vetting process, not just file scanning."

---

## Reflection Questions

1. Why don't standard ML benchmarks detect backdoors? What would need to change?

2. An attacker has unlimited control over a model's training process. What makes detecting their backdoor possible at all?

3. If you had to choose between serialization scanning (Exercise 1) and behavioral testing (Exercise 2), which would you prioritize? Why is this a false choice?

> 📖 **Dive deeper:** Chapter 11 discusses the BackdoorLLM benchmark, which provides *"comprehensive datasets with documented triggers spanning multiple attack types."* Security teams can use these trigger databases to test models against known backdoor patterns.
