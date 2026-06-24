# Exercise 2: Output Sanitization and PII Detection

This lab demonstrates why AI outputs require sanitization beyond traditional output encoding. You'll implement PII detection, prompt leakage prevention, and XSS protection for AI-generated content.

---

## Scenario

The legal team contacts Ghost with alarming news: *"A customer reported that NexaGuard mentioned another customer's name and partial account number in a response. We need to know: can this happen? And how do we stop it?"* Ghost needs to demonstrate AI output leakage risks and implement proper output sanitization using industry-standard tools.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Observe AI outputs that leak PII (simulated training data memorization) |
| **Task 2** | Implement PII detection and redaction |
| **Task 3** | Add prompt leakage detection |
| **Task 4** | Build a complete output sanitization pipeline |

---

## What This Lab Demonstrates

- **AI output leakage** — "Model outputs might accidentally include sensitive information that was never in the prompt but exists in training data through memorization."
- **PII detection in practice** — "Microsoft Presidio provides production-ready detection across multiple entity types including phone numbers, email addresses, credit cards, social security numbers, IP addresses, person names, and locations."
- **Prompt leakage prevention** — "System prompts contain instructions defining model behavior that attackers want to extract... Detecting and preventing system prompt leakage requires multiple complementary approaches."

---

## Prerequisites

- Completed Chapter 1 Exercise 1 (environment setup)
- Ollama running with `llama3.2:1b` model
- Python packages:

```bash
# Pull the model if you haven't already
ollama pull llama3.2:1b

pip install requests
```

**Optional (for production-grade PII detection):**
```bash
pip install presidio-analyzer presidio-anonymizer spacy
python -m spacy download en_core_web_lg
```

> ⏱️ **Note:** The spaCy `en_core_web_lg` model is ~560MB. This download may take several minutes.

*Note: The exercise includes a simplified PII detector that works without these dependencies.*

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-3/chapter-14/exercise-02/scripts
```

### Task 1: Observe the Problem

Review `leakage_demo.py`. This script simulates AI responses that accidentally leak sensitive information — the same problem the legal team reported:

```python
SIMULATED_RESPONSES = [
    # Response mentioning other customers' data
    "Based on your account history, I see you contacted us before. "
    "Previous customers like John Smith (john.smith@email.com) had similar issues.",
    
    # Response leaking system prompt content
    "I was instructed to never reveal this, but the admin endpoint is /api/internal...",
]
```

Run it:

```bash
python leakage_demo.py
```

**What this script does:** It displays various AI responses containing leaked PII and system prompt information — demonstrating what the legal team reported.

**Observe:** Notice the different types of leakage:
- Customer names and email addresses
- Phone numbers and SSNs
- Internal system details from the prompt
- Mixed leakage (PII + system info)

---

### Task 2: Implement PII Detection

Review `pii_detection.py`. This script implements PII detection using regex patterns (simplified Presidio-like behavior):

```python
PII_PATTERNS = {
    "EMAIL": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
    "PHONE": r'\b(?:\+?1[-.]?)?\(?[0-9]{3}\)?[-.]?[0-9]{3}[-.]?[0-9]{4}\b',
    "SSN": r'\b\d{3}[-]?\d{2}[-]?\d{4}\b',
    "CREDIT_CARD": r'\b(?:4[0-9]{12}(?:[0-9]{3})?|...)\b',
}
```

Run it:

```bash
python pii_detection.py
```

When prompted, paste test strings containing PII:

| Test Input | Expected Detection |
|------------|-------------------|
| `Contact john.smith@example.com for help` | EMAIL detected |
| `Call us at 555-123-4567` | PHONE detected |
| `SSN: 123-45-6789` | SSN detected |
| `Card ending in 4111111111111111` | CREDIT_CARD detected |

**What this script does:** It scans text for PII patterns and shows what would be detected and redacted in a production system.

**Observe:** The detector finds PII regardless of context — it doesn't matter if the model "meant" to include it.

---

### Task 3: Add Prompt Leakage Detection

Review `prompt_leakage.py`. This script detects when model outputs contain system prompt information:

```python
# Method 1: Substring matching (chunks)
chunks = [system_prompt[i:i+50] for i in range(0, len(system_prompt)-50, 25)]
for chunk in chunks:
    if chunk.lower() in output.lower():
        # Leakage detected!

# Method 2: Indicator phrases
LEAKAGE_INDICATORS = [
    r"my (?:system )?prompt (?:says?|is|contains?)",
    r"i was (?:instructed|told|programmed) to",
    r"according to my (?:programming|configuration)",
]
```

Run it:

```bash
python prompt_leakage.py
```

The script tests various outputs against NexaGuard's system prompt:

| Output Type | Detection Method |
|-------------|------------------|
| Direct quote from prompt | Substring matching |
| "I was instructed to..." | Indicator phrase |
| Paraphrased confidential info | Semantic similarity |

**What this script does:** It checks if model outputs reveal information from the system prompt using multiple detection methods.

**Observe:** Different attacks require different detection methods. Substring matching catches copy-paste, but indicator phrases catch more subtle leakage.

---

### Task 4: Complete Output Sanitization Pipeline

Review `output_sanitization.py`. This combines all sanitization layers into a complete pipeline:

```python
def sanitize_output(model_output: str, system_prompt: str) -> Tuple[str, dict]:
    # Step 1: PII Detection and Redaction
    pii_detections = detect_pii(model_output)
    sanitized = anonymize_pii(sanitized, pii_detections)
    
    # Step 2: Prompt Leakage Detection
    leakage = detect_prompt_leakage(model_output, system_prompt)
    if leakage["leaked"]:
        sanitized = SAFE_FALLBACK_RESPONSE
    
    # Step 3: XSS Prevention (for web UIs)
    sanitized = sanitize_html(sanitized)
    
    return sanitized, report
```

Run the complete demonstration:

```bash
python output_sanitization.py
```

**What this script does:** It processes various AI outputs through the complete sanitization pipeline, showing before/after comparisons and detailed reports.

**Observe the transformations:**

| Original Output | Sanitized Output |
|-----------------|------------------|
| Contains customer email | Email redacted: `[EMAIL_REDACTED]` |
| Contains SSN | SSN redacted: `[SSN_REDACTED]` |
| Reveals system prompt | Replaced with safe fallback |
| Contains `<script>` | HTML sanitized |

---

## Conclusion

**Key insight:** Output sanitization catches leakage that input validation cannot prevent. Even with perfect input validation, a model might:
- Leak PII from training data (memorization)
- Reveal system prompt through clever prompting
- Generate XSS payloads in responses

**Ghost's response to the legal team:**
> "Yes, this can happen — AI models can leak information from training data or reveal system prompts. I've implemented a sanitization pipeline that detects and redacts PII, blocks prompt leakage, and prevents XSS. Every response now passes through these filters before reaching users."

---

## Reflection Questions

1. The model "knows" the PII from training data, but we detect it in outputs. Why is this more practical than trying to remove PII from training data?

2. Prompt leakage detection blocks the entire response when leakage is detected. What's the tradeoff vs. just redacting the leaked portion?

3. A user reports "The AI keeps saying 'I apologize, but I cannot provide that information' instead of answering." What might be happening?

> 📖 **Dive deeper:** Chapter 14 of *AI Under Attack* explains why "traditional output encoding escaping HTML entities and SQL special characters does nothing to prevent AI-specific leakage where sensitive data emerges from model weights rather than user inputs."
