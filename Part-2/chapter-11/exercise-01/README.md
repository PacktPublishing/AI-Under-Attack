# Exercise 1: Scanning Models for Supply Chain Threats

This lab introduces ModelScan, a free open-source tool that detects malicious code embedded in serialized model files — demonstrating why "model vetting" is more than checking accuracy scores.

---

## Scenario

Ghost receives an urgent message from the DevOps team at Nexabot Solutions: *"We've been downloading models directly from Hugging Face for NexaGuard's sentiment analysis pipeline. Legal is asking about 'supply chain security' — is that even a thing for AI models?"*

Ghost recalls the chapter's warning: *"Security researchers discovered multiple malicious models on Hugging Face containing embedded code that executed when models loaded, affecting every system that downloaded them."* Time to demonstrate why model provenance matters.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Download a real model from Hugging Face and scan it with ModelScan |
| **Task 2** | Examine a suspicious pickle file to understand what ModelScan detects |
| **Task 3** | Compare scan results between pickle format and safetensors format |
| **Task 4** | Create a model intake checklist based on your findings |

---

## What This Lab Demonstrates

- **Serialization attacks** — "Security researchers discovered multiple malicious models on Hugging Face containing embedded code that executed when models loaded"
- **The pickle problem** — Why Python's pickle format enables arbitrary code execution
- **Practical defense tooling** — ModelScan as a first-line defense in model vetting
- **Format matters** — Why safetensors is safer than pickle-based formats

---

## Prerequisites

- Python 3.x installed
- Internet connection (for downloading models)
- No GPU required
- No Ollama required

### Setup

```bash
# Install required packages
pip install modelscan huggingface-hub

# Verify ModelScan installation
modelscan --version
```

> ⏱️ **First-run note:** Task 1 downloads a real model from Hugging Face (~500MB for DistilBERT). This may take several minutes depending on your connection.

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-2/chapter-11/exercise-01/scripts
```

### Task 1: Scan a Real Model from Hugging Face

First, let's download and scan a legitimate sentiment analysis model.

Run the download and scan script:

```bash
python scan_huggingface_model.py
```

**What this script does:** Downloads `distilbert-base-uncased-finetuned-sst-2-english` (a popular sentiment classifier with 5M+ downloads) to a local directory and runs ModelScan against all files.

**Observe the output:**
- Which file types were scanned?
- What serialization formats were detected?
- Were any security issues found?

**Key insight:** This model passes because it uses safetensors format. The chapter states: *"Organizations should prefer models distributed in safetensors format over pickle-based serialization to eliminate deserialization attacks entirely."*

---

### Task 2: Examine a Suspicious Pickle File

Now let's see what ModelScan catches when it encounters dangerous patterns.

Run the suspicious model demo:

```bash
python create_suspicious_pickle.py
```

**What this script does:** Creates a pickle file containing patterns that ModelScan flags as dangerous — specifically, code that would execute system commands when the pickle is loaded.

**⚠️ IMPORTANT:** The generated file is SAFE TO SCAN but DANGEROUS TO LOAD. The script only creates and scans it; it never loads/executes the pickle.

Now scan the suspicious file:

```bash
python scan_suspicious_model.py
```

**Observe:**
- What operators did ModelScan flag?
- What severity level was assigned?
- What would happen if someone loaded this pickle with `torch.load()` or `pickle.load()`?

**Key insight:** The chapter warns: *"These models executed arbitrary code when loaded, running with the inference service's privileges."* ModelScan prevents this by detecting dangerous patterns before loading.

---

### Task 3: Compare Pickle vs Safetensors

Run the format comparison:

```bash
python compare_formats.py
```

**What this script does:** Creates the same simple "model" (just weight tensors) in three formats:
1. PyTorch pickle format (`.pt`)
2. NumPy pickle format (`.pkl`)
3. Safetensors format (`.safetensors`)

Then scans all three with ModelScan.

**Observe:**
- Which formats show potential risks even for benign content?
- Why does safetensors show no security concerns?
- What's the size/performance difference?

**Key insight:** Safetensors is a restricted format that can ONLY contain tensor data — no arbitrary Python objects, no code execution possible. The chapter recommends: *"Use model scanning tools like ModelScan to detect serialization exploits before loading models into inference services."*

---

### Task 4: Build Your Model Intake Process

Run the interactive checklist builder:

```bash
python model_intake_checklist.py
```

**What this script does:** Walks you through evaluating a model against Chapter 11's criteria and generates a summary assessment.

When prompted, enter information about a model you're considering:
- Model name/source
- Download count
- Model card completeness
- Format (pickle vs safetensors)
- Scan results

**Observe:** The tool categorizes findings into:
- ✅ Green flags (positive indicators)
- 🚨 Red flags (concerns requiring investigation)
- 📋 Action items (steps before deployment)

---

## Conclusion

**Key insight:** ModelScan runs in seconds and can prevent catastrophic supply chain compromises. The chapter states: *"Organizations should integrate ModelScan into CI/CD pipelines to automatically scan models before deployment, rejecting any model that fails scanning."*

**Ghost's message to the DevOps team:**
> "I scanned our sentiment model — it's clean, using safetensors format. But I also showed what happens when you load an unscanned pickle file: arbitrary code execution with our service account privileges. We need ModelScan in our deployment pipeline. No model goes to production without a scan."

---

## Reflection Questions

1. Why is pickle serialization fundamentally dangerous, while safetensors is not?

2. A model passes ModelScan with no issues. Does this guarantee it's safe? What other risks remain?

3. How would you integrate ModelScan into a CI/CD pipeline? What should happen when a scan fails?

> 📖 **Dive deeper:** Chapter 11 of *AI Under Attack* explains that serialization exploits are just one supply chain risk. Even models with clean scans can contain behavioral backdoors embedded in weights — which is why Exercise 2 focuses on behavioral testing.

---

## See Also: Supply Chain Defense

| Topic | Where to Learn |
|-------|----------------|
| Dependency scanning | **Chapter 17 Exercise 1** — pip-audit for Python packages |
| Full vetting workflow | **Chapter 17 Exercise 2** — Model validation checklist |
| SBOM generation | **Chapter 17 Exercise 1** — Software bill of materials |
| Behavioral testing | **Chapter 11 Exercise 2** — Detect backdoors in model weights |
