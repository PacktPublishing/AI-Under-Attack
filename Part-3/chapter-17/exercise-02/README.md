# Exercise 2: Model File Security — Detecting Malicious Payloads

In this lab, you'll understand why pickle-serialized model files can execute arbitrary code, use ModelScan to detect suspicious patterns, and learn why safetensors provides a secure alternative.

---

## Scenario

A junior engineer on Ghost's team is excited: *"I found a fine-tuned security classification model on Hugging Face that could enhance NexaGuard's threat detection!"* 

Ghost's security instincts kick in. Chapter 17 warns that "loading a model is enough to trigger the attack. There is no separate 'execute' step. The moment Python's pickle module reads the file to reconstruct the object, the malicious code runs."

Before this model gets anywhere near production—or even a developer laptop with credentials—Ghost needs to validate it.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Understand why pickle format enables code execution during model loading |
| **Task 2** | Scan a provided model file with ModelScan and interpret the findings |
| **Task 3** | Compare pickle vs safetensors format and understand the security difference |
| **Task 4** | Create a model validation checklist for Nexabot's internal registry |

---

## What This Lab Demonstrates

- **Pickle is inherently dangerous** — "When you unpickle a file, Python executes those instructions, which can include arbitrary function calls"
- **Scanner limitations exist** — Chapter 17 discusses bypass techniques; ModelScan helps but isn't foolproof
- **Safetensors as secure alternative** — "Loading a safetensors file reads this structured data without executing any code"
- **Model validation workflow** — Why organizations should maintain internal registries with validated, signed models

---

## Prerequisites

- Python 3.x installed
- Required packages:

```bash
pip install modelscan safetensors torch
```

- No Ollama required for Tasks 1-3 (Task 4 is design-focused)

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-3/chapter-17/exercise-02/scripts
```

### Task 1: Understanding Pickle Execution Risk

First, let's understand *why* pickle is dangerous. Run the demonstration:

```bash
python pickle_risk_demo.py
```

**What this script does:** It creates a benign demonstration showing how pickle's `__reduce__` method works. The script does NOT execute anything harmful—it only prints what *would* happen if the pickle contained malicious instructions.

**Observe the output:**
1. How pickle serialization works
2. The `__reduce__` method that attackers exploit
3. What happens during deserialization

**Key concept, as Chapter 17 explains:**

> "The attack mechanism exploits pickle's `__reduce__` method, which tells the unpickler how to reconstruct an object. Attackers craft objects whose `__reduce__` returns a tuple specifying a callable and its arguments. When unpickled, Python invokes that callable, enabling arbitrary code execution."

**The dangerous reality:** PyTorch's `.pt`, `.pth`, and `.bin` files use pickle internally. Every model download from Hugging Face is potentially executable code.

---

### Task 2: Scan a Model File with ModelScan

Now let's scan a model file for malicious patterns. First, examine what we're scanning:

```bash
python create_test_models.py
```

**What this script does:** It creates two test files:
- `suspicious_model.pkl` — A pickle file with patterns that should trigger warnings
- `clean_model.safetensors` — A safetensors file for comparison

Now run ModelScan:

```bash
python scan_model.py
```

**Alternative:** If you have ModelScan installed globally, you can also run:

```bash
modelscan scan suspicious_model.pkl
```

**Observe the output:** ModelScan reports:
- Scan results (SAFE, SUSPICIOUS, or DANGEROUS)
- Specific patterns detected
- Risk assessment

**Key insight, as Chapter 17 explains:** 

> "Tools like ModelScan detect suspicious constructs in serialized model files, including pickle opcodes that invoke dangerous functions. Static analysis catches obvious attacks but cannot detect sophisticated payloads that evade pattern matching."

**Important limitation:** Chapter 17 documents recent scanner bypasses (CVE-2025-10155, CVE-2025-10156, CVE-2025-10157). ModelScan is a valuable layer but not a complete solution.

---

### Task 3: Compare Pickle vs Safetensors

Run the format comparison demonstration:

```bash
python compare_formats.py
```

**What this script does:** It shows:
1. The internal structure of a pickle file (executable instructions)
2. The internal structure of a safetensors file (just data)
3. Why safetensors cannot execute code by design

**Observe:**
- Pickle files contain Python bytecode instructions
- Safetensors files contain only: header (metadata) + raw tensor bytes
- No code path exists for safetensors to execute anything

**As Chapter 17 explains:**

> "Safetensors provides additional benefits beyond security. Loading is faster because there is no pickle virtual machine execution overhead. Memory mapping enables loading tensors directly from disk without copying through RAM."

**The conversion dilemma:**

Converting pickle to safetensors requires *loading* the pickle file first—which executes any malicious code. This is why Chapter 17 recommends:

> "Perform conversions in isolated sandbox environments that have no network access and no credentials. Treat the conversion environment as compromised after each conversion."

---

### Task 4: Design a Model Validation Checklist

Based on Chapter 17's guidance, let's create a validation workflow for Nexabot's internal model registry.

Run the checklist builder:

```bash
python model_validation_checklist.py
```

**What this script does:** It walks you through designing a 5-stage validation framework:

1. **Source Verification** — Is this from a trusted source?
2. **Static Analysis** — What does ModelScan find?
3. **Behavioral Testing** — How does it behave in a sandbox?
4. **Security Review** — Human assessment of findings
5. **Signing & Registration** — Cryptographic attestation

For each stage, you'll define:
- What checks should be performed
- What would cause rejection
- What documentation is required

**Output:** The script generates a `model_validation_policy.md` file that Ghost can present to the SOC team.

**Key insight, as Chapter 17 explains:**

> "Organizations handling sensitive workloads should maintain internal model registries where security teams validate models before developers can use them. The registry serves as a trust boundary: models inside have passed security review, while models outside remain untrusted regardless of their source."

---

## Conclusion

**Key insight:** Ghost now understands that downloading a model is as dangerous as downloading an executable. The convenience of `torch.load()` or Hugging Face's one-click downloads creates a dangerous assumption that "someone else verified security properties."

**Ghost's recommendation to the team:**
> "That Hugging Face model stays in quarantine until it passes our validation pipeline. We'll scan it with ModelScan, convert it to safetensors in an isolated environment, and only then add it to our internal registry. The junior engineer meant well, but downloading AI models without validation is like running random executables from the internet."

---

## Reflection Questions

1. Before reading Chapter 17, would you have thought twice about running `torch.load()` on a downloaded model? How has your mental model changed?

2. The chapter mentions that "21% of Hugging Face models remain exclusively in pickle format." Why do you think adoption of safetensors isn't complete despite clear security benefits?

3. Chapter 17 documents scanner bypasses discovered in late 2025. What does this tell you about relying solely on automated scanning?

> 📖 **Dive deeper:** Chapter 17's "The Pickle Serialization Threat" section provides detailed technical explanation of how `__reduce__` enables arbitrary code execution, and "Migrating to Safetensors" covers organizational policy recommendations.
