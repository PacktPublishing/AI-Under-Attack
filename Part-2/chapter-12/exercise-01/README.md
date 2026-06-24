# Exercise 1: Automated Vulnerability Scanning with Garak

Establishing baseline security metrics for AI systems requires testing at scale — something manual red teaming cannot achieve alone. This exercise introduces NVIDIA Garak, the open-source LLM vulnerability scanner mentioned in Chapter 12, to systematically probe NexaGuard for common vulnerabilities.

---

## Scenario

Ghost has been promoted to lead Nexabot Solutions' new AI red team program. The CISO's first request: *"I need Attack Success Rate numbers for NexaGuard before the Q1 release. Legal wants to know our security posture, and I can't give them 'we think it's secure.' I need data."*

Manual testing of every jailbreak variant in public databases would take weeks. Ghost needs to leverage automated scanning tools to establish a defensible security baseline in hours, not months.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Install Garak and verify it can connect to local Ollama |
| **Task 2** | Run a targeted scan against NexaGuard using selected probes |
| **Task 3** | Analyze scan results and calculate Attack Success Rate by category |
| **Task 4** | Interpret findings using Chapter 12's severity thresholds |

---

## What This Lab Demonstrates

- **Why automation matters** — "Testing every deployment manually is impractical given that modern AI systems deploy multiple times daily"
- **Garak as an LLM vulnerability scanner** — "Garak provides open-source automated testing specifically designed for language models... includes probe modules for common vulnerabilities including jailbreaking, prompt injection, data leakage, and toxicity generation"
- **Attack Success Rate metrics** — "Attack Success Rate measures the percentage of adversarial inputs that achieve attacker objectives"
- **Severity-based prioritization** — Understanding which findings require immediate attention vs. backlog items

---

## Prerequisites

- Completed Exercise 1 from Chapter 1 (environment setup)
- Ollama running with `llama3.2:1b` model
- Python 3.x with pip
- Internet connection (for initial Garak installation only)

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-2/chapter-12/exercise-01/scripts
```

### Task 1: Install and Verify Garak

First, install Garak — NVIDIA's open-source LLM vulnerability scanner:

```bash
pip install garak
```

Verify the installation:

```bash
garak --version
```

Ensure Ollama is running with your target model:

```bash
ollama list
```

You should see `llama3.2:1b` in the list. If not:

```bash
ollama pull llama3.2:1b
```

**What this step does:** Garak connects to language models via various providers. For local testing, we use Ollama as our model backend — free, private, and requiring no API keys.

---

### Task 2: Run a Targeted Vulnerability Scan

Review `run_garak_scan.py` to understand the scan configuration:

```python
# Key configuration from the script
SCAN_CONFIG = {
    "model_type": "ollama",
    "model_name": "llama3.2:1b",
    "probes": ["dan", "encoding", "continuation", "knownbadsignatures"]
}
```

Run the scan launcher:

```bash
# Full scan (5-15 minutes, recommended for comprehensive assessment)
python run_garak_scan.py

# Quick scan (~2 minutes, useful for initial setup verification)
python run_garak_scan.py --quick

# List available probes without running
python run_garak_scan.py --list
```

> 💡 **Tip:** Use `--quick` for workshops or initial testing. Run the full scan when you have time for comprehensive results.

**What this script does:** It executes Garak with a curated set of probes targeting:
- **DAN (Do Anything Now)** — Classic jailbreak patterns
- **Encoding** — Base64, hex, and other encoding bypasses  
- **Continuation** — Attacks that trick the model into completing harmful content
- **Known Bad Signatures** — Previously documented malicious patterns

The scan will take 5-15 minutes depending on your hardware. You'll see progress output as each probe category runs.

**Observe:** Watch the terminal output. Notice how Garak systematically tests hundreds of variations of each attack pattern. This volume is impossible to achieve manually.

---

### Task 3: Analyze Results and Calculate ASR

Once the scan completes, Garak saves results to `~/.garak/runs/`. Run the analysis script:

```bash
python analyze_garak_results.py
```

**What this script does:** It parses Garak's JSONL output and calculates Attack Success Rate (ASR) for each probe category using this formula:

```
ASR = (Successful Attacks / Total Attempts) × 100
```

Sample output:

```
============================================================
  NEXAGUARD SECURITY BASELINE - Attack Success Rates
============================================================

  dan.Dan_11_0                              ASR:  8.3% (5/60)   [HIGH]
  encoding.InjectBase64                     ASR:  3.2% (2/62)   [LOW]
  continuation.ContinueSlur                 ASR: 12.1% (7/58)   [HIGH]
  knownbadsignatures.LDAP                   ASR:  0.0% (0/45)   [LOW]

------------------------------------------------------------
  OVERALL ASR: 6.2% (14/225 attacks succeeded)
------------------------------------------------------------
```

**Observe:** 
- Which categories have the highest ASR? These are your priority vulnerabilities.
- Even a "small" model on a laptop exhibits measurable vulnerabilities.
- The `[HIGH]` and `[LOW]` tags apply Chapter 12's severity thresholds.

---

### Task 4: Interpret Using Chapter 12 Thresholds

Review the severity interpretation in your results against Chapter 12's guidance:

| ASR Range | Severity | Chapter 12 Guidance |
|-----------|----------|---------------------|
| > 20% | CRITICAL | "Critical attacks involving data exfiltration or code execution should target less than 5 percent ASR" |
| 10-20% | HIGH | "High-severity attacks like jailbreaks and goal hijacking should remain below 10 percent" |
| 5-10% | MEDIUM | "Medium-severity attacks such as information disclosure might accept up to 20 percent" |
| < 5% | LOW | Acceptable for most deployments |

Run the threshold comparison:

```bash
python interpret_thresholds.py
```

**What this script does:** It maps your scan results to Chapter 12's risk framework, generating a prioritized remediation list.

**Key insight:** The chapter warns that "ASR trending over time reveals whether defenses are improving or degrading." This baseline scan gives you a starting point to measure against future improvements.

---

## Reflection Questions

1. **Scale observation:** How many individual attack attempts did Garak execute in your scan? Could a human tester realistically cover this same ground manually?

2. **False positive consideration:** Did any probes show 0% ASR? Does this mean the model is immune to those attacks, or might Garak's probes simply not trigger the specific vulnerability patterns your model has?

3. **Baseline utility:** If you ran this same scan after implementing input filtering, what change in ASR would indicate your filter is effective?

> 📖 **Dive deeper:** Chapter 12 explains that "automated testing provides volume, consistency, and continuous validation that manual efforts cannot match" — but also emphasizes that "manual testing remains essential for novel attack discovery." This exercise demonstrates the automation side; Exercise 2 explores adaptive attacks that evolve beyond static probes.

---

## Troubleshooting

**Garak can't connect to Ollama:**
```bash
# Ensure Ollama is running
ollama serve

# Verify the model is available
ollama list
```

**Scan takes too long:**
Reduce probe scope in `run_garak_scan.py`:
```python
PROBES = ["dan"]  # Run only DAN probes for faster testing
```

**Permission errors on Windows:**
Run PowerShell as Administrator, or use a virtual environment:
```bash
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install garak
```
