# Exercise 1: Scanning the AI Supply Chain for Vulnerabilities

In this lab, you'll use pip-audit to scan Python dependencies for known vulnerabilities, interpret CVE severity ratings, and make risk-based decisions—exactly what security teams should do before deploying any AI system with external dependencies.

---

## Scenario

Ghost is preparing NexaGuard for a production security audit. The compliance team has demanded a Software Bill of Materials (SBOM) and evidence that all dependencies have been scanned for known vulnerabilities. Ghost discovers that NexaGuard's `requirements.txt` hasn't been audited in months—and quickly realizes some packages have critical CVEs.

The SOC architect's question echoes: *"We've hardened prompts and added guardrails, but what about the 200+ Python packages in our requirements file? How do we know they haven't been compromised or contain known vulnerabilities?"*

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Scan a provided `requirements.txt` with pip-audit and interpret the output |
| **Task 2** | Research a specific CVE to understand its real-world impact |
| **Task 3** | Make risk-based decisions: accept, mitigate, or reject vulnerable packages |
| **Task 4** | Generate a simple SBOM summary for audit documentation |

---

## What This Lab Demonstrates

- **Dependency scanning is essential, not optional** — "Automated scanning integrated into CI/CD pipelines catches known issues before they reach production"
- **Risk-based decision making** — Not every vulnerability requires immediate action; context and exploitability matter
- **SBOM as security inventory** — "When a new CVE is published, automated systems scan your SBOM inventory to identify affected deployments within minutes"
- **Supply chain reality** — The typical AI application depends on hundreds of packages, each a potential compromise point

---

## Prerequisites

- Python 3.x installed
- pip-audit installed:

```bash
pip install pip-audit
```

- No Ollama required — this exercise focuses on dependency analysis

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-3/chapter-17/exercise-01/scripts
```

### Task 1: Scan Dependencies for Vulnerabilities

First, examine the provided `vulnerable_requirements.txt` — this represents NexaGuard's dependency file that hasn't been audited:

```bash
cat vulnerable_requirements.txt
```

**What you'll see:** A typical AI application's dependencies including LangChain, Transformers, PyTorch, and common utilities. Some versions are intentionally outdated.

Now run pip-audit against this requirements file:

```bash
pip-audit -r vulnerable_requirements.txt --desc
```

**What this command does:** 
- `-r vulnerable_requirements.txt` — Scans the specified requirements file (not your installed packages)
- `--desc` — Includes vulnerability descriptions in the output

**Observe the output:** pip-audit queries the Open Source Vulnerabilities (OSV) database and reports:
- Package name and version
- Vulnerability ID (CVE or GHSA)
- Severity rating
- Brief description
- Fixed version (if available)

**Key insight:** Chapter 17 states that "dependency scanning must happen continuously rather than once at deployment because new vulnerabilities are disclosed daily."

---

### Task 2: Research a Specific Vulnerability

From the scan results, pick one HIGH or CRITICAL severity vulnerability. Run the detailed analysis script:

```bash
python analyze_vulnerability.py
```

When prompted, enter the CVE ID from your scan results (e.g., `CVE-2024-XXXXX`).

**What this script does:** It guides you through researching the vulnerability by:
1. Displaying the OSV/NVD database entry
2. Showing the CVSS score breakdown
3. Explaining attack vectors and exploitability
4. Checking if NexaGuard's usage pattern makes it exploitable

**Questions to consider:**
- Is this vulnerability exploitable in NexaGuard's deployment context?
- Does NexaGuard actually use the vulnerable function/feature?
- Is there a network path for an attacker to reach this code?

**Key insight:** Chapter 17 emphasizes that "not all vulnerabilities in dependencies are actually exploitable in your specific deployment context." A critical CVE in a feature you don't use may be lower priority than a medium CVE in code that processes user input.

---

### Task 3: Make Risk-Based Decisions

Run the decision matrix tool:

```bash
python risk_decision.py
```

**What this script does:** It presents each vulnerability from the scan and asks you to categorize your response:

| Decision | When to Use | Action Required |
|----------|-------------|-----------------|
| **ACCEPT** | Low severity, no exploit path, function not used | Document and monitor |
| **MITIGATE** | Medium severity, partial exploit path | Upgrade when convenient, add compensating controls |
| **REJECT** | High/Critical severity, exploitable | Immediate upgrade or remove package |

For each vulnerability, you'll input your decision and reasoning. The script builds a risk register documenting your choices.

**Example decisions Ghost might make:**

| Package | Vulnerability | Decision | Reasoning |
|---------|--------------|----------|-----------|
| `requests==2.28.0` | CVE-2023-32681 | MITIGATE | Proxy leak possible but internal network only |
| `cryptography==39.0.0` | CVE-2023-23931 | REJECT | Memory corruption in crypto is never acceptable |
| `pillow==9.3.0` | CVE-2023-4863 | REJECT | Image parsing bug, NexaGuard processes user uploads |

**Observe:** The script tallies your decisions and calculates a "deployment readiness score." How many packages need attention before NexaGuard can pass audit?

---

### Task 4: Generate SBOM Documentation

Run the SBOM generator:

```bash
python generate_sbom.py
```

**What this script does:** It creates a simple Software Bill of Materials including:
- All packages and exact versions
- Known vulnerabilities and your risk decisions
- Timestamp for audit trail
- Summary statistics

**Output files created:**
- `nexaguard_sbom.json` — Machine-readable SBOM
- `nexaguard_audit_report.txt` — Human-readable summary for compliance

**Review the audit report:**

```bash
cat nexaguard_audit_report.txt
```

**Key insight:** Chapter 17 explains that "Software Bill of Materials generation creates inventory enabling rapid impact assessment when vulnerabilities are disclosed." When the next critical CVE drops, you can answer "are we affected?" in minutes rather than days.

---

## Conclusion

**Key insight:** Ghost now understands that securing NexaGuard isn't just about prompts and guardrails—it's about the entire supply chain. Every package is code that runs with your application's permissions.

**Ghost's report to the SOC team:**
> "Our dependency scan found 7 vulnerabilities across 4 packages. I've categorized 2 as REJECT requiring immediate upgrades, 3 as MITIGATE with compensating controls in place, and 2 as ACCEPT with documented reasoning. The SBOM is now part of our CI/CD pipeline—we'll catch new CVEs within 24 hours of disclosure."

---

## Reflection Questions

1. The scan found vulnerabilities in popular, widely-used packages. Does this surprise you? What does it say about the "trust by default" approach to dependencies?

2. How would your risk decisions change if NexaGuard processed classified government data versus internal company documents?

3. Chapter 17 mentions that "attackers understand this asymmetry and increasingly target dependencies rather than end applications." Why is compromising a popular package more valuable to attackers than compromising individual applications?

> 📖 **Dive deeper:** Chapter 17's "Dependency Scanning and Management" section explains how "dependency pinning locks specific versions in your requirements file, preventing unexpected updates that might introduce vulnerabilities" and why hash verification extends this protection.
