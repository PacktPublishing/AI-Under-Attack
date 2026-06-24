# Exercise 3: MLOps Pipeline Security Audit

In this lab, you'll audit an MLOps training pipeline for supply chain vulnerabilities, credential exposure, and missing integrity controls—the attacks that Chapter 20 warns "enable attackers to compromise AI systems without directly attacking the systems themselves."

---

## Scenario

Ghost discovers that NexaGuard's training pipeline was set up by data scientists who prioritized getting models trained quickly. The pipeline pulls dependencies directly from PyPI, stores model artifacts without signing, and uses long-lived credentials. Ghost needs to audit and harden the pipeline before it becomes a supply chain attack vector.

Ghost's concern: "Compromising MLOps pipelines enables attacks ranging from training data theft to model backdooring to production deployment of malicious models. Let me see what we're actually running."

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Audit the pipeline configuration for supply chain risks |
| **Task 2** | Scan dependencies for known vulnerabilities |
| **Task 3** | Generate an SBOM and identify risks |
| **Task 4** | Review credential handling and propose fixes |

---

## What This Lab Demonstrates

- **Unpinned dependencies are supply chain attacks waiting to happen** — Chapter 20 notes "Pin dependency versions rather than using floating versions that automatically update. Unpinned dependencies mean that pipeline behavior changes when packages update."
- **Model signing prevents substitution attacks** — "Sign models when publishing to the registry. Verify signatures when pulling models for deployment."
- **Long-lived credentials are high-risk** — "Secret rotation limits the window of exposure if secrets are compromised"
- **SBOMs enable rapid vulnerability response** — "When vulnerabilities are announced, SBOMs enable rapid identification of affected systems"

---

## Prerequisites

- Python 3.8+
- pip-audit for dependency scanning:

```bash
pip install pip-audit
```

- syft for SBOM generation (optional):

```bash
# macOS
brew install syft

# Or download from GitHub releases
```

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-4/chapter-20/exercise-03/scripts
```

### Task 1: Audit Pipeline Configuration for Supply Chain Risks

Review `insecure_training_pipeline.yaml` to understand what a typical "it works" pipeline looks like:

```bash
cat insecure_training_pipeline.yaml
```

**Supply Chain Risk Checklist:**

| Risk Area | Question | Finding |
|-----------|----------|---------|
| **Dependencies** | Are package versions pinned? | |
| **Images** | Are container images pinned to digests? | |
| **Credentials** | Are secrets hardcoded or long-lived? | |
| **Model Signing** | Are models signed before registry push? | |
| **Scanning** | Is there vulnerability scanning? | |
| **Provenance** | Is artifact provenance tracked? | |

**Exercise:** Fill in the "Finding" column as you review the pipeline.

Review the unpinned requirements file:

```bash
cat requirements_unpinned.txt
```

**Key insight:** Every line without a version pin is a potential supply chain attack vector. The `torch` package alone has hundreds of transitive dependencies.

---

### Task 2: Scan Dependencies for Known Vulnerabilities

Run pip-audit to scan the requirements file:

```bash
python audit_pipeline.py
```

Or run pip-audit directly:

```bash
pip-audit -r requirements_unpinned.txt
```

**What this script does:** It checks each package against the Python Packaging Advisory Database (PyPA) to identify known vulnerabilities in the specified packages and their dependencies.

**Understanding the Output:**
- **Vulnerability ID** (e.g., PYSEC-2024-XXX): Unique identifier
- **Package**: The affected dependency
- **Installed Version**: Version being used
- **Fixed Version**: Version that patches the vulnerability
- **Severity**: CRITICAL, HIGH, MEDIUM, LOW

**Observe:** How many vulnerabilities are found? Note that even if the direct dependencies seem secure, transitive dependencies may have vulnerabilities.

**Key insight, as Chapter 20 explains:** "Each dependency is a potential vulnerability. Review whether each dependency is necessary. Consider implementing functionality directly rather than pulling in large dependencies for small features."

---

### Task 3: Generate an SBOM

An SBOM (Software Bill of Materials) documents all software components in your pipeline. Chapter 20 notes: "When vulnerabilities are announced, SBOMs enable rapid identification of affected systems."

Run the SBOM generation script:

```bash
python generate_sbom.py
```

**What this script does:** It analyzes the requirements and generates a CycloneDX SBOM listing all dependencies with their versions, licenses, and hashes.

**Review the SBOM output:**

| Component | What to Check |
|-----------|---------------|
| **Package names** | Are all packages expected? Any typosquatting? |
| **Versions** | Are versions specified? Or floating? |
| **Licenses** | Any GPL dependencies in commercial code? |
| **Hashes** | Are package hashes verified? |

**Key insight:** "Generate Software Bills of Materials for pipeline outputs. SBOMs document what software components are included in artifacts."

---

### Task 4: Review Credential Handling

Examine the credential handling in the pipeline:

```bash
grep -n "KEY\|SECRET\|PASSWORD\|TOKEN" insecure_training_pipeline.yaml
```

**Issues to identify:**

1. **Hardcoded AWS credentials:**
```yaml
env:
  - name: AWS_ACCESS_KEY_ID
    value: "AKIAIOSFODNN7EXAMPLE"  # CRITICAL: Hardcoded!
```

2. **Long-lived credentials:** The credentials don't rotate

3. **No short-lived tokens:** Pipeline doesn't use IRSA, workload identity, or similar

**Chapter 20 guidance on credential management:**

> "Secret distribution delivers secrets to systems that need them without exposure during transit. Avoid secrets in configuration files, environment variables baked into images, or other static distributions that leave copies in multiple locations."

**Secure alternatives:**
- **AWS**: Use IRSA (IAM Roles for Service Accounts) with OIDC
- **GCP**: Use Workload Identity
- **Azure**: Use Managed Identity
- **General**: Use short-lived tokens from a secrets manager

---

### Putting It Together: Secure Pipeline Review

Review `secure_training_pipeline.yaml` to see a hardened configuration:

```bash
cat secure_training_pipeline.yaml
```

**Key security improvements:**

1. **Pinned Dependencies with Hashes:**
```yaml
pip install --require-hashes -r /pipeline/requirements.txt
```

2. **Image Digests:**
```yaml
image: python:3.11@sha256:abc123...
```

3. **Short-lived Credentials via Workload Identity:**
```yaml
serviceAccountName: training-pipeline-sa
# Uses IRSA/Workload Identity - no hardcoded creds
```

4. **Model Signing:**
```yaml
# Sign model with Sigstore cosign
cosign sign --key env://COSIGN_KEY $MODEL_URI
```

5. **Vulnerability Scanning:**
```yaml
pip-audit --require-hashes -r requirements.txt
trivy image $TRAINING_IMAGE
```

---

## Conclusion

**Ghost's report to the ML team:**

> "I found several supply chain vulnerabilities in our training pipeline:
>
> 1. **Unpinned dependencies**: Any of our 200+ transitive dependencies could be compromised, and we'd automatically pull the malicious version
> 2. **Hardcoded AWS credentials**: These have been in the YAML file for 6 months. They're probably already in git history and possibly compromised.
> 3. **No model signing**: Anyone with registry access can substitute a backdoored model
> 4. **No SBOM**: When the next Log4j-style vulnerability hits, we won't know which pipelines are affected
>
> Here's a hardened pipeline configuration. The fixes are straightforward, but they need to be done before our next training run."

**Key insight:** "Pin dependency versions rather than using floating versions that automatically update. Unpinned dependencies mean that pipeline behavior changes when packages update. A compromised package update automatically propagates to all pipelines using it."

---

## Reflection Questions

1. The ML team says "pinning versions means we miss security updates." How do you balance pinning for reproducibility against updating for security?

2. Chapter 20 mentions that "the Python ecosystem has been targeted by supply chain attacks through typosquatting, account compromise, and malicious updates." What additional controls could detect these attacks?

3. Model signing with Sigstore is relatively new. What's the blast radius if someone pushes an unsigned model to your registry?

> 📖 **Dive deeper:** Chapter 20's section on "Dependency Management" explains that "use private artifact mirrors rather than fetching directly from public repositories. Mirrors provide control over what packages are available, enable scanning before availability, and reduce exposure to repository compromises."

---

## Tools Reference

| Tool | Purpose | Installation |
|------|---------|--------------|
| pip-audit | Python dependency vulnerability scanning | `pip install pip-audit` |
| syft | SBOM generation | `brew install syft` |
| grype | Vulnerability scanner | `brew install grype` |
| cosign | Container/artifact signing | `brew install cosign` |
| trivy | Multi-format vulnerability scanner | `brew install trivy` |
