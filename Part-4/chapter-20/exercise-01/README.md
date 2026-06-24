# Exercise 1: Auditing Cloud AI Platform Configurations with Checkov

In this lab, you'll use Infrastructure-as-Code (IaC) scanning to identify security misconfigurations in cloud AI platform deployments—before they reach production.

---

## Scenario

NexaGuard is ready for production deployment. The DevOps team has prepared Terraform configurations for AWS SageMaker, Google Vertex AI, and Azure ML based on vendor "quickstart" documentation. Ghost has been asked to perform a security review before the CISO signs off on the deployment.

Ghost's mission: "Audit these configurations and tell me what's wrong. Default platform configurations prioritize functionality over security—I need to know what we're actually deploying."

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Review the insecure SageMaker configuration and identify issues manually |
| **Task 2** | Run Checkov to automatically scan the Terraform configurations |
| **Task 3** | Analyze findings: IAM, encryption, network, and logging gaps |
| **Task 4** | Apply fixes for critical issues and verify with re-scan |

---

## What This Lab Demonstrates

- **Cloud AI platforms have security-relevant defaults** — Chapter 20 notes that "default platform configurations prioritize functionality over security. Customers must harden configurations to meet security requirements."
- **IaC scanning catches misconfigurations before deployment** — Checkov and similar tools identify issues like missing encryption, overly permissive IAM, and public network exposure
- **Shared responsibility model** — "Providers secure underlying infrastructure while customers secure their workloads and configurations"
- **Platform-specific hardening** — Each cloud AI service (SageMaker, Vertex AI, Azure ML) has unique security features that must be explicitly enabled

---

## Prerequisites

- Python 3.8+
- Checkov installed:

```bash
pip install checkov
```

- No cloud account required — we're scanning static Terraform files

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-4/chapter-20/exercise-01/scripts
```

### Task 1: Manual Review of Insecure Configuration

Before running automated tools, review `insecure_sagemaker.tf` to understand what a "quickstart" configuration looks like:

```bash
cat insecure_sagemaker.tf
```

Or open in your editor and examine the configuration.

**What to look for:**

| Configuration Area | Question to Ask | What's Missing? |
|-------------------|-----------------|-----------------|
| **Encryption** | Is data encrypted with customer-managed keys? | |
| **Network** | Is the resource in a VPC or publicly accessible? | |
| **IAM** | Does the role follow least privilege? | |
| **Access** | Is root/admin access disabled? | |
| **Logging** | Are audit logs enabled? | |

**Exercise:** Fill in the "What's Missing?" column as you review the file.

**Key insight:** The configuration "works" perfectly—it just exposes your AI infrastructure to unnecessary risk.

---

### Task 2: Run Checkov Security Scan

Now let's see what automated scanning reveals.

Run Checkov against all Terraform files:

```bash
python run_checkov_audit.py
```

Or run Checkov directly:

```bash
checkov -d . --framework terraform
```

**What this script does:** It scans all `.tf` files in the directory using Checkov's built-in security policies, including cloud-specific checks for AWS, GCP, and Azure AI services.

**Observe the output:** You'll see findings categorized by severity:
- **FAILED** — Active misconfigurations that violate security best practices
- **PASSED** — Configurations that meet security requirements
- **SKIPPED** — Checks that don't apply to these resources

**Expected findings for SageMaker:**
- CKV_AWS_22: Notebook not encrypted with customer-managed key
- CKV_AWS_23: Notebook not deployed in VPC
- CKV_AWS_24: Root access enabled on notebook
- CKV_AWS_187: SageMaker endpoint not encrypted

---

### Task 3: Analyze the Security Findings

Review the Checkov output and categorize the findings:

| Category | Finding | Risk | Chapter 20 Reference |
|----------|---------|------|---------------------|
| **IAM** | Overly permissive role | Excessive access if compromised | "Service roles should have minimum required permissions" |
| **Encryption** | No CMK encryption | Data at rest exposure | "Encryption configuration should specify customer-managed keys" |
| **Network** | Public endpoint | Attack surface exposure | "VPC integration places platform services within your virtual private cloud" |
| **Logging** | Disabled CloudWatch | No audit trail | "Logging and audit configuration captures platform activity" |
| **Access** | Root enabled | Privilege escalation | "Review SageMaker security documentation and implement configurations appropriate for your security requirements" |

**Question for Ghost:** If you could only fix THREE issues before launch, which would you prioritize and why?

---

### Task 4: Apply Fixes and Re-scan

Review `secure_sagemaker.tf` to see a hardened configuration:

```bash
cat secure_sagemaker.tf
```

**Key hardening changes:**

1. **VPC Integration:**
```hcl
subnet_id              = aws_subnet.private.id
security_groups        = [aws_security_group.sagemaker.id]
direct_internet_access = "Disabled"
```

2. **Encryption:**
```hcl
kms_key_id = aws_kms_key.sagemaker.arn
```

3. **Access Control:**
```hcl
root_access = "Disabled"
```

4. **Least Privilege IAM:**
```hcl
# Custom policy instead of AmazonSageMakerFullAccess
policy_arn = aws_iam_policy.sagemaker_least_privilege.arn
```

Run Checkov against the secure configuration:

```bash
checkov -f secure_sagemaker.tf
```

**Observe:** The critical findings should now pass.

---

## Multi-Cloud Comparison

Repeat the analysis for Vertex AI and Azure ML configurations:

```bash
checkov -f insecure_vertex_ai.tf
checkov -f insecure_azure_ml.tf
```

**Compare findings across platforms:**

| Security Control | SageMaker Issue | Vertex AI Issue | Azure ML Issue |
|-----------------|-----------------|-----------------|----------------|
| VPC/Private Endpoint | No VPC | No Private Service Connect | Public access enabled |
| Encryption | No CMK | No CMEK | No CMK |
| IAM | Full access policy | Admin role | Contributor role |

**Key insight:** Each platform has different default behaviors, but the security gaps are consistent: too much access, too little encryption, too much network exposure.

---

## Conclusion

**Ghost's report to the CISO:**

> "I found 15 security misconfigurations across our AI platform deployments. The configurations would have worked perfectly—and exposed our model training data, allowed privilege escalation through root access, and created public endpoints for our inference services. None of this would have triggered alerts because it's all 'valid configuration'—just not secure configuration."

**Key insight:** "Six months of security architecture work had overlooked the one component that made the entire platform dangerous." Infrastructure misconfigurations are invisible until you look for them.

---

## Reflection Questions

1. The DevOps team says "we copied this from AWS documentation." How do you balance vendor guidance against security requirements?

2. Which finding would be hardest to fix in a running production environment? Why is it important to catch these in IaC before deployment?

3. Chapter 20 mentions "shared responsibility" — which findings are customer responsibility, and what does the cloud provider handle?

> 📖 **Dive deeper:** Chapter 20's "Platform-Specific Hardening" section details security features for each cloud AI service. The section on "Amazon SageMaker security features includes network isolation for training jobs, VPC endpoints for API access, and inter-container traffic encryption for distributed training."

---

## Tools Reference

| Tool | Purpose | Installation |
|------|---------|--------------|
| Checkov | IaC security scanning | `pip install checkov` |
| tfsec | Terraform-specific scanner | `pip install tfsec` (alternative) |
| Trivy | Multi-format scanner | `brew install trivy` (alternative) |
