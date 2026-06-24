# Exercise 2: Kubernetes Security for ML Workloads

In this lab, you'll audit Kubernetes deployment manifests for NexaGuard's inference service and identify security misconfigurations that are common in ML workloads but would be caught in traditional application security reviews.

---

## Scenario

The infrastructure team has drafted Kubernetes manifests for NexaGuard's inference service. They've tested functionality in staging, and "everything works." Ghost has been asked to perform a security review before production deployment.

Ghost's concern: "Kubernetes security configurations designed for web application microservices often fail to address the unique requirements of ML workloads. Let me see what they've actually configured."

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Review the insecure deployment manifest and identify issues manually |
| **Task 2** | Run Kubesec to automatically score the manifest security |
| **Task 3** | Analyze ML-specific security gaps (GPU access, secrets, privileges) |
| **Task 4** | Apply Pod Security Standards and verify compliance |

---

## What This Lab Demonstrates

- **ML workloads often run with excessive privileges** — Chapter 20 notes that "running containers as root is common in ML workflows and should be eliminated where possible"
- **Secrets in environment variables are a common ML mistake** — API keys for model providers often end up hardcoded
- **Network policies are frequently missing** — "Default Kubernetes networking allows all pods to communicate with all other pods"
- **Resource limits prevent denial-of-service** — "Without limits, a flood of requests or adversarial inputs designed to maximize computation can exhaust resources"

---

## Prerequisites

- Python 3.8+
- Kubesec (online API or local installation):

```bash
# Option 1: Use online API (no installation needed)
# The script uses https://v2.kubesec.io/scan by default

# Option 2: Install locally
pip install kubesec
```

- No running Kubernetes cluster required — we're scanning static YAML files

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-4/chapter-20/exercise-02/scripts
```

### Task 1: Manual Security Review

Before running automated tools, review `insecure_inference_deployment.yaml` to understand what a typical "it works in staging" ML deployment looks like:

```bash
cat insecure_inference_deployment.yaml
```

Or open in your editor and examine the manifest.

**Security Checklist — What to Look For:**

| Area | Question | Finding |
|------|----------|---------|
| **Container User** | Does it run as root (UID 0)? | |
| **Privileges** | Is privileged mode enabled? | |
| **Capabilities** | Are capabilities dropped? | |
| **Filesystem** | Is root filesystem read-only? | |
| **Resources** | Are CPU/memory limits set? | |
| **Secrets** | Are credentials in environment variables? | |
| **Network** | Is there a NetworkPolicy? | |
| **Image** | Is the image pinned to a digest? | |

**Exercise:** Fill in the "Finding" column as you review the file. Count how many issues you find.

**Key insight:** The manifest will deploy and run successfully. It will also violate virtually every Kubernetes security best practice.

---

### Task 2: Run Kubesec Security Scan

Now let's see what automated scanning reveals.

Run the Kubesec scan:

```bash
python run_kubesec_scan.py
```

**What this script does:** It sends the Kubernetes manifest to Kubesec's scanning API (or runs locally if installed) and returns a security score with detailed findings.

**Understanding the Kubesec Score:**
- **Score > 0**: Some security controls present
- **Score = 0**: Minimal security configuration
- **Score < 0**: Critical security issues present

**Observe the output:**
- **Critical** findings that must be fixed
- **Advise** findings that should be addressed
- **Passed** checks showing what's configured correctly

**Expected findings:**
- `CapSysPtrace` — Container has SYS_PTRACE capability
- `RunAsRootAllowed` — Container may run as root
- `PrivilegedContainer` — Container is privileged
- `LimitsCPU` / `LimitsMemory` — No resource limits
- `ReadOnlyRootFilesystem` — Root filesystem is writable

---

### Task 3: Analyze ML-Specific Security Gaps

Review the scan output and the manifest together. Identify issues that are particularly problematic for ML workloads:

**ML-Specific Security Concerns:**

| Issue | Why It's Worse for ML | Chapter 20 Reference |
|-------|----------------------|---------------------|
| **Secrets in env vars** | Model API keys ($50k/month exposure) | "Secrets require management throughout their lifecycle" |
| **No resource limits** | Inference can OOM entire node | "Resource exhaustion prevents workloads from interfering with each other" |
| **Privileged container** | Not needed for inference (GPU access doesn't require it) | "Privileged containers have access to host devices and capabilities that enable container escape" |
| **hostPath volume** | Model cache on host = data persistence risk | "Shared model caches across serving instances improve efficiency but create shared attack surfaces" |
| **No NetworkPolicy** | Inference should receive requests, not initiate connections | "Inference endpoint egress should be minimal" |

**Question for Ghost:** The DevOps team says "we need privileged mode for GPU access." Is this true?

**Answer:** No! The NVIDIA device plugin provides GPU access without requiring privileged mode. This is a common misconception.

---

### Task 4: Apply Fixes and Verify with Pod Security Standards

Review `secure_inference_deployment.yaml` to see a hardened configuration:

```bash
cat secure_inference_deployment.yaml
```

**Key security improvements:**

1. **Security Context:**
```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 1000
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities:
    drop:
      - ALL
```

2. **Secrets from Secret Store:**
```yaml
env:
  - name: MODEL_API_KEY
    valueFrom:
      secretKeyRef:
        name: nexaguard-secrets
        key: model-api-key
```

3. **Resource Limits:**
```yaml
resources:
  limits:
    memory: "4Gi"
    cpu: "2"
    nvidia.com/gpu: 1
  requests:
    memory: "2Gi"
    cpu: "1"
```

4. **Network Policy:**
```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: nexaguard-inference-netpol
spec:
  podSelector:
    matchLabels:
      app: nexaguard-inference
  policyTypes:
    - Ingress
    - Egress
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: api-gateway
      ports:
        - protocol: TCP
          port: 8080
  egress:
    - to:
        - podSelector:
            matchLabels:
              app: model-registry
```

Run Kubesec on the secure manifest:

```bash
python run_kubesec_scan.py --file secure_inference_deployment.yaml
```

**Observe:** The security score should improve significantly, and critical findings should be resolved.

---

### Pod Security Standards Compliance

Chapter 20 recommends enforcing Pod Security Standards at the namespace level. Check if the secure manifest complies with the `restricted` profile:

```bash
python check_pss_compliance.py
```

**Pod Security Standards Profiles:**
- **Privileged**: Unrestricted (avoid for ML workloads)
- **Baseline**: Minimally restrictive, prevents known privilege escalations
- **Restricted**: Heavily restricted, follows security best practices (target for production ML inference)

---

## Conclusion

**Ghost's report to the infrastructure team:**

> "Your manifest would have deployed NexaGuard's inference service running as root, with privileged access to the host, hardcoded API keys worth $50,000/month, no resource limits, and the ability to communicate with any pod in the cluster.
>
> The good news: None of this is necessary. GPU access doesn't require privileged mode. Secrets belong in a secret store. Resource limits are essential for ML workloads that can consume unbounded resources during inference.
>
> Here's the hardened manifest. Let's deploy this instead."

**Key insight:** "Kubernetes security configurations designed for web application microservices often fail to address the unique requirements of ML workloads." ML deployments need MORE security review, not less.

---

## Reflection Questions

1. Why do ML deployments frequently end up with privileged containers when they don't need them?

2. The chapter mentions "resource exhaustion" as a concern. How could an attacker exploit an inference service without resource limits?

3. NetworkPolicy restricts traffic to/from the inference pods. What legitimate traffic patterns does your ML inference service need, and what should be blocked?

> 📖 **Dive deeper:** Chapter 20's section on "Pod Security Standards" explains that "the restricted profile enforces security best practices that production ML inference workloads should target." Review the section on "Security Contexts" for detailed configuration guidance.

---

## Tools Reference

| Tool | Purpose | Installation |
|------|---------|--------------|
| Kubesec | Kubernetes manifest security scanning | `pip install kubesec` or use API |
| kube-bench | CIS Kubernetes Benchmark | `pip install kube-bench` |
| Polaris | Best practices validation | Fairwinds tool |
| Trivy | Container + K8s scanning | `brew install trivy` |
