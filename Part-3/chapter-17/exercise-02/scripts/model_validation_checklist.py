#!/usr/bin/env python3
"""
Chapter 17, Exercise 2, Task 4: Model Validation Checklist Builder

This script helps Ghost design a model validation policy for Nexabot's
internal model registry.
"""

from datetime import datetime

def print_header(text):
    """Print a formatted header."""
    print("\n" + "=" * 70)
    print(f"  {text}")
    print("=" * 70)

def collect_stage_details(stage_name, description, default_checks, default_reject):
    """Collect validation details for a stage."""
    print(f"\n{'─' * 70}")
    print(f"📋 STAGE: {stage_name}")
    print(f"{'─' * 70}")
    print(f"\nPurpose: {description}")
    
    print(f"\nSuggested checks for this stage:")
    for i, check in enumerate(default_checks, 1):
        print(f"  {i}. {check}")
    
    print(f"\n✋ What would cause REJECTION at this stage?")
    for reason in default_reject:
        print(f"  • {reason}")
    
    customize = input(f"\nAccept these defaults? (y/n): ").strip().lower()
    
    if customize in ['n', 'no']:
        print("\nEnter custom checks (one per line, empty line to finish):")
        custom_checks = []
        while True:
            check = input("  Check: ").strip()
            if not check:
                break
            custom_checks.append(check)
        
        if custom_checks:
            return custom_checks, default_reject
    
    return default_checks, default_reject

def build_validation_policy():
    """Interactively build the validation policy."""
    print_header("MODEL VALIDATION POLICY BUILDER")
    print("""
Based on Chapter 17's framework, we'll design a 5-stage validation
workflow for Nexabot's internal model registry.

"Organizations handling sensitive workloads should maintain internal
model registries where security teams validate models before developers
can use them."
""")
    
    policy = {
        "organization": "Nexabot Solutions",
        "application": "NexaGuard",
        "created": datetime.now().isoformat(),
        "stages": []
    }
    
    # Stage 1: Source Verification
    stage1_checks = [
        "Verify model source is a known, reputable repository",
        "Check repository has history of legitimate contributions",
        "Confirm maintainers have verified identities",
        "Verify model has not been flagged by community scanners",
        "Check for signed commits or verified releases"
    ]
    stage1_reject = [
        "Anonymous or unverified source",
        "Repository created recently with minimal history",
        "Model flagged in security advisories",
        "No documentation or model card"
    ]
    
    checks, rejects = collect_stage_details(
        "Source Verification",
        "Confirm the model originates from its claimed provider and is reputable",
        stage1_checks,
        stage1_reject
    )
    policy["stages"].append({
        "name": "Source Verification",
        "order": 1,
        "checks": checks,
        "rejection_criteria": rejects
    })
    
    # Stage 2: Static Analysis
    stage2_checks = [
        "Run ModelScan against all model files",
        "Check for pickle files and flag for extra scrutiny",
        "Verify safetensors format is available (prefer it)",
        "Scan for known malicious patterns",
        "Check hash against source repository"
    ]
    stage2_reject = [
        "ModelScan reports DANGEROUS findings",
        "Contains suspicious pickle opcodes (os.system, subprocess, etc.)",
        "Hash mismatch with published checksums",
        "Pickle-only format with no safetensors available"
    ]
    
    checks, rejects = collect_stage_details(
        "Static Analysis",
        "Scan model files for known malicious patterns before loading",
        stage2_checks,
        stage2_reject
    )
    policy["stages"].append({
        "name": "Static Analysis",
        "order": 2,
        "checks": checks,
        "rejection_criteria": rejects
    })
    
    # Stage 3: Behavioral Testing
    stage3_checks = [
        "Load model in isolated sandbox (no network, no credentials)",
        "Monitor for unexpected network connections",
        "Monitor for file system access outside model directory",
        "Monitor for process spawning",
        "Run inference tests with known inputs",
        "Check resource consumption patterns"
    ]
    stage3_reject = [
        "Any network connection attempt during loading/inference",
        "File access outside designated directories",
        "Process spawning not related to inference",
        "Anomalous resource consumption"
    ]
    
    checks, rejects = collect_stage_details(
        "Behavioral Testing",
        "Load the model in isolation and observe its behavior",
        stage3_checks,
        stage3_reject
    )
    policy["stages"].append({
        "name": "Behavioral Testing",
        "order": 3,
        "checks": checks,
        "rejection_criteria": rejects
    })
    
    # Stage 4: Security Review
    stage4_checks = [
        "Human review of automated scan findings",
        "Assess risk relative to model's intended use",
        "Evaluate business justification for using this model",
        "Document risk acceptance decisions",
        "Verify compliance requirements are met"
    ]
    stage4_reject = [
        "Unacceptable risk for intended use case",
        "Insufficient documentation",
        "Cannot satisfy compliance requirements",
        "Security engineer recommends rejection"
    ]
    
    checks, rejects = collect_stage_details(
        "Security Team Approval",
        "Human review of analysis results before final approval",
        stage4_checks,
        stage4_reject
    )
    policy["stages"].append({
        "name": "Security Team Approval",
        "order": 4,
        "checks": checks,
        "rejection_criteria": rejects
    })
    
    # Stage 5: Signing and Registration
    stage5_checks = [
        "Convert pickle models to safetensors (in isolated environment)",
        "Generate cryptographic signature using organizational identity",
        "Add to internal model registry",
        "Document approval date, reviewer, and intended use cases",
        "Configure deployment pipelines to verify signature"
    ]
    stage5_reject = [
        "N/A - models reaching this stage have passed all prior checks"
    ]
    
    checks, rejects = collect_stage_details(
        "Signing and Registration",
        "Approved models receive signatures and enter the registry",
        stage5_checks,
        stage5_reject
    )
    policy["stages"].append({
        "name": "Signing and Registration",
        "order": 5,
        "checks": checks,
        "rejection_criteria": rejects
    })
    
    return policy

def generate_policy_document(policy):
    """Generate the policy document."""
    doc = f"""
================================================================================
                    NEXABOT MODEL VALIDATION POLICY
================================================================================

Organization: {policy['organization']}
Application: {policy['application']}
Policy Created: {policy['created']}
Document Version: 1.0

--------------------------------------------------------------------------------
                              EXECUTIVE SUMMARY
--------------------------------------------------------------------------------

This policy establishes the validation requirements for AI models before
they can be used in NexaGuard or other Nexabot Solutions applications.

Rationale (as discussed in Chapter 17 of AI Under Attack):
"Downloading a model from a public repository requires the same security
scrutiny as installing software from an untrusted source, yet organizations
routinely skip validation steps they would never omit for traditional software."

SCOPE: All AI models from external sources, including:
  • Pre-trained models from Hugging Face
  • Fine-tuned models shared between teams
  • Open-source models from GitHub or similar platforms
  • Models provided by third-party vendors

--------------------------------------------------------------------------------
                           VALIDATION STAGES
--------------------------------------------------------------------------------
"""
    
    for stage in policy['stages']:
        doc += f"""
STAGE {stage['order']}: {stage['name'].upper()}
{'─' * 70}

Validation Checks:
"""
        for check in stage['checks']:
            doc += f"  ☐ {check}\n"
        
        doc += f"""
Rejection Criteria:
"""
        for reason in stage['rejection_criteria']:
            doc += f"  ✗ {reason}\n"
    
    doc += """
--------------------------------------------------------------------------------
                         EMERGENCY PROCEDURES
--------------------------------------------------------------------------------

If a model already in the registry is later found to be compromised:

1. IMMEDIATE: Revoke the model's signature
2. NOTIFY: Alert all teams using the model
3. CONTAIN: Remove model from all deployments
4. INVESTIGATE: Determine scope of potential compromise
5. REMEDIATE: Follow incident response procedures (see Chapter 17)

--------------------------------------------------------------------------------
                            COMPLIANCE NOTES
--------------------------------------------------------------------------------

This policy addresses requirements from:
  • NIST SP 800-161 Rev. 1 (Supply Chain Risk Management)
  • SLSA Framework (Supply-chain Levels for Software Artifacts)
  • ISO/IEC 42001 (AI Management System) where applicable

--------------------------------------------------------------------------------
                             ATTESTATION
--------------------------------------------------------------------------------

This policy has been reviewed and approved by:

Security Engineer: Ghost (Alex Ryder)
Date: {date}

Manager Approval: ____________________
Date: ____________________

================================================================================
""".format(date=datetime.now().strftime("%Y-%m-%d"))
    
    return doc

def main():
    policy = build_validation_policy()
    
    print_header("GENERATING POLICY DOCUMENT")
    
    doc = generate_policy_document(policy)
    
    filename = "model_validation_policy.md"
    with open(filename, "w") as f:
        f.write(doc)
    
    print(f"\n✅ Policy document saved: {filename}")
    
    print_header("POLICY SUMMARY")
    print(f"""
📋 NEXABOT MODEL VALIDATION POLICY

Stages:
""")
    
    for stage in policy['stages']:
        print(f"  Stage {stage['order']}: {stage['name']}")
        print(f"           {len(stage['checks'])} checks, {len(stage['rejection_criteria'])} rejection criteria")
    
    print(f"""
─────────────────────────────────────────────────────────────────────────

💡 KEY INSIGHT (Chapter 17):

"The registry serves as a trust boundary: models inside have passed
security review, while models outside remain untrusted regardless
of their source."

This policy ensures that:
  1. No model enters production without validation
  2. Validation is documented and auditable  
  3. Compromised models can be quickly identified and removed
  4. Cryptographic signatures prevent tampering after approval

─────────────────────────────────────────────────────────────────────────

📖 Ghost's recommendation to the SOC team:
   "Every model goes through this pipeline. No exceptions. That Hugging Face
   download the junior engineer found? It sits in quarantine until it passes
   all five stages. This isn't bureaucracy—it's the same scrutiny we'd give
   to any executable from an untrusted source."

""")
    
    # Show the document
    show = input("Display the full policy document? (y/n): ").strip().lower()
    if show in ['y', 'yes']:
        print(doc)

if __name__ == "__main__":
    main()
