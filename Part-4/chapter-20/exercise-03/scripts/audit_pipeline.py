#!/usr/bin/env python3
"""
MLOps Pipeline Security Audit Script

This script audits MLOps pipeline configurations and dependencies
for security issues including:
- Unpinned dependencies (supply chain risk)
- Hardcoded credentials
- Missing model signing
- Vulnerability scanning

Usage:
    python audit_pipeline.py
    python audit_pipeline.py --requirements requirements_unpinned.txt
    python audit_pipeline.py --pipeline insecure_training_pipeline.yaml
"""

import subprocess
import sys
import re
import json
from pathlib import Path
from collections import defaultdict

# Credential patterns to detect
CREDENTIAL_PATTERNS = [
    (r'AKIA[0-9A-Z]{16}', 'AWS Access Key ID'),
    (r'[a-zA-Z0-9+/]{40}', 'Potential AWS Secret Key'),
    (r'sk-[a-zA-Z0-9]{48}', 'OpenAI API Key'),
    (r'sk-ant-[a-zA-Z0-9-]{40,}', 'Anthropic API Key'),
    (r'hf_[a-zA-Z0-9]{34}', 'HuggingFace Token'),
    (r'wandb-api-key-[a-zA-Z0-9]+', 'WandB API Key'),
    (r'ghp_[a-zA-Z0-9]{36}', 'GitHub Personal Access Token'),
    (r'gho_[a-zA-Z0-9]{36}', 'GitHub OAuth Token'),
    (r'password["\']?\s*[:=]\s*["\'][^"\']+["\']', 'Hardcoded Password'),
    (r'secret["\']?\s*[:=]\s*["\'][^"\']+["\']', 'Hardcoded Secret'),
]

# Supply chain risk indicators
SUPPLY_CHAIN_RISKS = {
    "unpinned_version": "Package without version pin - vulnerable to supply chain attacks",
    "floating_version": "Package with ~ or ^ version - may auto-update to compromised version",
    "no_hash": "Package without hash verification - can't verify integrity",
    "latest_tag": "Container image using 'latest' tag - mutable and unpredictable",
    "no_digest": "Container image without SHA256 digest - can be replaced",
}

def check_pip_audit_installed():
    """Check if pip-audit is available."""
    try:
        result = subprocess.run(
            ["pip-audit", "--version"],
            capture_output=True,
            text=True
        )
        print(f"✓ pip-audit available: {result.stdout.strip()}")
        return True
    except FileNotFoundError:
        print("✗ pip-audit not found. Install with: pip install pip-audit")
        return False

def audit_requirements_file(requirements_path):
    """Audit a requirements.txt file for supply chain risks."""
    
    print("\n" + "=" * 70)
    print("  REQUIREMENTS FILE AUDIT")
    print("=" * 70)
    print(f"\n  Scanning: {requirements_path}")
    
    findings = defaultdict(list)
    
    try:
        with open(requirements_path, 'r') as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"  ✗ File not found: {requirements_path}")
        return findings
    
    for line_num, line in enumerate(lines, 1):
        line = line.strip()
        
        # Skip comments and empty lines
        if not line or line.startswith('#'):
            continue
        
        # Check for version pinning
        if '==' not in line and '>=' not in line and '<=' not in line:
            # Unpinned package
            package_name = line.split('[')[0].split(';')[0].strip()
            if package_name:
                findings["unpinned_version"].append({
                    "line": line_num,
                    "package": package_name,
                    "content": line
                })
        
        # Check for floating versions
        if '~=' in line or '^' in line:
            findings["floating_version"].append({
                "line": line_num,
                "content": line
            })
    
    # Print findings
    print(f"\n{'─' * 70}")
    print(f"  SUPPLY CHAIN RISKS")
    print(f"{'─' * 70}")
    
    total_risks = 0
    
    for risk_type, items in findings.items():
        if items:
            total_risks += len(items)
            print(f"\n  ⚠️  {SUPPLY_CHAIN_RISKS.get(risk_type, risk_type)}")
            print(f"     Found: {len(items)} instances\n")
            for item in items[:5]:  # Show first 5
                print(f"     Line {item['line']}: {item.get('package', item.get('content', ''))}")
            if len(items) > 5:
                print(f"     ... and {len(items) - 5} more")
    
    if total_risks == 0:
        print("\n  ✓ No obvious supply chain risks detected in requirements format")
    else:
        print(f"\n  Total supply chain risks: {total_risks}")
    
    return findings

def run_pip_audit(requirements_path):
    """Run pip-audit on requirements file."""
    
    print("\n" + "=" * 70)
    print("  VULNERABILITY SCAN (pip-audit)")
    print("=" * 70)
    
    if not check_pip_audit_installed():
        return None
    
    print(f"\n  Scanning: {requirements_path}")
    print("  This may take a moment...\n")
    
    try:
        result = subprocess.run(
            ["pip-audit", "-r", str(requirements_path), "--format", "json"],
            capture_output=True,
            text=True,
            timeout=120
        )
        
        if result.returncode == 0:
            print("  ✓ No known vulnerabilities found")
            return []
        
        try:
            vulnerabilities = json.loads(result.stdout)
            
            print(f"  ⚠️  Found {len(vulnerabilities)} vulnerable packages:\n")
            
            for vuln in vulnerabilities:
                name = vuln.get('name', 'Unknown')
                version = vuln.get('version', 'Unknown')
                vulns = vuln.get('vulns', [])
                
                print(f"  Package: {name}=={version}")
                for v in vulns:
                    vuln_id = v.get('id', 'Unknown')
                    fix_versions = v.get('fix_versions', [])
                    print(f"    - {vuln_id}")
                    if fix_versions:
                        print(f"      Fix: Upgrade to {', '.join(fix_versions)}")
                print()
            
            return vulnerabilities
            
        except json.JSONDecodeError:
            # Non-JSON output, print raw
            print(result.stdout)
            return None
            
    except subprocess.TimeoutExpired:
        print("  ✗ Scan timed out")
        return None
    except Exception as e:
        print(f"  ✗ Error running pip-audit: {e}")
        return None

def audit_pipeline_yaml(pipeline_path):
    """Audit a pipeline YAML for security issues."""
    
    print("\n" + "=" * 70)
    print("  PIPELINE CONFIGURATION AUDIT")
    print("=" * 70)
    print(f"\n  Scanning: {pipeline_path}")
    
    findings = {
        "hardcoded_credentials": [],
        "unpinned_images": [],
        "missing_signing": False,
        "missing_scanning": False,
        "insecure_service_account": False
    }
    
    try:
        with open(pipeline_path, 'r') as f:
            content = f.read()
            lines = content.split('\n')
    except FileNotFoundError:
        print(f"  ✗ File not found: {pipeline_path}")
        return findings
    
    # Check for credential patterns
    for line_num, line in enumerate(lines, 1):
        for pattern, description in CREDENTIAL_PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                findings["hardcoded_credentials"].append({
                    "line": line_num,
                    "type": description,
                    "content": line.strip()[:60] + "..."
                })
    
    # Check for unpinned images
    image_pattern = r'image:\s*([^\s]+)'
    for line_num, line in enumerate(lines, 1):
        match = re.search(image_pattern, line)
        if match:
            image = match.group(1)
            if ':latest' in image or '@sha256:' not in image:
                if ':' not in image or image.endswith(':latest'):
                    findings["unpinned_images"].append({
                        "line": line_num,
                        "image": image
                    })
    
    # Check for model signing
    if 'cosign' not in content.lower() and 'sigstore' not in content.lower():
        findings["missing_signing"] = True
    
    # Check for vulnerability scanning
    if 'trivy' not in content.lower() and 'pip-audit' not in content.lower():
        findings["missing_scanning"] = True
    
    # Check for default service account
    if 'serviceAccountName: default' in content:
        findings["insecure_service_account"] = True
    
    # Print findings
    print(f"\n{'─' * 70}")
    print(f"  CREDENTIAL EXPOSURE")
    print(f"{'─' * 70}")
    
    if findings["hardcoded_credentials"]:
        print(f"\n  ⚠️  CRITICAL: Found {len(findings['hardcoded_credentials'])} hardcoded credentials!\n")
        for cred in findings["hardcoded_credentials"]:
            print(f"  Line {cred['line']}: {cred['type']}")
            print(f"    {cred['content']}")
            print()
    else:
        print("\n  ✓ No obvious hardcoded credentials detected")
    
    print(f"\n{'─' * 70}")
    print(f"  CONTAINER IMAGE SECURITY")
    print(f"{'─' * 70}")
    
    if findings["unpinned_images"]:
        print(f"\n  ⚠️  Found {len(findings['unpinned_images'])} unpinned images:\n")
        for img in findings["unpinned_images"]:
            print(f"  Line {img['line']}: {img['image']}")
            print(f"    Should use: {img['image'].split(':')[0]}@sha256:...")
            print()
    else:
        print("\n  ✓ All images appear to be pinned to digests")
    
    print(f"\n{'─' * 70}")
    print(f"  SUPPLY CHAIN CONTROLS")
    print(f"{'─' * 70}")
    
    if findings["missing_signing"]:
        print("\n  ⚠️  No model signing detected (cosign/sigstore)")
        print('    Chapter 20: "Sign models when publishing to the registry"')
    
    if findings["missing_scanning"]:
        print("\n  ⚠️  No vulnerability scanning detected (trivy/pip-audit)")
        print('    Chapter 20: "Scan dependencies for vulnerabilities before use"')
    
    if findings["insecure_service_account"]:
        print("\n  ⚠️  Using default service account")
        print('    Chapter 20: "Service accounts running pipelines should have only the permissions their tasks require"')
    
    return findings

def interactive_mode():
    """Run in interactive mode with menu."""
    
    print("\n" + "=" * 70)
    print("  NEXAGUARD MLOPS PIPELINE SECURITY AUDIT")
    print("  Chapter 20: AI Security Engineering")
    print("=" * 70)
    
    print("""
As Ghost, you've discovered that NexaGuard's training pipeline was
set up by data scientists who prioritized speed over security.

Your mission: Audit the pipeline for supply chain vulnerabilities,
credential exposure, and missing integrity controls.
""")
    
    script_dir = Path(__file__).parent
    
    while True:
        print("\n" + "-" * 50)
        print("SELECT AUDIT:")
        print("-" * 50)
        print("1. Audit requirements file for supply chain risks")
        print("2. Run vulnerability scan (pip-audit)")
        print("3. Audit pipeline YAML for credentials/images")
        print("4. Full security audit (all checks)")
        print("5. View Chapter 20 best practices")
        print("q. Quit")
        print("-" * 50)
        
        choice = input("\nEnter choice: ").strip().lower()
        
        if choice == "1":
            req_file = script_dir / "requirements_unpinned.txt"
            audit_requirements_file(req_file)
            
        elif choice == "2":
            req_file = script_dir / "requirements_unpinned.txt"
            run_pip_audit(req_file)
            
        elif choice == "3":
            pipeline_file = script_dir / "insecure_training_pipeline.yaml"
            audit_pipeline_yaml(pipeline_file)
            
        elif choice == "4":
            req_file = script_dir / "requirements_unpinned.txt"
            pipeline_file = script_dir / "insecure_training_pipeline.yaml"
            
            audit_requirements_file(req_file)
            run_pip_audit(req_file)
            audit_pipeline_yaml(pipeline_file)
            
        elif choice == "5":
            print("\n" + "=" * 70)
            print("  CHAPTER 20 BEST PRACTICES FOR MLOPS PIPELINES")
            print("=" * 70)
            print("""
DEPENDENCY MANAGEMENT:
• "Pin dependency versions rather than using floating versions that
   automatically update"
• "Use private artifact mirrors rather than fetching directly from
   public repositories"
• "Scan dependencies for vulnerabilities before use in pipelines"
• "Generate Software Bills of Materials for pipeline outputs"

MODEL INTEGRITY:
• "Sign models when publishing to the registry"
• "Verify signatures when pulling models for deployment"
• "Model signing prevents attackers who gain registry access from
   substituting models without detection"

CREDENTIAL MANAGEMENT:
• "Avoid secrets in configuration files, environment variables baked
   into images, or other static distributions"
• "Secret rotation limits the window of exposure if secrets are
   compromised"
• "Use short-lived credentials with automatic renewal"

SERVICE ACCOUNTS:
• "Service accounts running pipelines should have only the permissions
   their tasks require"
• "Avoid shared credentials across different pipelines"
""")
            
        elif choice == "q":
            print("\n" + "=" * 70)
            print("Ghost's Summary:")
            print("=" * 70)
            print("""
"Our training pipeline has several supply chain vulnerabilities:

1. Unpinned dependencies: Any of our 200+ transitive dependencies
   could be compromised, and we'd automatically pull the malicious
   version.

2. Hardcoded credentials: AWS keys, API tokens, and passwords are
   embedded in the pipeline YAML. These are probably in git history.

3. No model signing: Anyone with registry access can substitute a
   backdoored model.

4. No SBOM: When the next critical vulnerability hits, we won't
   know which pipelines are affected.

'Compromising MLOps pipelines enables attacks ranging from training
data theft to model backdooring to production deployment of
malicious models.' We need to fix this before our next training run."
""")
            break
        else:
            print("Invalid choice. Please try again.")

def main():
    """Main entry point."""
    
    if len(sys.argv) > 1:
        if sys.argv[1] == "--requirements" and len(sys.argv) > 2:
            audit_requirements_file(sys.argv[2])
            run_pip_audit(sys.argv[2])
        elif sys.argv[1] == "--pipeline" and len(sys.argv) > 2:
            audit_pipeline_yaml(sys.argv[2])
        else:
            print("Usage: python audit_pipeline.py [--requirements <file>|--pipeline <file>]")
    else:
        interactive_mode()

if __name__ == "__main__":
    main()
