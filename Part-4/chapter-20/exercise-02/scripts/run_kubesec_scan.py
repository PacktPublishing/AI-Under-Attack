#!/usr/bin/env python3
"""
Kubesec Security Scanner for Kubernetes Manifests

This script scans Kubernetes YAML manifests for security issues
using the Kubesec API. It identifies common misconfigurations
that are especially problematic for ML workloads.

Usage:
    python run_kubesec_scan.py
    python run_kubesec_scan.py --file insecure_inference_deployment.yaml
    python run_kubesec_scan.py --compare
"""

import requests
import sys
import json
import yaml
from pathlib import Path

# Kubesec API endpoint
KUBESEC_API = "https://v2.kubesec.io/scan"

# ML-specific security concerns mapped to Chapter 20
ML_SECURITY_CONCERNS = {
    "CapSysPtrace": {
        "severity": "CRITICAL",
        "ml_impact": "Allows debugging/tracing of other processes - can extract model weights",
        "chapter_ref": "Side-channel attacks through process inspection"
    },
    "PrivilegedContainer": {
        "severity": "CRITICAL", 
        "ml_impact": "Full host access - NOT required for GPU access despite common misconception",
        "chapter_ref": "NVIDIA device plugin provides GPU access without requiring privileged mode"
    },
    "RunAsRootAllowed": {
        "severity": "HIGH",
        "ml_impact": "Root access enables container escape and host compromise",
        "chapter_ref": "Running containers as root is common in ML workflows and should be eliminated"
    },
    "LimitsCPU": {
        "severity": "HIGH",
        "ml_impact": "Inference can consume unbounded CPU, enabling DoS",
        "chapter_ref": "Resource exhaustion prevents workloads from interfering with each other"
    },
    "LimitsMemory": {
        "severity": "HIGH",
        "ml_impact": "ML models can OOM entire nodes without memory limits",
        "chapter_ref": "A misbehaving inference service can exhaust node resources"
    },
    "ReadOnlyRootFilesystem": {
        "severity": "MEDIUM",
        "ml_impact": "Writable filesystem allows persistence of malicious code",
        "chapter_ref": "Prevents attackers from persisting modifications within containers"
    },
    "ServiceAccountName": {
        "severity": "MEDIUM",
        "ml_impact": "Default service account may have excessive permissions",
        "chapter_ref": "Service accounts running pipelines should have only the permissions their tasks require"
    }
}

def load_yaml_manifests(file_path):
    """Load YAML manifests from file, handling multi-document YAML."""
    manifests = []
    with open(file_path, 'r') as f:
        content = f.read()
        # Split on document separators and filter empty docs
        docs = content.split('---')
        for doc in docs:
            doc = doc.strip()
            if doc and not doc.startswith('#'):
                try:
                    parsed = yaml.safe_load(doc)
                    if parsed and isinstance(parsed, dict):
                        manifests.append(parsed)
                except yaml.YAMLError as e:
                    print(f"Warning: Could not parse YAML document: {e}")
    return manifests

def scan_with_kubesec(manifest):
    """Send manifest to Kubesec API for scanning."""
    try:
        response = requests.post(
            KUBESEC_API,
            json=manifest,
            headers={"Content-Type": "application/json"},
            timeout=30
        )
        response.raise_for_status()
        return response.json()
    except requests.exceptions.RequestException as e:
        print(f"Error calling Kubesec API: {e}")
        return None

def analyze_findings(results, show_ml_context=True):
    """Analyze and display Kubesec findings with ML context."""
    
    if not results:
        print("No results to analyze")
        return
    
    for result in results:
        print("\n" + "=" * 70)
        print(f"  KUBESEC SECURITY SCAN RESULTS")
        print("=" * 70)
        
        # Basic info
        object_name = result.get('object', 'Unknown')
        score = result.get('score', 0)
        
        print(f"\n  Resource: {object_name}")
        print(f"  Score: {score}", end="")
        
        if score < 0:
            print(" ⚠️  CRITICAL - Deployment is dangerous")
        elif score == 0:
            print(" ⚠️  WARNING - Minimal security configuration")
        elif score < 5:
            print(" ⚠️  NEEDS IMPROVEMENT")
        else:
            print(" ✓ ACCEPTABLE")
        
        # Critical findings
        critical = result.get('critical', [])
        if critical:
            print(f"\n{'─' * 70}")
            print(f"  CRITICAL FINDINGS ({len(critical)})")
            print(f"{'─' * 70}")
            for finding in critical:
                selector = finding.get('selector', 'Unknown')
                reason = finding.get('reason', 'No reason provided')
                points = finding.get('points', 0)
                
                print(f"\n  ✗ {selector}")
                print(f"    Reason: {reason}")
                print(f"    Impact: {points} points")
                
                if show_ml_context and selector in ML_SECURITY_CONCERNS:
                    ml_info = ML_SECURITY_CONCERNS[selector]
                    print(f"    ML Impact: {ml_info['ml_impact']}")
                    print(f"    Chapter 20: \"{ml_info['chapter_ref']}\"")
        
        # Advisory findings
        advise = result.get('advise', [])
        if advise:
            print(f"\n{'─' * 70}")
            print(f"  ADVISORY FINDINGS ({len(advise)})")
            print(f"{'─' * 70}")
            for finding in advise:
                selector = finding.get('selector', 'Unknown')
                reason = finding.get('reason', 'No reason provided')
                points = finding.get('points', 0)
                
                print(f"\n  ⚠ {selector}")
                print(f"    Reason: {reason}")
                print(f"    Potential improvement: +{points} points")
                
                if show_ml_context and selector in ML_SECURITY_CONCERNS:
                    ml_info = ML_SECURITY_CONCERNS[selector]
                    print(f"    ML Impact: {ml_info['ml_impact']}")
        
        # Passed checks
        passed = result.get('passed', [])
        if passed:
            print(f"\n{'─' * 70}")
            print(f"  PASSED CHECKS ({len(passed)})")
            print(f"{'─' * 70}")
            for finding in passed[:5]:  # Show first 5
                selector = finding.get('selector', 'Unknown')
                print(f"  ✓ {selector}")
            if len(passed) > 5:
                print(f"  ... and {len(passed) - 5} more")

def check_hardcoded_secrets(file_path):
    """Check for hardcoded secrets in environment variables."""
    
    print("\n" + "=" * 70)
    print("  HARDCODED SECRETS CHECK")
    print("=" * 70)
    
    secret_patterns = [
        "API_KEY", "SECRET", "PASSWORD", "TOKEN", "CREDENTIAL",
        "AWS_ACCESS_KEY", "AWS_SECRET", "sk-", "AKIAIOFS"
    ]
    
    findings = []
    
    with open(file_path, 'r') as f:
        lines = f.readlines()
        
    for i, line in enumerate(lines, 1):
        for pattern in secret_patterns:
            if pattern.lower() in line.lower() and "value:" in line.lower():
                # Check if it's a hardcoded value (not a secretKeyRef)
                if "secretKeyRef" not in line and "configMapKeyRef" not in line:
                    findings.append({
                        "line": i,
                        "content": line.strip(),
                        "pattern": pattern
                    })
    
    if findings:
        print(f"\n  ⚠️  CRITICAL: Found {len(findings)} hardcoded secrets!")
        print()
        for finding in findings:
            print(f"  Line {finding['line']}: {finding['content'][:60]}...")
            print(f"    Pattern matched: {finding['pattern']}")
            print()
        
        print("  Chapter 20 Reference:")
        print("  \"Avoid secrets in configuration files, environment variables")
        print("  baked into images, or other static distributions that leave")
        print("  copies in multiple locations.\"")
    else:
        print("\n  ✓ No hardcoded secrets detected in environment variables")
    
    return findings

def interactive_mode():
    """Run in interactive mode with menu."""
    
    print("\n" + "=" * 70)
    print("  NEXAGUARD KUBERNETES SECURITY AUDIT")
    print("  Chapter 20: AI Security Engineering")
    print("=" * 70)
    
    print("""
As Ghost, you've been asked to review the Kubernetes deployment
manifests for NexaGuard's inference service before production.

The infrastructure team says "it works in staging." Your job is
to find out if "working" means "secure."
""")
    
    script_dir = Path(__file__).parent
    
    while True:
        print("\n" + "-" * 50)
        print("SELECT ACTION:")
        print("-" * 50)
        print("1. Scan insecure deployment manifest")
        print("2. Scan secure deployment manifest")
        print("3. Check for hardcoded secrets")
        print("4. Compare insecure vs secure manifests")
        print("5. View ML-specific security concerns")
        print("q. Quit")
        print("-" * 50)
        
        choice = input("\nEnter choice: ").strip().lower()
        
        if choice == "1":
            file_path = script_dir / "insecure_inference_deployment.yaml"
            if file_path.exists():
                manifests = load_yaml_manifests(file_path)
                for manifest in manifests:
                    if manifest.get('kind') in ['Deployment', 'Pod', 'StatefulSet', 'DaemonSet']:
                        results = scan_with_kubesec(manifest)
                        if results:
                            analyze_findings(results)
            else:
                print(f"File not found: {file_path}")
                
        elif choice == "2":
            file_path = script_dir / "secure_inference_deployment.yaml"
            if file_path.exists():
                manifests = load_yaml_manifests(file_path)
                for manifest in manifests:
                    if manifest.get('kind') in ['Deployment', 'Pod', 'StatefulSet', 'DaemonSet']:
                        results = scan_with_kubesec(manifest)
                        if results:
                            analyze_findings(results)
            else:
                print(f"File not found: {file_path}")
                
        elif choice == "3":
            file_path = script_dir / "insecure_inference_deployment.yaml"
            if file_path.exists():
                check_hardcoded_secrets(file_path)
            else:
                print(f"File not found: {file_path}")
                
        elif choice == "4":
            print("\n" + "=" * 70)
            print("  SECURITY COMPARISON: INSECURE vs SECURE")
            print("=" * 70)
            
            insecure_path = script_dir / "insecure_inference_deployment.yaml"
            secure_path = script_dir / "secure_inference_deployment.yaml"
            
            scores = {}
            
            for name, path in [("INSECURE", insecure_path), ("SECURE", secure_path)]:
                if path.exists():
                    manifests = load_yaml_manifests(path)
                    for manifest in manifests:
                        if manifest.get('kind') == 'Deployment':
                            results = scan_with_kubesec(manifest)
                            if results:
                                scores[name] = results[0].get('score', 0)
                                print(f"\n  {name} manifest score: {scores[name]}")
            
            if len(scores) == 2:
                improvement = scores.get('SECURE', 0) - scores.get('INSECURE', 0)
                print(f"\n  Security improvement: +{improvement} points")
                
        elif choice == "5":
            print("\n" + "=" * 70)
            print("  ML-SPECIFIC SECURITY CONCERNS")
            print("=" * 70)
            
            for check, info in ML_SECURITY_CONCERNS.items():
                print(f"\n  {check}")
                print(f"  Severity: {info['severity']}")
                print(f"  ML Impact: {info['ml_impact']}")
                print(f"  Chapter 20: \"{info['chapter_ref']}\"")
                
        elif choice == "q":
            print("\n" + "=" * 70)
            print("Ghost's Summary:")
            print("=" * 70)
            print("""
"The manifest would have deployed NexaGuard running as root, with
privileged access to the host, hardcoded API keys, no resource limits,
and unrestricted network access.

None of this is necessary for ML inference. GPU access doesn't require
privileged mode. Secrets belong in a secret store. Resource limits are
essential.

Kubernetes security configurations designed for web application
microservices often fail to address the unique requirements of ML
workloads. ML deployments need MORE security review, not less."
""")
            break
        else:
            print("Invalid choice. Please try again.")

def main():
    """Main entry point."""
    
    # Parse command line arguments
    if len(sys.argv) > 1:
        if sys.argv[1] == "--file" and len(sys.argv) > 2:
            file_path = Path(sys.argv[2])
            if file_path.exists():
                manifests = load_yaml_manifests(file_path)
                for manifest in manifests:
                    if manifest.get('kind') in ['Deployment', 'Pod', 'StatefulSet', 'DaemonSet']:
                        results = scan_with_kubesec(manifest)
                        if results:
                            analyze_findings(results)
            else:
                print(f"File not found: {file_path}")
        elif sys.argv[1] == "--compare":
            print("Running comparison mode...")
            # Add comparison logic
        else:
            print(f"Unknown argument: {sys.argv[1]}")
            print("Usage: python run_kubesec_scan.py [--file <filename>|--compare]")
    else:
        interactive_mode()

if __name__ == "__main__":
    main()
