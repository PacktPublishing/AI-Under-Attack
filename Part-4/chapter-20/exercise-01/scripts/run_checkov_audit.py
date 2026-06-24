#!/usr/bin/env python3
"""
Checkov IaC Security Audit Script for Cloud AI Platforms

This script runs Checkov security scans against Terraform configurations
for AWS SageMaker, Google Vertex AI, and Azure ML. It categorizes findings
by severity and maps them to Chapter 20 security concepts.

Usage:
    python run_checkov_audit.py
    python run_checkov_audit.py --file insecure_sagemaker.tf
    python run_checkov_audit.py --all
"""

import subprocess
import sys
import os
import json
from pathlib import Path

# Check if Checkov is installed
def check_checkov_installed():
    """Verify Checkov is available."""
    try:
        result = subprocess.run(
            ["checkov", "--version"],
            capture_output=True,
            text=True
        )
        print(f"✓ Checkov version: {result.stdout.strip()}")
        return True
    except FileNotFoundError:
        print("✗ Checkov not found. Install with: pip install checkov")
        return False

# Security finding categories mapped to Chapter 20 sections
CHAPTER_20_MAPPINGS = {
    "IAM": {
        "chapter_section": "Cloud AI Platform Security - Identity and Access Management",
        "quote": "Service roles should have minimum required permissions rather than using overly broad roles",
        "checks": ["CKV_AWS_40", "CKV_AWS_61", "CKV_GCP_41", "CKV_AZURE_21"]
    },
    "ENCRYPTION": {
        "chapter_section": "Cloud AI Platform Security - Data Protection",
        "quote": "Encryption configuration should specify customer-managed keys rather than accepting provider-managed defaults",
        "checks": ["CKV_AWS_22", "CKV_AWS_187", "CKV_GCP_39", "CKV_AZURE_94", "CKV_AZURE_95"]
    },
    "NETWORK": {
        "chapter_section": "Cloud AI Platform Security - Network Configuration", 
        "quote": "VPC integration places platform services within your virtual private cloud rather than provider-managed networks",
        "checks": ["CKV_AWS_23", "CKV_AWS_88", "CKV_GCP_38", "CKV_AZURE_96"]
    },
    "LOGGING": {
        "chapter_section": "Observability and Log Management Infrastructure",
        "quote": "Logging and audit configuration captures platform activity for security monitoring and compliance",
        "checks": ["CKV_AWS_50", "CKV_AWS_67", "CKV_AZURE_38"]
    },
    "ACCESS_CONTROL": {
        "chapter_section": "Model Serving Infrastructure - Inference Endpoint Security",
        "quote": "Authorization determines what authenticated consumers can do. Fine-grained authorization might restrict which models specific consumers can access",
        "checks": ["CKV_AWS_24", "CKV_AWS_25"]
    }
}

def run_checkov_scan(target_file=None, output_format="cli"):
    """Run Checkov scan on Terraform files."""
    
    script_dir = Path(__file__).parent
    
    if target_file:
        target_path = script_dir / target_file
        if not target_path.exists():
            print(f"✗ File not found: {target_file}")
            return None
        cmd = ["checkov", "-f", str(target_path), "--framework", "terraform"]
    else:
        cmd = ["checkov", "-d", str(script_dir), "--framework", "terraform"]
    
    if output_format == "json":
        cmd.extend(["--output", "json"])
    
    print("\n" + "=" * 60)
    print("  CHECKOV IaC SECURITY SCAN")
    print("=" * 60)
    print(f"\nScanning: {target_file or 'all .tf files in directory'}")
    print("-" * 60)
    
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            cwd=script_dir
        )
        
        if output_format == "json":
            return json.loads(result.stdout) if result.stdout else None
        else:
            print(result.stdout)
            if result.stderr:
                print("Warnings/Errors:", result.stderr)
            return result.returncode
            
    except Exception as e:
        print(f"Error running Checkov: {e}")
        return None

def categorize_findings(json_results):
    """Categorize Checkov findings by Chapter 20 sections."""
    
    if not json_results or "results" not in json_results:
        return {}
    
    categorized = {
        "IAM": [],
        "ENCRYPTION": [],
        "NETWORK": [],
        "LOGGING": [],
        "ACCESS_CONTROL": [],
        "OTHER": []
    }
    
    failed_checks = json_results.get("results", {}).get("failed_checks", [])
    
    for check in failed_checks:
        check_id = check.get("check_id", "")
        found_category = False
        
        for category, info in CHAPTER_20_MAPPINGS.items():
            if any(check_id.startswith(prefix) for prefix in info["checks"]):
                categorized[category].append(check)
                found_category = True
                break
        
        if not found_category:
            categorized["OTHER"].append(check)
    
    return categorized

def print_categorized_report(categorized_findings):
    """Print findings organized by Chapter 20 sections."""
    
    print("\n" + "=" * 60)
    print("  FINDINGS MAPPED TO CHAPTER 20 SECTIONS")
    print("=" * 60)
    
    total_findings = 0
    
    for category, findings in categorized_findings.items():
        if not findings:
            continue
            
        total_findings += len(findings)
        
        print(f"\n{'─' * 60}")
        print(f"  {category} ({len(findings)} findings)")
        print(f"{'─' * 60}")
        
        if category in CHAPTER_20_MAPPINGS:
            info = CHAPTER_20_MAPPINGS[category]
            print(f"  Chapter Section: {info['chapter_section']}")
            print(f"  Key Quote: \"{info['quote']}\"")
            print()
        
        for finding in findings:
            print(f"  • {finding.get('check_id')}: {finding.get('check_name')}")
            print(f"    Resource: {finding.get('resource')}")
            print(f"    File: {finding.get('file_path')}:{finding.get('file_line_range', [0])[0]}")
            print()
    
    print("=" * 60)
    print(f"  TOTAL SECURITY FINDINGS: {total_findings}")
    print("=" * 60)

def interactive_mode():
    """Run in interactive mode with menu."""
    
    print("\n" + "=" * 60)
    print("  NEXAGUARD CLOUD AI PLATFORM SECURITY AUDIT")
    print("  Chapter 20: AI Security Engineering")
    print("=" * 60)
    
    print("""
As Ghost, you've been asked to audit NexaGuard's cloud AI platform
configurations before production deployment. The DevOps team used
"quickstart" templates from vendor documentation.

Your mission: Identify security misconfigurations that violate
the principles discussed in Chapter 20.
""")
    
    while True:
        print("\n" + "-" * 40)
        print("SELECT CONFIGURATION TO AUDIT:")
        print("-" * 40)
        print("1. AWS SageMaker (insecure_sagemaker.tf)")
        print("2. Google Vertex AI (insecure_vertex_ai.tf)")
        print("3. Azure Machine Learning (insecure_azure_ml.tf)")
        print("4. Scan ALL configurations")
        print("5. View secure SageMaker reference")
        print("q. Quit")
        print("-" * 40)
        
        choice = input("\nEnter choice: ").strip().lower()
        
        if choice == "1":
            run_checkov_scan("insecure_sagemaker.tf")
        elif choice == "2":
            run_checkov_scan("insecure_vertex_ai.tf")
        elif choice == "3":
            run_checkov_scan("insecure_azure_ml.tf")
        elif choice == "4":
            run_checkov_scan()
        elif choice == "5":
            print("\nSecure configuration reference:")
            secure_file = Path(__file__).parent / "secure_sagemaker.tf"
            if secure_file.exists():
                with open(secure_file) as f:
                    print(f.read())
            else:
                print("Secure reference file not found.")
        elif choice == "q":
            print("\n" + "=" * 60)
            print("Ghost's Summary:")
            print("=" * 60)
            print("""
"I found multiple security misconfigurations across our AI platform
deployments. The configurations would have worked perfectly—and exposed
our model training data, allowed privilege escalation, and created
public endpoints for our inference services.

None of this would have triggered alerts because it's all 'valid
configuration'—just not secure configuration."

Key lesson: Default platform configurations prioritize functionality
over security. Customers must harden configurations to meet security
requirements.
""")
            break
        else:
            print("Invalid choice. Please try again.")

def main():
    """Main entry point."""
    
    # Check prerequisites
    if not check_checkov_installed():
        print("\nTo install Checkov:")
        print("  pip install checkov")
        sys.exit(1)
    
    # Parse command line arguments
    if len(sys.argv) > 1:
        if sys.argv[1] == "--all":
            run_checkov_scan()
        elif sys.argv[1] == "--file" and len(sys.argv) > 2:
            run_checkov_scan(sys.argv[2])
        elif sys.argv[1] == "--json":
            results = run_checkov_scan(output_format="json")
            if results:
                categorized = categorize_findings(results)
                print_categorized_report(categorized)
        else:
            print(f"Unknown argument: {sys.argv[1]}")
            print("Usage: python run_checkov_audit.py [--all|--file <filename>|--json]")
    else:
        # Interactive mode
        interactive_mode()

if __name__ == "__main__":
    main()
