#!/usr/bin/env python3
"""
Chapter 17, Exercise 1, Task 3: Risk-Based Decision Matrix

This script helps Ghost categorize vulnerability responses and
build a risk register for audit documentation.
"""

import subprocess
import sys
import json
from datetime import datetime

def print_header(text):
    """Print a formatted header."""
    print("\n" + "=" * 65)
    print(f"  {text}")
    print("=" * 65)

def print_decision_guide():
    """Display the decision matrix guide."""
    print("""
┌─────────────┬────────────────────────────────┬─────────────────────────┐
│  DECISION   │  WHEN TO USE                   │  ACTION REQUIRED        │
├─────────────┼────────────────────────────────┼─────────────────────────┤
│  ACCEPT     │  Low severity, no exploit      │  Document and monitor   │
│             │  path, function not used       │  for changes            │
├─────────────┼────────────────────────────────┼─────────────────────────┤
│  MITIGATE   │  Medium severity, partial      │  Upgrade when possible, │
│             │  exploit path exists           │  add compensating ctrl  │
├─────────────┼────────────────────────────────┼─────────────────────────┤
│  REJECT     │  High/Critical severity,       │  Immediate upgrade or   │
│             │  actively exploitable          │  remove the package     │
└─────────────┴────────────────────────────────┴─────────────────────────┘
""")

def run_pip_audit():
    """Run pip-audit and parse results."""
    print("\n🔍 Running pip-audit scan...")
    
    try:
        result = subprocess.run(
            ["pip-audit", "-r", "vulnerable_requirements.txt", "--format", "json"],
            capture_output=True,
            text=True,
            timeout=60
        )
        
        if result.returncode == 0 and not result.stdout.strip():
            return []  # No vulnerabilities found
            
        # pip-audit returns non-zero when vulnerabilities found
        try:
            return json.loads(result.stdout)
        except json.JSONDecodeError:
            # Fall back to parsing text output
            return None
            
    except FileNotFoundError:
        print("\n⚠️  pip-audit not found. Install with: pip install pip-audit")
        return None
    except subprocess.TimeoutExpired:
        print("\n⚠️  pip-audit timed out")
        return None

def get_sample_vulnerabilities():
    """Return sample vulnerabilities for demonstration."""
    return [
        {
            "name": "requests",
            "version": "2.28.0",
            "vulns": [{
                "id": "CVE-2023-32681",
                "fix_versions": ["2.31.0"],
                "description": "Unintended leak of Proxy-Authorization header"
            }]
        },
        {
            "name": "cryptography",
            "version": "39.0.0",
            "vulns": [{
                "id": "CVE-2023-23931",
                "fix_versions": ["39.0.1"],
                "description": "Memory corruption in Cipher.update_into"
            }]
        },
        {
            "name": "pillow",
            "version": "9.3.0",
            "vulns": [{
                "id": "CVE-2023-4863",
                "fix_versions": ["10.0.1"],
                "description": "Heap buffer overflow in WebP decoding"
            }]
        },
        {
            "name": "pyyaml",
            "version": "5.4.0",
            "vulns": [{
                "id": "CVE-2020-14343",
                "fix_versions": ["5.4.1"],
                "description": "Arbitrary code execution via yaml.load()"
            }]
        },
        {
            "name": "aiohttp",
            "version": "3.8.3",
            "vulns": [{
                "id": "CVE-2023-37276",
                "fix_versions": ["3.8.5"],
                "description": "HTTP request smuggling via malformed headers"
            }]
        },
        {
            "name": "jinja2",
            "version": "3.0.0",
            "vulns": [{
                "id": "CVE-2024-22195",
                "fix_versions": ["3.1.3"],
                "description": "XSS vulnerability in xmlattr filter"
            }]
        }
    ]

def get_severity_indicator(vuln_id):
    """Estimate severity from CVE characteristics."""
    # Simplified severity estimation
    critical_keywords = ["memory corruption", "arbitrary code", "buffer overflow", "rce"]
    high_keywords = ["smuggling", "injection", "authentication bypass"]
    
    vuln_lower = vuln_id.lower()
    
    # For demo purposes, assign based on common patterns
    severity_map = {
        "CVE-2023-23931": ("CRITICAL", "🔴"),  # cryptography memory corruption
        "CVE-2023-4863": ("CRITICAL", "🔴"),   # pillow heap overflow
        "CVE-2020-14343": ("CRITICAL", "🔴"),  # pyyaml code execution
        "CVE-2023-32681": ("MEDIUM", "🟡"),    # requests header leak
        "CVE-2023-37276": ("HIGH", "🟠"),      # aiohttp smuggling
        "CVE-2024-22195": ("MEDIUM", "🟡"),    # jinja2 XSS
    }
    
    return severity_map.get(vuln_id, ("UNKNOWN", "⚪"))

def collect_decisions(vulnerabilities):
    """Interactively collect risk decisions for each vulnerability."""
    decisions = []
    
    print_decision_guide()
    
    for pkg in vulnerabilities:
        pkg_name = pkg["name"]
        pkg_version = pkg["version"]
        
        for vuln in pkg.get("vulns", []):
            vuln_id = vuln.get("id", "Unknown")
            description = vuln.get("description", "No description")
            fix_versions = vuln.get("fix_versions", ["Unknown"])
            
            severity, indicator = get_severity_indicator(vuln_id)
            
            print(f"\n{'─' * 65}")
            print(f"\n📦 Package: {pkg_name}=={pkg_version}")
            print(f"🔒 Vulnerability: {vuln_id}")
            print(f"⚠️  Severity: {indicator} {severity}")
            print(f"📝 Description: {description}")
            print(f"✅ Fixed in: {', '.join(fix_versions)}")
            
            print("\nYour decision for NexaGuard:")
            print("  [A] ACCEPT - Low risk, document and monitor")
            print("  [M] MITIGATE - Medium risk, upgrade soon")
            print("  [R] REJECT - High risk, immediate action needed")
            
            while True:
                choice = input("\nDecision (A/M/R): ").strip().upper()
                if choice in ['A', 'M', 'R']:
                    break
                print("Please enter A, M, or R")
            
            decision_map = {'A': 'ACCEPT', 'M': 'MITIGATE', 'R': 'REJECT'}
            decision = decision_map[choice]
            
            reasoning = input(f"Brief reasoning for {decision}: ").strip()
            if not reasoning:
                reasoning = "No reasoning provided"
            
            decisions.append({
                "package": pkg_name,
                "version": pkg_version,
                "vulnerability": vuln_id,
                "severity": severity,
                "description": description,
                "fixed_in": fix_versions[0] if fix_versions else "Unknown",
                "decision": decision,
                "reasoning": reasoning,
                "timestamp": datetime.now().isoformat()
            })
            
            print(f"\n✓ Recorded: {decision} for {vuln_id}")
    
    return decisions

def calculate_readiness(decisions):
    """Calculate deployment readiness score."""
    if not decisions:
        return 100, "No vulnerabilities found"
    
    total = len(decisions)
    reject_count = sum(1 for d in decisions if d["decision"] == "REJECT")
    mitigate_count = sum(1 for d in decisions if d["decision"] == "MITIGATE")
    accept_count = sum(1 for d in decisions if d["decision"] == "ACCEPT")
    
    # Scoring: REJECT = -20, MITIGATE = -5, ACCEPT = 0
    penalty = (reject_count * 20) + (mitigate_count * 5)
    score = max(0, 100 - penalty)
    
    if reject_count > 0:
        status = f"🔴 NOT READY - {reject_count} package(s) require immediate upgrade"
    elif mitigate_count > 2:
        status = f"🟡 CONDITIONAL - {mitigate_count} package(s) need attention"
    else:
        status = "🟢 READY - All risks documented and acceptable"
    
    return score, status

def save_risk_register(decisions):
    """Save the risk register to a JSON file."""
    output = {
        "application": "NexaGuard",
        "scan_date": datetime.now().isoformat(),
        "total_vulnerabilities": len(decisions),
        "decisions": {
            "accept": sum(1 for d in decisions if d["decision"] == "ACCEPT"),
            "mitigate": sum(1 for d in decisions if d["decision"] == "MITIGATE"),
            "reject": sum(1 for d in decisions if d["decision"] == "REJECT")
        },
        "entries": decisions
    }
    
    filename = "nexaguard_risk_register.json"
    with open(filename, 'w') as f:
        json.dump(output, f, indent=2)
    
    return filename

def main():
    print_header("VULNERABILITY RISK DECISION MATRIX")
    print("\nThis tool helps you make and document risk-based decisions")
    print("for vulnerabilities found in NexaGuard's dependencies.")
    
    # Try to run pip-audit, fall back to samples
    vulnerabilities = run_pip_audit()
    
    if vulnerabilities is None:
        print("\n📋 Using sample vulnerability data for demonstration...")
        vulnerabilities = get_sample_vulnerabilities()
    elif len(vulnerabilities) == 0:
        print("\n✅ No vulnerabilities found! Using samples for practice...")
        vulnerabilities = get_sample_vulnerabilities()
    
    print(f"\n📊 Found {len(vulnerabilities)} packages with vulnerabilities")
    
    # Collect decisions
    decisions = collect_decisions(vulnerabilities)
    
    # Calculate readiness
    score, status = calculate_readiness(decisions)
    
    # Summary
    print_header("RISK ASSESSMENT SUMMARY")
    
    print(f"""
📋 NEXAGUARD DEPLOYMENT READINESS ASSESSMENT

   Total vulnerabilities assessed: {len(decisions)}
   
   Decisions:
   ├── 🟢 ACCEPT:   {sum(1 for d in decisions if d['decision'] == 'ACCEPT')}
   ├── 🟡 MITIGATE: {sum(1 for d in decisions if d['decision'] == 'MITIGATE')}
   └── 🔴 REJECT:   {sum(1 for d in decisions if d['decision'] == 'REJECT')}
   
   Deployment Readiness Score: {score}/100
   Status: {status}
""")
    
    # Save risk register
    filename = save_risk_register(decisions)
    print(f"   📁 Risk register saved to: {filename}")
    
    # Show decisions requiring action
    action_items = [d for d in decisions if d["decision"] in ["REJECT", "MITIGATE"]]
    if action_items:
        print("\n   ACTION ITEMS:")
        for item in action_items:
            emoji = "🔴" if item["decision"] == "REJECT" else "🟡"
            print(f"   {emoji} {item['package']}: Upgrade to {item['fixed_in']}")
    
    print(f"""
{'─' * 65}

💡 KEY INSIGHT (Chapter 17):

   "The honest assessment is that perfect supply chain security is
   impossible when you depend on hundreds of external components
   you do not control. Validation reduces risk substantially but
   cannot eliminate it entirely."

   Your documented risk decisions demonstrate due diligence and
   enable rapid response when new vulnerabilities are disclosed.

   Next step: Run generate_sbom.py to create audit documentation.
""")

if __name__ == "__main__":
    main()
