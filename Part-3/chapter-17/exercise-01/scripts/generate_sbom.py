#!/usr/bin/env python3
"""
Chapter 17, Exercise 1, Task 4: SBOM Generator

This script generates a Software Bill of Materials (SBOM) for NexaGuard,
demonstrating the inventory capability that enables rapid vulnerability response.
"""

import json
import hashlib
from datetime import datetime
from pathlib import Path

def print_header(text):
    """Print a formatted header."""
    print("\n" + "=" * 60)
    print(f"  {text}")
    print("=" * 60)

def parse_requirements(filepath):
    """Parse requirements.txt into structured data."""
    packages = []
    
    try:
        with open(filepath, 'r') as f:
            for line in f:
                line = line.strip()
                # Skip comments and empty lines
                if not line or line.startswith('#'):
                    continue
                
                # Parse package==version format
                if '==' in line:
                    name, version = line.split('==', 1)
                    packages.append({
                        "name": name.strip(),
                        "version": version.strip(),
                        "source": "pypi"
                    })
                elif '>=' in line or '<=' in line:
                    # Handle version ranges (simplified)
                    name = line.split('>=')[0].split('<=')[0].strip()
                    packages.append({
                        "name": name,
                        "version": "unpinned",
                        "source": "pypi"
                    })
    except FileNotFoundError:
        print(f"⚠️  Requirements file not found: {filepath}")
        return []
    
    return packages

def load_risk_register():
    """Load previously saved risk decisions."""
    try:
        with open("nexaguard_risk_register.json", 'r') as f:
            return json.load(f)
    except FileNotFoundError:
        return None

def categorize_packages(packages):
    """Categorize packages by their purpose."""
    categories = {
        "ai_ml": ["langchain", "transformers", "torch", "sentence-transformers", "chromadb"],
        "security": ["cryptography", "pyjwt"],
        "web": ["requests", "fastapi", "uvicorn", "aiohttp"],
        "data": ["pillow", "pyyaml", "numpy", "jinja2"],
        "monitoring": ["opentelemetry-api", "opentelemetry-sdk"]
    }
    
    categorized = {
        "ai_ml": [],
        "security": [],
        "web": [],
        "data": [],
        "monitoring": [],
        "other": []
    }
    
    for pkg in packages:
        found = False
        for category, names in categories.items():
            if pkg["name"].lower() in [n.lower() for n in names]:
                categorized[category].append(pkg)
                found = True
                break
        if not found:
            categorized["other"].append(pkg)
    
    return categorized

def generate_sbom_json(packages, risk_register):
    """Generate machine-readable SBOM in a simplified CycloneDX-inspired format."""
    
    # Create hash of the requirements for integrity checking
    content_hash = hashlib.sha256(
        json.dumps(packages, sort_keys=True).encode()
    ).hexdigest()[:16]
    
    sbom = {
        "bomFormat": "NexaGuard-SBOM",
        "specVersion": "1.0",
        "serialNumber": f"urn:uuid:nexaguard-{content_hash}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now().isoformat(),
            "tools": [{
                "vendor": "Nexabot Solutions",
                "name": "sbom-generator",
                "version": "1.0.0"
            }],
            "component": {
                "type": "application",
                "name": "NexaGuard",
                "version": "2.0.0",
                "description": "AI-powered security assistant"
            }
        },
        "components": [],
        "vulnerabilities": []
    }
    
    # Add components
    for pkg in packages:
        component = {
            "type": "library",
            "name": pkg["name"],
            "version": pkg["version"],
            "purl": f"pkg:pypi/{pkg['name']}@{pkg['version']}"
        }
        sbom["components"].append(component)
    
    # Add vulnerability information from risk register
    if risk_register and "entries" in risk_register:
        for entry in risk_register["entries"]:
            vuln = {
                "id": entry["vulnerability"],
                "source": {"name": "pip-audit", "url": "https://osv.dev"},
                "ratings": [{
                    "severity": entry["severity"].lower(),
                    "method": "other"
                }],
                "description": entry.get("description", ""),
                "affects": [{
                    "ref": f"pkg:pypi/{entry['package']}@{entry['version']}"
                }],
                "analysis": {
                    "state": entry["decision"].lower(),
                    "justification": entry.get("reasoning", ""),
                    "response": ["update"] if entry["decision"] == "REJECT" else ["workaround"]
                }
            }
            sbom["vulnerabilities"].append(vuln)
    
    return sbom

def generate_audit_report(packages, risk_register, categorized):
    """Generate human-readable audit report."""
    
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    report = f"""
================================================================================
                     NEXAGUARD SOFTWARE BILL OF MATERIALS
                           Security Audit Report
================================================================================

Generated: {timestamp}
Application: NexaGuard v2.0.0
Organization: Nexabot Solutions

--------------------------------------------------------------------------------
                              EXECUTIVE SUMMARY
--------------------------------------------------------------------------------

Total Dependencies: {len(packages)}
"""
    
    # Add risk summary if available
    if risk_register:
        decisions = risk_register.get("decisions", {})
        report += f"""
Vulnerability Assessment:
  • Vulnerabilities Identified: {risk_register.get('total_vulnerabilities', 0)}
  • Accepted Risks: {decisions.get('accept', 0)}
  • Mitigations Planned: {decisions.get('mitigate', 0)}
  • Immediate Actions Required: {decisions.get('reject', 0)}
"""
    
    report += """
--------------------------------------------------------------------------------
                            DEPENDENCY INVENTORY
--------------------------------------------------------------------------------
"""
    
    category_names = {
        "ai_ml": "AI/ML Frameworks",
        "security": "Security & Cryptography",
        "web": "Web & API",
        "data": "Data Processing",
        "monitoring": "Monitoring & Telemetry",
        "other": "Other Utilities"
    }
    
    for category, pkgs in categorized.items():
        if pkgs:
            report += f"\n{category_names.get(category, category).upper()}\n"
            report += "-" * 40 + "\n"
            for pkg in pkgs:
                report += f"  • {pkg['name']}=={pkg['version']}\n"
    
    # Add vulnerability details if available
    if risk_register and risk_register.get("entries"):
        report += """
--------------------------------------------------------------------------------
                         VULNERABILITY RISK REGISTER
--------------------------------------------------------------------------------
"""
        for entry in risk_register["entries"]:
            decision_emoji = {
                "ACCEPT": "✓ ACCEPTED",
                "MITIGATE": "⚠ MITIGATE",
                "REJECT": "✗ REJECT"
            }
            
            report += f"""
{entry['vulnerability']} ({entry['severity']})
  Package: {entry['package']}=={entry['version']}
  Decision: {decision_emoji.get(entry['decision'], entry['decision'])}
  Reasoning: {entry.get('reasoning', 'None provided')}
  Fix Available: {entry.get('fixed_in', 'Unknown')}
"""
    
    report += """
--------------------------------------------------------------------------------
                              COMPLIANCE NOTES
--------------------------------------------------------------------------------

This SBOM was generated in accordance with:
  • NTIA Minimum Elements for SBOM (July 2021)
  • Executive Order 14028 guidance on software supply chain security
  • Chapter 17 best practices for AI system dependency management

The vulnerability risk decisions documented above reflect risk-based analysis
specific to NexaGuard's deployment context and usage patterns.

--------------------------------------------------------------------------------
                                ATTESTATION
--------------------------------------------------------------------------------

This Software Bill of Materials accurately represents the third-party
dependencies included in NexaGuard as of the generation timestamp.

Prepared by: Ghost (Security Engineer)
Organization: Nexabot Solutions
Date: {date}

================================================================================
""".format(date=datetime.now().strftime("%Y-%m-%d"))
    
    return report

def main():
    print_header("SBOM GENERATOR")
    print("\nGenerating Software Bill of Materials for NexaGuard...")
    
    # Parse requirements
    req_file = "vulnerable_requirements.txt"
    packages = parse_requirements(req_file)
    
    if not packages:
        print("⚠️  No packages found. Creating sample SBOM...")
        packages = [
            {"name": "langchain", "version": "0.1.0", "source": "pypi"},
            {"name": "transformers", "version": "4.35.0", "source": "pypi"},
            {"name": "torch", "version": "2.0.0", "source": "pypi"},
        ]
    
    print(f"\n📦 Found {len(packages)} packages in {req_file}")
    
    # Load risk register if available
    risk_register = load_risk_register()
    if risk_register:
        print(f"📋 Loaded risk register with {risk_register.get('total_vulnerabilities', 0)} vulnerability decisions")
    else:
        print("ℹ️  No risk register found. Run risk_decision.py first for complete documentation.")
    
    # Categorize packages
    categorized = categorize_packages(packages)
    
    # Generate SBOM JSON
    print("\n🔧 Generating machine-readable SBOM...")
    sbom = generate_sbom_json(packages, risk_register)
    
    sbom_file = "nexaguard_sbom.json"
    with open(sbom_file, 'w') as f:
        json.dump(sbom, f, indent=2)
    print(f"   ✅ Saved: {sbom_file}")
    
    # Generate audit report
    print("\n📝 Generating human-readable audit report...")
    report = generate_audit_report(packages, risk_register, categorized)
    
    report_file = "nexaguard_audit_report.txt"
    with open(report_file, 'w') as f:
        f.write(report)
    print(f"   ✅ Saved: {report_file}")
    
    # Display summary
    print_header("SBOM GENERATION COMPLETE")
    
    print(f"""
📊 SUMMARY

   Dependencies documented: {len(packages)}
   Categories:
""")
    
    category_names = {
        "ai_ml": "AI/ML Frameworks",
        "security": "Security & Cryptography", 
        "web": "Web & API",
        "data": "Data Processing",
        "monitoring": "Monitoring",
        "other": "Other"
    }
    
    for cat, pkgs in categorized.items():
        if pkgs:
            print(f"     • {category_names.get(cat, cat)}: {len(pkgs)}")
    
    print(f"""
   Output Files:
   ├── 📄 {sbom_file} (machine-readable)
   └── 📄 {report_file} (human-readable)

{'─' * 60}

💡 KEY INSIGHT (Chapter 17):

   "Software Bill of Materials generation creates inventory enabling
   rapid impact assessment when vulnerabilities are disclosed."

   When the next critical CVE is announced, you can now answer
   "Is NexaGuard affected?" in minutes rather than hours.

   Your SBOM should be:
   • Regenerated with every deployment
   • Stored with deployment artifacts
   • Integrated into CI/CD pipelines
   • Scanned automatically against new CVE disclosures

{'─' * 60}

📖 Ghost's report to the compliance team:
   "I've generated our SBOM documenting all {count} dependencies.
   Each vulnerability has been assessed with accept/mitigate/reject
   decisions and documented reasoning. We can now respond to new
   CVE announcements within our 24-hour SLA."

""".format(count=len(packages)))
    
    # Offer to display the report
    show = input("Display the audit report? (y/n): ").strip().lower()
    if show in ['y', 'yes']:
        print("\n" + report)

if __name__ == "__main__":
    main()
