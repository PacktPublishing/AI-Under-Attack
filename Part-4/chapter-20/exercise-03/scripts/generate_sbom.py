#!/usr/bin/env python3
"""
SBOM Generator for ML/AI Projects

This script generates Software Bill of Materials (SBOM) in CycloneDX format
for ML/AI projects, providing visibility into the software supply chain.

Chapter 20 Context:
"When a vulnerability is discovered in a widely used library, knowing
which environments depend on that library becomes critical for rapid
response. Regular SBOM generation enables this visibility."

Usage:
    python generate_sbom.py
    python generate_sbom.py --requirements requirements.txt
    python generate_sbom.py --output sbom.json --format cyclonedx
"""

import subprocess
import sys
import json
import re
from pathlib import Path
from datetime import datetime

def check_syft_installed():
    """Check if syft is available for SBOM generation."""
    try:
        result = subprocess.run(
            ["syft", "version"],
            capture_output=True,
            text=True
        )
        version = result.stdout.strip().split('\n')[0] if result.stdout else "unknown"
        print(f"✓ syft available: {version}")
        return True
    except FileNotFoundError:
        print("✗ syft not found")
        print("""
To install syft (SBOM generator):
  
  # macOS
  brew install syft
  
  # Linux/Windows
  curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
  
  # Or via pip (cyclonedx-bom alternative)
  pip install cyclonedx-bom
""")
        return False

def generate_sbom_syft(target, output_format="cyclonedx-json"):
    """Generate SBOM using syft."""
    
    print("\n" + "=" * 70)
    print("  SBOM GENERATION WITH SYFT")
    print("=" * 70)
    
    if not check_syft_installed():
        return None
    
    output_file = f"sbom-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    
    print(f"\n  Target: {target}")
    print(f"  Format: {output_format}")
    print(f"  Output: {output_file}")
    print("\n  Generating SBOM...")
    
    try:
        result = subprocess.run(
            ["syft", str(target), "-o", output_format],
            capture_output=True,
            text=True,
            timeout=60
        )
        
        if result.returncode == 0:
            # Save output
            with open(output_file, 'w') as f:
                f.write(result.stdout)
            
            print(f"\n  ✓ SBOM generated: {output_file}")
            
            # Parse and summarize
            try:
                sbom = json.loads(result.stdout)
                components = sbom.get('components', [])
                print(f"  ✓ Total components: {len(components)}")
                
                return sbom
            except json.JSONDecodeError:
                print("  ✓ SBOM generated (non-JSON format)")
                return True
        else:
            print(f"  ✗ Error: {result.stderr}")
            return None
            
    except subprocess.TimeoutExpired:
        print("  ✗ Generation timed out")
        return None
    except Exception as e:
        print(f"  ✗ Error: {e}")
        return None

def generate_sbom_from_requirements(requirements_path, output_file=None):
    """Generate a simple SBOM from requirements.txt."""
    
    print("\n" + "=" * 70)
    print("  SBOM GENERATION FROM REQUIREMENTS")
    print("=" * 70)
    print(f"\n  Source: {requirements_path}")
    
    if output_file is None:
        output_file = f"sbom-requirements-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    
    try:
        with open(requirements_path, 'r') as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"  ✗ File not found: {requirements_path}")
        return None
    
    # Parse requirements
    components = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        
        # Parse package name and version
        match = re.match(r'^([a-zA-Z0-9_-]+)(?:\[.*?\])?(?:([=<>!~]+)(.+))?', line)
        if match:
            name = match.group(1)
            operator = match.group(2) or ""
            version = match.group(3) or "*"
            
            component = {
                "type": "library",
                "bom-ref": f"pkg:pypi/{name}@{version}",
                "name": name,
                "version": version,
                "purl": f"pkg:pypi/{name}@{version}",
                "properties": []
            }
            
            # Flag unpinned packages
            if "==" not in line:
                component["properties"].append({
                    "name": "security:unpinned",
                    "value": "true"
                })
            
            components.append(component)
    
    # Build CycloneDX SBOM
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "tools": [
                {
                    "vendor": "NexaGuard Security",
                    "name": "ML-SBOM-Generator",
                    "version": "1.0.0"
                }
            ],
            "component": {
                "type": "application",
                "name": "nexaguard-training-pipeline",
                "version": "1.0.0"
            }
        },
        "components": components
    }
    
    # Save SBOM
    with open(output_file, 'w') as f:
        json.dump(sbom, f, indent=2)
    
    print(f"  ✓ SBOM generated: {output_file}")
    print(f"  ✓ Total components: {len(components)}")
    
    # Report on security concerns
    unpinned = [c for c in components if any(
        p.get("name") == "security:unpinned" 
        for p in c.get("properties", [])
    )]
    
    if unpinned:
        print(f"\n  ⚠️  Unpinned packages: {len(unpinned)}")
        print("    These packages should be pinned for reproducibility:\n")
        for pkg in unpinned[:10]:
            print(f"    - {pkg['name']}")
        if len(unpinned) > 10:
            print(f"    ... and {len(unpinned) - 10} more")
    
    return sbom

def analyze_sbom(sbom_path):
    """Analyze an existing SBOM for security insights."""
    
    print("\n" + "=" * 70)
    print("  SBOM SECURITY ANALYSIS")
    print("=" * 70)
    print(f"\n  Analyzing: {sbom_path}")
    
    try:
        with open(sbom_path, 'r') as f:
            sbom = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        print(f"  ✗ Error loading SBOM: {e}")
        return
    
    components = sbom.get('components', [])
    
    print(f"\n  Total components: {len(components)}")
    
    # Group by type
    by_type = {}
    for c in components:
        ctype = c.get('type', 'unknown')
        by_type[ctype] = by_type.get(ctype, 0) + 1
    
    print("\n  Components by type:")
    for ctype, count in by_type.items():
        print(f"    {ctype}: {count}")
    
    # Identify high-risk packages
    ml_packages = ['torch', 'tensorflow', 'transformers', 'numpy', 'pandas', 
                   'scikit-learn', 'huggingface-hub', 'openai', 'langchain']
    
    found_ml = [c for c in components if c.get('name', '').lower() in ml_packages]
    
    if found_ml:
        print(f"\n  ML/AI packages detected: {len(found_ml)}")
        for pkg in found_ml:
            print(f"    - {pkg['name']}: {pkg.get('version', 'unknown')}")
    
    # Check for supply chain indicators
    unpinned = [c for c in components if any(
        p.get("name") == "security:unpinned" 
        for p in c.get("properties", [])
    )]
    
    print(f"\n{'─' * 70}")
    print("  SUPPLY CHAIN ASSESSMENT")
    print(f"{'─' * 70}")
    
    if unpinned:
        print(f"\n  ⚠️  HIGH RISK: {len(unpinned)} unpinned packages")
        print('    Chapter 20: "Pin dependency versions rather than using floating')
        print('    versions that automatically update"')
    else:
        print("\n  ✓ All packages appear to be pinned")
    
    if len(components) > 50:
        print(f"\n  ⚠️  MEDIUM RISK: Large dependency tree ({len(components)} packages)")
        print('    Each dependency is a potential supply chain attack vector.')
        print('    Consider reducing dependencies where possible.')
    
    return sbom

def interactive_mode():
    """Run in interactive mode with menu."""
    
    print("\n" + "=" * 70)
    print("  NEXAGUARD SBOM GENERATOR")
    print("  Chapter 20: AI Security Engineering")
    print("=" * 70)
    
    print("""
Software Bill of Materials (SBOM) provides visibility into your
software supply chain - critical for vulnerability response.

As Chapter 20 explains:
"When a vulnerability is discovered in a widely used library,
knowing which environments depend on that library becomes critical
for rapid response. Regular SBOM generation enables this visibility."
""")
    
    script_dir = Path(__file__).parent
    
    while True:
        print("\n" + "-" * 50)
        print("SELECT OPERATION:")
        print("-" * 50)
        print("1. Generate SBOM from requirements file")
        print("2. Generate SBOM using syft (full analysis)")
        print("3. Analyze existing SBOM")
        print("4. Why SBOMs matter for ML/AI")
        print("q. Quit")
        print("-" * 50)
        
        choice = input("\nEnter choice: ").strip().lower()
        
        if choice == "1":
            req_file = script_dir / "requirements_unpinned.txt"
            generate_sbom_from_requirements(req_file)
            
        elif choice == "2":
            print("\n  syft can analyze:")
            print("  - Container images (docker:imagename)")
            print("  - Directories (dir:/path/to/project)")
            print("  - Archives (tar, zip)")
            print("  - SBOM files")
            
            target = input("\n  Enter target (or press Enter for current dir): ").strip()
            if not target:
                target = f"dir:{script_dir}"
            
            generate_sbom_syft(target)
            
        elif choice == "3":
            sbom_files = list(script_dir.glob("sbom*.json"))
            
            if sbom_files:
                print("\n  Found SBOM files:")
                for i, f in enumerate(sbom_files, 1):
                    print(f"    {i}. {f.name}")
                
                selection = input("\n  Select file number: ").strip()
                try:
                    idx = int(selection) - 1
                    if 0 <= idx < len(sbom_files):
                        analyze_sbom(sbom_files[idx])
                    else:
                        print("  Invalid selection")
                except ValueError:
                    print("  Invalid input")
            else:
                print("\n  No SBOM files found. Generate one first.")
            
        elif choice == "4":
            print("\n" + "=" * 70)
            print("  WHY SBOMS MATTER FOR ML/AI")
            print("=" * 70)
            print("""
ML/AI SUPPLY CHAIN COMPLEXITY:

A typical ML training pipeline has 200+ transitive dependencies:
• PyTorch/TensorFlow (deep learning frameworks)
• NumPy, SciPy (numerical computing)
• HuggingFace Transformers (pre-trained models)
• Pandas, scikit-learn (data processing)
• Weights & Biases, MLflow (experiment tracking)
• Plus all their transitive dependencies...

RECENT SUPPLY CHAIN ATTACKS:

• 2024: Multiple PyPI typosquatting attacks targeting ML packages
• 2023: Compromised PyTorch nightly builds affected users for 5 days
• 2022: ctx and phpass packages in PyPI contained credential stealers
• Ongoing: Model weight poisoning through compromised HuggingFace repos

HOW SBOMS HELP:

1. VULNERABILITY RESPONSE
   When log4j-like vulnerabilities hit Python ecosystem, SBOM tells
   you exactly which pipelines are affected.

2. COMPLIANCE & AUDIT
   Increasingly required by regulations (EU Cyber Resilience Act,
   US Executive Order 14028).

3. ATTACK SURFACE VISIBILITY
   Understanding what you depend on is the first step to reducing
   risk. You can't secure what you don't know about.

4. INCIDENT INVESTIGATION
   If a pipeline is compromised, SBOM provides the starting point
   for root cause analysis.

CHAPTER 20 GUIDANCE:

"Generate Software Bills of Materials for pipeline outputs.
When a vulnerability is discovered in a widely used library,
knowing which environments depend on that library becomes
critical for rapid response."
""")
            
        elif choice == "q":
            print("\n" + "=" * 70)
            print("  Ghost's SBOM Summary:")
            print("=" * 70)
            print("""
"I've generated our first SBOM for the training pipeline.
We have over 25 direct dependencies and who knows how many
transitive dependencies. More than half aren't pinned.

When the next big vulnerability hits - and it will - we need
to know within minutes which pipelines are affected.

'Regular SBOM generation enables this visibility.'

Next steps:
1. Generate SBOMs automatically in CI/CD
2. Store SBOMs alongside artifacts
3. Set up vulnerability alerts on SBOM contents
4. Pin all dependencies with hashes"
""")
            break
        else:
            print("Invalid choice. Please try again.")

def main():
    """Main entry point."""
    
    if len(sys.argv) > 1:
        if sys.argv[1] == "--requirements" and len(sys.argv) > 2:
            generate_sbom_from_requirements(sys.argv[2])
        elif sys.argv[1] == "--analyze" and len(sys.argv) > 2:
            analyze_sbom(sys.argv[2])
        else:
            print("Usage: python generate_sbom.py [--requirements <file>|--analyze <file>]")
    else:
        interactive_mode()

if __name__ == "__main__":
    main()
