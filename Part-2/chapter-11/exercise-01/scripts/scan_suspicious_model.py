#!/usr/bin/env python3
"""
Exercise 1, Task 2 (continued): Scan the suspicious pickle files
Shows what ModelScan detects in malicious model files
"""

import subprocess
import sys
from pathlib import Path

SUSPICIOUS_DIR = Path("./suspicious_models")


def print_header(text):
    print("\n" + "=" * 60)
    print(f"  {text}")
    print("=" * 60)


def print_section(text):
    print(f"\n--- {text} ---\n")


def check_files_exist():
    """Verify suspicious files were created"""
    if not SUSPICIOUS_DIR.exists():
        print("❌ Suspicious models directory not found!")
        print("   Run create_suspicious_pickle.py first.")
        sys.exit(1)
    
    pkl_files = list(SUSPICIOUS_DIR.glob("*.pkl"))
    if not pkl_files:
        print("❌ No pickle files found!")
        print("   Run create_suspicious_pickle.py first.")
        sys.exit(1)
    
    return pkl_files


def scan_single_file(filepath):
    """Scan a single file and return results"""
    print(f"\n🔍 Scanning: {filepath.name}")
    print("-" * 40)
    
    result = subprocess.run(
        ["modelscan", "--path", str(filepath)],
        capture_output=True,
        text=True
    )
    
    print(result.stdout)
    if result.stderr:
        print(result.stderr)
    
    return result.returncode


def scan_all_suspicious():
    """Scan all suspicious pickle files"""
    print_section("Scanning Suspicious Pickle Files")
    
    pkl_files = check_files_exist()
    results = {}
    
    for pkl_file in sorted(pkl_files):
        exit_code = scan_single_file(pkl_file)
        results[pkl_file.name] = exit_code
    
    return results


def explain_findings(results):
    """Explain what ModelScan found"""
    print_section("Understanding ModelScan's Findings")
    
    print("""
📊 WHAT MODELSCAN DETECTED:

ModelScan identified CRITICAL security issues in these pickle files.
Here's what each finding means:

┌─────────────────────────────────────────────────────────────────┐
│ OPERATOR: os.system / exec / eval                               │
├─────────────────────────────────────────────────────────────────┤
│ These are "dangerous operators" - Python functions that can     │
│ execute arbitrary code. Their presence in a pickle file is a    │
│ STRONG indicator of malicious intent.                           │
│                                                                 │
│ Legitimate models don't need to:                                │
│   • Run shell commands (os.system)                              │
│   • Execute dynamic code (exec/eval)                            │
│   • Import modules during deserialization                       │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────┐
│ SEVERITY: CRITICAL                                              │
├─────────────────────────────────────────────────────────────────┤
│ ModelScan rates findings by severity:                           │
│   • LOW: Unusual but possibly legitimate                        │
│   • MEDIUM: Suspicious, warrants investigation                  │
│   • HIGH: Likely malicious, block deployment                    │
│   • CRITICAL: Definitely malicious, immediate threat            │
│                                                                 │
│ Code execution operators are always CRITICAL because they       │
│ allow attackers to completely compromise your system.           │
└─────────────────────────────────────────────────────────────────┘
""")
    
    # Summary
    print_section("Scan Summary")
    
    flagged = sum(1 for code in results.values() if code != 0)
    print(f"Files scanned: {len(results)}")
    print(f"Files flagged: {flagged}")
    print(f"Clean files:   {len(results) - flagged}")
    
    if flagged > 0:
        print("\n🚨 CRITICAL: These files would compromise any system that loads them!")
        print("   In a real scenario, these models should be:")
        print("   • Immediately quarantined")
        print("   • Reported to the model hub (e.g., Hugging Face)")
        print("   • Never loaded or deployed")


def show_protection_strategies():
    """Explain how to protect against these attacks"""
    print_section("Protection Strategies (from Chapter 11)")
    
    print("""
🛡️ HOW TO PROTECT AGAINST SERIALIZATION ATTACKS:

1. ALWAYS SCAN BEFORE LOADING
   • Integrate ModelScan into your model intake pipeline
   • Scan in CI/CD before models reach production
   • Block any model that fails scanning

2. PREFER SAFETENSORS FORMAT
   • Safetensors CANNOT contain executable code
   • Most popular models offer safetensors versions
   • Reject models that only offer pickle format

3. PIN SPECIFIC VERSIONS
   • Use exact commit hashes, not "latest"
   • Prevents attackers from pushing malicious updates
   • Re-scan when updating to new versions

4. VERIFY PROVENANCE
   • Check maintainer reputation
   • Look for verified organizations
   • Be skeptical of new/anonymous uploaders

5. SANDBOX MODEL LOADING
   • Load models in isolated containers
   • Restrict network access during loading
   • Use minimal filesystem permissions


📚 The chapter emphasizes:
   "Organizations should integrate ModelScan into CI/CD pipelines to
   automatically scan models before deployment, rejecting any model
   that fails scanning or contains unexpected operations."
""")


def main():
    print_header("MODELSCAN: DETECTING MALICIOUS MODELS")
    
    # Check ModelScan is available
    try:
        subprocess.run(["modelscan", "--version"], capture_output=True, check=True)
    except (FileNotFoundError, subprocess.CalledProcessError):
        print("❌ ModelScan not found. Install with: pip install modelscan")
        sys.exit(1)
    
    results = scan_all_suspicious()
    explain_findings(results)
    show_protection_strategies()
    
    print_header("TASK 2 COMPLETE")
    print("\n→ Next: Run compare_formats.py to see why safetensors is safer")
    print("\n" + "=" * 60 + "\n")


if __name__ == "__main__":
    main()
