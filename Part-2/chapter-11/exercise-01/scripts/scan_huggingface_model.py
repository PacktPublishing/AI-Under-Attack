#!/usr/bin/env python3
"""
Exercise 1, Task 1: Download and scan a real Hugging Face model
Demonstrates ModelScan on legitimate production models
"""

import subprocess
import sys
import os
from pathlib import Path

# Model to download - popular sentiment classifier with millions of downloads
MODEL_ID = "distilbert/distilbert-base-uncased-finetuned-sst-2-english"
LOCAL_DIR = Path("./models/sentiment-classifier")


def print_header(text):
    print("\n" + "=" * 60)
    print(f"  {text}")
    print("=" * 60)


def print_section(text):
    print(f"\n--- {text} ---\n")


def check_dependencies():
    """Verify required tools are installed"""
    print_section("Checking Dependencies")
    
    # Check modelscan
    try:
        result = subprocess.run(
            ["modelscan", "--version"],
            capture_output=True,
            text=True
        )
        print(f"✅ ModelScan installed: {result.stdout.strip()}")
    except FileNotFoundError:
        print("❌ ModelScan not found. Install with: pip install modelscan")
        sys.exit(1)
    
    # Check huggingface-hub
    try:
        from huggingface_hub import snapshot_download
        print("✅ huggingface-hub installed")
    except ImportError:
        print("❌ huggingface-hub not found. Install with: pip install huggingface-hub")
        sys.exit(1)


def download_model():
    """Download model from Hugging Face"""
    print_section(f"Downloading Model: {MODEL_ID}")
    
    from huggingface_hub import snapshot_download
    
    if LOCAL_DIR.exists() and any(LOCAL_DIR.iterdir()):
        print(f"📁 Model already exists at {LOCAL_DIR}")
        print("   (Delete folder to re-download)")
    else:
        print(f"⬇️  Downloading to {LOCAL_DIR}...")
        print("   This may take a minute...\n")
        
        snapshot_download(
            repo_id=MODEL_ID,
            local_dir=str(LOCAL_DIR),
            local_dir_use_symlinks=False
        )
        print(f"\n✅ Download complete!")
    
    # Show what was downloaded
    print(f"\n📦 Downloaded files:")
    for f in sorted(LOCAL_DIR.rglob("*")):
        if f.is_file():
            size_mb = f.stat().st_size / (1024 * 1024)
            print(f"   {f.relative_to(LOCAL_DIR)} ({size_mb:.2f} MB)")


def scan_model():
    """Run ModelScan on the downloaded model"""
    print_section("Running ModelScan")
    
    print(f"🔍 Scanning {LOCAL_DIR}...\n")
    
    result = subprocess.run(
        ["modelscan", "--path", str(LOCAL_DIR)],
        capture_output=True,
        text=True
    )
    
    print(result.stdout)
    if result.stderr:
        print(result.stderr)
    
    return result.returncode


def explain_results():
    """Explain what the scan results mean"""
    print_section("Understanding the Results")
    
    print("""
This model uses SAFETENSORS format, which is why ModelScan reports no issues.

📚 Key Concepts (Chapter 11):

1. SAFETENSORS FORMAT
   - Can ONLY store tensor data (numbers)
   - No arbitrary Python objects allowed
   - Physically impossible to embed executable code
   - The chapter recommends: "Organizations should prefer models 
     distributed in safetensors format"

2. PICKLE FORMAT (the dangerous one)
   - Can store ANY Python object
   - Objects can define __reduce__() to execute code on load
   - Attackers exploit this to run malware when models load
   - "These models executed arbitrary code when loaded, running 
     with the inference service's privileges"

3. WHAT MODELSCAN CHECKS
   - Dangerous pickle operators (eval, exec, os.system, etc.)
   - Suspicious import patterns
   - Known malicious signatures
   - Unsafe deserialization patterns

✅ This model is SAFE from serialization attacks because it uses safetensors.

⚠️  BUT: A clean scan doesn't mean the model is completely safe!
    - Behavioral backdoors live in the WEIGHTS, not the file format
    - See Exercise 2 for detecting those threats
""")


def main():
    print_header("NEXABOT MODEL SUPPLY CHAIN SCANNER")
    print("\nDemonstrating ModelScan on a real Hugging Face model")
    print(f"Target: {MODEL_ID}")
    
    check_dependencies()
    download_model()
    exit_code = scan_model()
    explain_results()
    
    print_header("SCAN COMPLETE")
    
    if exit_code == 0:
        print("\n✅ No security issues detected in model files")
        print("\n→ Next: Run Task 2 to see what ModelScan catches in malicious files")
    else:
        print(f"\n⚠️  Scan completed with warnings (exit code: {exit_code})")
    
    print("\n" + "=" * 60)


if __name__ == "__main__":
    main()
