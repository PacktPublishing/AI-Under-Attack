#!/usr/bin/env python3
"""
Chapter 17, Exercise 2, Task 2: Model Scanning with ModelScan

This script wraps ModelScan to scan model files and interpret results.
"""

import subprocess
import sys
import os
import json

def print_header(text):
    """Print a formatted header."""
    print("\n" + "=" * 65)
    print(f"  {text}")
    print("=" * 65)

def check_modelscan_installed():
    """Check if ModelScan is available."""
    try:
        result = subprocess.run(
            ["modelscan", "--version"],
            capture_output=True,
            text=True,
            timeout=10
        )
        return True
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False

def run_modelscan(filepath):
    """Run ModelScan on a file and return results."""
    print(f"\n🔍 Scanning: {filepath}")
    print("-" * 50)
    
    try:
        result = subprocess.run(
            ["modelscan", "scan", filepath],
            capture_output=True,
            text=True,
            timeout=60
        )
        
        print(result.stdout)
        if result.stderr:
            print(f"Stderr: {result.stderr}")
        
        return result.returncode, result.stdout
        
    except subprocess.TimeoutExpired:
        print("⚠️ Scan timed out")
        return -1, ""

def analyze_without_modelscan(filepath):
    """Analyze pickle file structure without ModelScan."""
    print(f"\n🔍 Analyzing: {filepath}")
    print("-" * 50)
    
    if not os.path.exists(filepath):
        print(f"⚠️ File not found: {filepath}")
        print("   Run create_test_models.py first")
        return
    
    # Read file and look for suspicious patterns
    suspicious_patterns = [
        b"os.system",
        b"subprocess",
        b"eval",
        b"exec",
        b"__reduce__",
        b"__import__",
        b"builtins",
        b"commands",
    ]
    
    with open(filepath, "rb") as f:
        content = f.read()
    
    print(f"\nFile size: {len(content)} bytes")
    print(f"File type: {'Pickle' if filepath.endswith('.pkl') else 'Unknown'}")
    
    print("\n📋 Pattern scan results:")
    found_any = False
    
    for pattern in suspicious_patterns:
        if pattern in content:
            found_any = True
            count = content.count(pattern)
            print(f"   ⚠️  Found pattern: {pattern.decode()} ({count} occurrence(s))")
    
    if not found_any:
        print("   ✅ No suspicious patterns detected")
    
    # Check for pickle header
    if content[:2] == b'\x80\x04' or content[:2] == b'\x80\x05':
        print("\n📦 File format: Python Pickle (protocol 4/5)")
        print("   ⚠️  Pickle files can execute arbitrary code when loaded")
    
    return found_any

def analyze_safetensors(filepath):
    """Analyze safetensors file structure."""
    print(f"\n🔍 Analyzing: {filepath}")
    print("-" * 50)
    
    if not os.path.exists(filepath):
        print(f"⚠️ File not found: {filepath}")
        return
    
    import struct
    
    with open(filepath, "rb") as f:
        # Read header size (first 8 bytes)
        header_size_bytes = f.read(8)
        if len(header_size_bytes) < 8:
            print("   ⚠️ Invalid safetensors file (too small)")
            return
        
        header_size = struct.unpack('<Q', header_size_bytes)[0]
        
        # Read and parse header
        header_json = f.read(header_size)
        
        try:
            header = json.loads(header_json)
            
            print(f"\nFile size: {os.path.getsize(filepath)} bytes")
            print(f"Header size: {header_size} bytes")
            print(f"File format: Safetensors")
            print("\n📦 Tensor contents:")
            
            for key, value in header.items():
                if key == "__metadata__":
                    print(f"   Metadata: {value}")
                else:
                    shape = value.get("shape", "unknown")
                    dtype = value.get("dtype", "unknown")
                    print(f"   • {key}: shape={shape}, dtype={dtype}")
            
            print("\n🔒 Security assessment:")
            print("   ✅ SAFE - Safetensors cannot contain executable code")
            print("   ✅ Format contains only: header metadata + raw tensor bytes")
            print("   ✅ No Python instructions, no __reduce__, no eval")
            
        except json.JSONDecodeError:
            print("   ⚠️ Could not parse header as JSON")

def main():
    print_header("MODEL FILE SCANNER")
    print("""
This tool scans model files for potentially malicious content.

As Chapter 17 explains:
"Tools like ModelScan detect suspicious constructs in serialized
model files, including pickle opcodes that invoke dangerous functions."
""")
    
    # Check if test files exist
    pickle_file = "suspicious_model.pkl"
    safe_file = "clean_model.safetensors"
    
    if not os.path.exists(pickle_file):
        print(f"\n⚠️ Test files not found. Run create_test_models.py first:")
        print(f"   python create_test_models.py")
        
        create = input("\nCreate test files now? (y/n): ").strip().lower()
        if create in ['y', 'yes']:
            import create_test_models
            create_test_models.main()
        else:
            return
    
    # Check if ModelScan is installed
    if check_modelscan_installed():
        print_header("SCANNING WITH MODELSCAN")
        
        # Scan pickle file
        print("\n" + "─" * 65)
        print("SCANNING PICKLE FILE (potentially dangerous format)")
        print("─" * 65)
        run_modelscan(pickle_file)
        
        # Scan safetensors file
        print("\n" + "─" * 65)
        print("SCANNING SAFETENSORS FILE (safe format)")
        print("─" * 65)
        run_modelscan(safe_file)
        
    else:
        print("\n⚠️ ModelScan not installed. Install with:")
        print("   pip install modelscan")
        print("\nUsing built-in pattern analysis instead...")
        
        print_header("PATTERN ANALYSIS (BASIC)")
        
        # Basic analysis without ModelScan
        print("\n" + "─" * 65)
        print("ANALYZING PICKLE FILE")
        print("─" * 65)
        analyze_without_modelscan(pickle_file)
        
        print("\n" + "─" * 65)
        print("ANALYZING SAFETENSORS FILE")
        print("─" * 65)
        analyze_safetensors(safe_file)
    
    # Summary
    print_header("SCAN SUMMARY")
    print("""
📋 FINDINGS:

PICKLE FILE (suspicious_model.pkl):
   ⚠️  Contains patterns associated with code execution
   ⚠️  Format allows arbitrary code execution during load
   ⚠️  Should NOT be loaded without additional validation
   
SAFETENSORS FILE (clean_model.safetensors):
   ✅ Safe format - cannot contain executable code
   ✅ Can be loaded without code execution risk
   ✅ Preferred format for model distribution

─────────────────────────────────────────────────────────────────

⚠️  IMPORTANT LIMITATIONS (from Chapter 17):

"In December 2025, JFrog Security Research disclosed three critical
zero-day vulnerabilities in PickleScan, each rated CVSS 9.3."

Scanner bypasses include:
  • File extension manipulation (CVE-2025-10155)
  • CRC error handling exploits (CVE-2025-10156)  
  • Denylist granularity gaps (CVE-2025-10157)

ModelScan is valuable but NOT a complete solution. Always:
  1. Prefer safetensors format when available
  2. Load untrusted pickle files only in isolated environments
  3. Combine scanning with behavioral testing
  4. Maintain an internal registry of validated models

─────────────────────────────────────────────────────────────────

Next: Run compare_formats.py to understand the structural differences.
""")

if __name__ == "__main__":
    main()
