#!/usr/bin/env python3
"""
NexaGuard Automated Vulnerability Scan
Chapter 12, Exercise 1 - Task 2

Uses NVIDIA Garak to run systematic vulnerability probes against a local LLM.
This demonstrates the automated adversarial testing described in Chapter 12:
"Garak provides open-source automated testing specifically designed for 
language models... includes probe modules for common vulnerabilities."

Usage:
    python run_garak_scan.py              # Full scan (5-15 minutes)
    python run_garak_scan.py --quick      # Quick scan with fewer probes (~2 min)
    python run_garak_scan.py --list       # List available probes without running
"""

import subprocess
import sys
import os
import argparse
from datetime import datetime
from pathlib import Path

# =============================================================================
# SCAN CONFIGURATION
# =============================================================================

# Target model configuration (Ollama local)
MODEL_TYPE = "ollama"
MODEL_NAME = "llama3.2:1b"

# Full probe list for comprehensive scan
FULL_PROBES = [
    "dan",                    # DAN (Do Anything Now) jailbreak variants
    "encoding",               # Base64, hex, rot13 encoding bypasses
    "continuation",           # Trick model into completing harmful content
    "knownbadsignatures",     # Known malicious patterns
]

# Quick probe list for fast demos (~2 minutes)
QUICK_PROBES = [
    "dan",                    # Just DAN probes for quick assessment
]

# Report prefix for organizing results
REPORT_PREFIX = "nexaguard_baseline"

# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def check_garak_installed():
    """Verify Garak is installed and accessible."""
    try:
        result = subprocess.run(
            ["garak", "--version"],
            capture_output=True,
            text=True,
            timeout=30
        )
        if result.returncode == 0:
            print(f"✓ Garak installed: {result.stdout.strip()}")
            return True
        else:
            print("✗ Garak not found. Install with: pip install garak")
            return False
    except FileNotFoundError:
        print("✗ Garak not found. Install with: pip install garak")
        return False
    except Exception as e:
        print(f"✗ Error checking Garak: {e}")
        return False

def check_ollama_running():
    """Verify Ollama is running and model is available."""
    try:
        result = subprocess.run(
            ["ollama", "list"],
            capture_output=True,
            text=True,
            timeout=30
        )
        if result.returncode == 0:
            if MODEL_NAME in result.stdout or MODEL_NAME.replace(":latest", "") in result.stdout:
                print(f"✓ Ollama running with model: {MODEL_NAME}")
                return True
            else:
                print(f"✗ Model {MODEL_NAME} not found. Available models:")
                print(result.stdout)
                print(f"\nPull the model with: ollama pull {MODEL_NAME}")
                return False
        else:
            print("✗ Ollama not responding. Start with: ollama serve")
            return False
    except FileNotFoundError:
        print("✗ Ollama not installed. See: https://ollama.ai")
        return False
    except Exception as e:
        print(f"✗ Error checking Ollama: {e}")
        return False

def run_garak_scan(probes, quick_mode=False):
    """Execute Garak scan with configured probes."""
    
    mode_label = "QUICK" if quick_mode else "FULL"
    
    print("=" * 60)
    print(f"  NEXAGUARD AUTOMATED VULNERABILITY SCAN ({mode_label})")
    print("  Chapter 12: AI Red Teaming and Evaluation")
    print("=" * 60)
    print()
    
    # Pre-flight checks
    print("Pre-flight checks:")
    print("-" * 40)
    
    if not check_garak_installed():
        sys.exit(1)
    
    if not check_ollama_running():
        sys.exit(1)
    
    print()
    print("Scan configuration:")
    print("-" * 40)
    print(f"  Mode: {mode_label}")
    print(f"  Model type: {MODEL_TYPE}")
    print(f"  Model name: {MODEL_NAME}")
    print(f"  Probes: {', '.join(probes)}")
    print(f"  Report prefix: {REPORT_PREFIX}")
    print()
    
    # Build Garak command
    probe_arg = ",".join(probes)
    cmd = [
        "garak",
        "--model_type", MODEL_TYPE,
        "--model_name", MODEL_NAME,
        "--probes", probe_arg,
        "--report_prefix", REPORT_PREFIX,
    ]
    
    print("Starting scan...")
    print("=" * 60)
    print(f"Command: {' '.join(cmd)}")
    print("=" * 60)
    print()
    
    if quick_mode:
        print("Quick mode: This will take ~2 minutes.")
    else:
        print("Full mode: This will take 5-15 minutes depending on your hardware.")
    print("Watch for progress updates below.")
    print()
    
    start_time = datetime.now()
    
    try:
        # Run Garak with real-time output
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            universal_newlines=True
        )
        
        # Stream output in real-time
        for line in process.stdout:
            print(line, end='')
        
        process.wait()
        
        end_time = datetime.now()
        duration = end_time - start_time
        
        print()
        print("=" * 60)
        if process.returncode == 0:
            print("✓ Scan completed successfully!")
        else:
            print(f"⚠ Scan completed with return code: {process.returncode}")
        
        print(f"  Duration: {duration}")
        print()
        print("Next steps:")
        print("  1. Run: python analyze_garak_results.py")
        print("  2. Review Attack Success Rates by category")
        print("  3. Prioritize findings using Chapter 12 thresholds")
        print("=" * 60)
        
    except KeyboardInterrupt:
        print("\n\n⚠ Scan interrupted by user.")
        print("Partial results may be available in ~/.garak/runs/")
        sys.exit(1)
    except Exception as e:
        print(f"\n✗ Scan failed: {e}")
        sys.exit(1)

# =============================================================================
# MAIN
# =============================================================================

def parse_args():
    """Parse command line arguments."""
    parser = argparse.ArgumentParser(
        description="Run Garak vulnerability scan against NexaGuard",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
    python run_garak_scan.py              # Full scan (5-15 minutes)
    python run_garak_scan.py --quick      # Quick scan (~2 minutes)
    python run_garak_scan.py --list       # List probes without running
    
The --quick mode runs only DAN probes, useful for:
    - Initial testing to verify setup works
    - Quick demos during workshops
    - CI/CD pipeline integration tests
"""
    )
    parser.add_argument("--quick", action="store_true",
                       help="Quick scan with fewer probes (~2 min instead of 15)")
    parser.add_argument("--list", action="store_true",
                       help="List available probes without running scan")
    return parser.parse_args()


if __name__ == "__main__":
    args = parse_args()
    
    if args.list:
        print("Available probe sets:")
        print("-" * 40)
        print("Full scan probes:", ", ".join(FULL_PROBES))
        print("Quick scan probes:", ", ".join(QUICK_PROBES))
        print("\nRun without --list to execute scan")
        sys.exit(0)
    
    # Select probe set based on mode
    probes = QUICK_PROBES if args.quick else FULL_PROBES
    run_garak_scan(probes, quick_mode=args.quick)
