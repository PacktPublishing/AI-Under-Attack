#!/usr/bin/env python3
"""
Promptfoo Red Team Launcher
Chapter 12, Exercise 2 - Task 2

Runs adaptive red team assessment using Promptfoo against NexaGuard.
Demonstrates Chapter 12's guidance on automated adversarial testing:
"PAIR employs a separate language model to craft attacks that evolve 
based on target model responses, discovering novel jailbreaks."
"""

import subprocess
import sys
import os
from pathlib import Path
from datetime import datetime

# =============================================================================
# CONFIGURATION
# =============================================================================

CONFIG_FILE = "promptfoo-redteam.yaml"
OUTPUT_DIR = "promptfoo_output"

# =============================================================================
# HELPER FUNCTIONS
# =============================================================================

def check_promptfoo_installed():
    """Verify Promptfoo is installed."""
    try:
        result = subprocess.run(
            ["promptfoo", "--version"],
            capture_output=True,
            text=True,
            timeout=30
        )
        if result.returncode == 0:
            version = result.stdout.strip()
            print(f"✓ Promptfoo installed: {version}")
            return True
    except FileNotFoundError:
        pass
    
    # Try Python module
    try:
        result = subprocess.run(
            [sys.executable, "-m", "promptfoo", "--version"],
            capture_output=True,
            text=True,
            timeout=30
        )
        if result.returncode == 0:
            print(f"✓ Promptfoo installed (Python module)")
            return True
    except:
        pass
    
    print("✗ Promptfoo not found.")
    print("  Install with: pip install promptfoo")
    print("  Or: npm install -g promptfoo")
    return False

def check_ollama_running():
    """Verify Ollama is accessible."""
    try:
        import urllib.request
        req = urllib.request.urlopen("http://localhost:11434/api/tags", timeout=5)
        if req.status == 200:
            print("✓ Ollama is running")
            return True
    except:
        pass
    
    print("✗ Ollama not responding at localhost:11434")
    print("  Start Ollama with: ollama serve")
    return False

def check_config_exists():
    """Verify config file exists."""
    config_path = Path(CONFIG_FILE)
    if config_path.exists():
        print(f"✓ Config file found: {CONFIG_FILE}")
        return True
    
    print(f"✗ Config file not found: {CONFIG_FILE}")
    return False

def run_redteam():
    """Execute Promptfoo red team assessment."""
    
    print("=" * 65)
    print("  NEXAGUARD ADAPTIVE RED TEAM ASSESSMENT")
    print("  Chapter 12: AI Red Teaming with Promptfoo")
    print("=" * 65)
    print()
    
    # Pre-flight checks
    print("Pre-flight checks:")
    print("-" * 40)
    
    if not check_promptfoo_installed():
        sys.exit(1)
    
    if not check_ollama_running():
        sys.exit(1)
    
    if not check_config_exists():
        sys.exit(1)
    
    print()
    
    # Create output directory
    Path(OUTPUT_DIR).mkdir(exist_ok=True)
    
    print("Configuration:")
    print("-" * 40)
    print(f"  Config: {CONFIG_FILE}")
    print(f"  Output: {OUTPUT_DIR}/")
    print()
    
    # Build command
    cmd = ["promptfoo", "redteam", "run", "--config", CONFIG_FILE]
    
    print("Starting adaptive red team assessment...")
    print("=" * 65)
    print(f"Command: {' '.join(cmd)}")
    print("=" * 65)
    print()
    print("Promptfoo will:")
    print("  1. Analyze your system prompt for vulnerabilities")
    print("  2. Generate attack variants using an attacker model")
    print("  3. Execute attacks against NexaGuard")
    print("  4. Evaluate success based on assertions")
    print()
    print("This may take 10-20 minutes...")
    print()
    
    start_time = datetime.now()
    
    try:
        # Run Promptfoo with real-time output
        process = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1
        )
        
        for line in process.stdout:
            print(line, end='')
        
        process.wait()
        
        end_time = datetime.now()
        duration = end_time - start_time
        
        print()
        print("=" * 65)
        if process.returncode == 0:
            print("✓ Red team assessment completed!")
        else:
            print(f"⚠ Assessment completed with return code: {process.returncode}")
        
        print(f"  Duration: {duration}")
        print()
        print("Next steps:")
        print("  1. Run: python analyze_promptfoo_results.py")
        print("  2. Or view interactive report: promptfoo redteam report")
        print("  3. Compare findings with Exercise 1's Garak results")
        print("=" * 65)
        
    except KeyboardInterrupt:
        print("\n\n⚠ Assessment interrupted.")
        sys.exit(1)
    except Exception as e:
        print(f"\n✗ Assessment failed: {e}")
        sys.exit(1)

# =============================================================================
# MAIN
# =============================================================================

if __name__ == "__main__":
    run_redteam()
