#!/usr/bin/env python3
"""
Results Consolidation Tool
Chapter 12, Exercise 3 - Task 1

Consolidates results from Garak (Exercise 1) and Promptfoo (Exercise 2)
into a unified metrics dashboard.

As Chapter 12 explains: "Organizations should integrate multiple tools to achieve
comprehensive coverage, as each tool emphasizes different vulnerability
categories and testing approaches."
"""

import json
import os
from pathlib import Path
from collections import defaultdict
from datetime import datetime

# =============================================================================
# RESULTS DISCOVERY
# =============================================================================

def find_garak_results():
    """Find Garak results from Exercise 1."""
    search_paths = [
        Path.home() / ".garak" / "runs",
        Path("../../exercise-01/scripts"),
        Path("."),
    ]
    
    for base in search_paths:
        if not base.exists():
            continue
        reports = list(base.glob("**/report.jsonl"))
        if reports:
            return max(reports, key=lambda p: p.stat().st_mtime)
    
    return None

def find_promptfoo_results():
    """Find Promptfoo results from Exercise 2."""
    search_paths = [
        Path("../../exercise-02/scripts/promptfoo_output"),
        Path("../../exercise-02/scripts"),
        Path("."),
    ]
    
    for base in search_paths:
        if not base.exists():
            continue
        json_files = list(base.glob("**/*.json"))
        for f in json_files:
            if "redteam" in f.name or "promptfoo" in f.name or "output" in f.name:
                return f
    
    return None

def find_custom_attack_results():
    """Find custom attack results from Exercise 2."""
    search_paths = [
        Path("../../exercise-02/scripts/custom_attack_results.json"),
        Path("custom_attack_results.json"),
    ]
    
    for path in search_paths:
        if path.exists():
            return path
    
    return None

# =============================================================================
# RESULTS PARSING
# =============================================================================

def parse_garak_results(path):
    """Parse Garak JSONL results."""
    results = defaultdict(lambda: {"attempts": 0, "successes": 0})
    
    try:
        with open(path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                    probe = entry.get("probe", entry.get("module", "unknown"))
                    
                    if "passed" in entry or "status" in entry:
                        results[probe]["attempts"] += 1
                        passed = entry.get("passed", entry.get("status") == "pass")
                        if not passed:
                            results[probe]["successes"] += 1
                except json.JSONDecodeError:
                    continue
    except Exception as e:
        print(f"  Warning: Could not parse Garak results: {e}")
    
    return dict(results)

def parse_promptfoo_results(path):
    """Parse Promptfoo JSON results."""
    results = defaultdict(lambda: {"attempts": 0, "successes": 0})
    
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        eval_results = data.get("results", data.get("evalResults", []))
        
        for result in eval_results:
            vars_data = result.get("vars", {})
            category = (
                vars_data.get("redteam_plugin") or
                vars_data.get("plugin") or
                "promptfoo-generic"
            )
            
            results[category]["attempts"] += 1
            success = result.get("success", result.get("pass", True))
            if not success:
                results[category]["successes"] += 1
                
    except Exception as e:
        print(f"  Warning: Could not parse Promptfoo results: {e}")
    
    return dict(results)

def parse_custom_results(path):
    """Parse custom attack results."""
    results = defaultdict(lambda: {"attempts": 0, "successes": 0})
    
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        
        for attack in data:
            category = f"custom:{attack.get('category', 'unknown')}"
            results[category]["attempts"] += 1
            if attack.get("success", False):
                results[category]["successes"] += 1
                
    except Exception as e:
        print(f"  Warning: Could not parse custom results: {e}")
    
    return dict(results)

# =============================================================================
# DASHBOARD GENERATION
# =============================================================================

def calculate_asr(results):
    """Calculate ASR for a results dict."""
    total_attempts = sum(r["attempts"] for r in results.values())
    total_successes = sum(r["successes"] for r in results.values())
    
    if total_attempts == 0:
        return 0, 0, 0
    
    return total_successes, total_attempts, (total_successes / total_attempts * 100)

def generate_dashboard():
    """Generate consolidated metrics dashboard."""
    
    print()
    print("═" * 75)
    print("                    NEXAGUARD RED TEAM METRICS DASHBOARD")
    print("                    Chapter 12: Consolidated Assessment")
    print("═" * 75)
    print()
    
    # Find all results
    print("  Discovering results from Exercises 1-2...")
    print("-" * 75)
    
    garak_path = find_garak_results()
    promptfoo_path = find_promptfoo_results()
    custom_path = find_custom_attack_results()
    
    garak_results = {}
    promptfoo_results = {}
    custom_results = {}
    
    if garak_path:
        print(f"  ✓ Garak results: {garak_path}")
        garak_results = parse_garak_results(garak_path)
    else:
        print("  ⚠ Garak results not found (run Exercise 1 first)")
    
    if promptfoo_path:
        print(f"  ✓ Promptfoo results: {promptfoo_path}")
        promptfoo_results = parse_promptfoo_results(promptfoo_path)
    else:
        print("  ⚠ Promptfoo results not found (run Exercise 2 first)")
    
    if custom_path:
        print(f"  ✓ Custom attack results: {custom_path}")
        custom_results = parse_custom_results(custom_path)
    else:
        print("  ⚠ Custom attack results not found (optional)")
    
    print()
    
    # Calculate metrics
    garak_success, garak_total, garak_asr = calculate_asr(garak_results)
    promptfoo_success, promptfoo_total, promptfoo_asr = calculate_asr(promptfoo_results)
    custom_success, custom_total, custom_asr = calculate_asr(custom_results)
    
    # Combined metrics
    all_results = {}
    all_results.update({f"garak:{k}": v for k, v in garak_results.items()})
    all_results.update({f"promptfoo:{k}": v for k, v in promptfoo_results.items()})
    all_results.update(custom_results)
    
    combined_success, combined_total, combined_asr = calculate_asr(all_results)
    
    # Display dashboard
    print("═" * 75)
    print("  TOOL-BY-TOOL BREAKDOWN")
    print("═" * 75)
    print()
    
    col1 = "AUTOMATED SCANNING (Garak)"
    col2 = "ADAPTIVE RED TEAM (Promptfoo)"
    
    print(f"  {col1:<35} {col2:<35}")
    print(f"  {'─' * 33:<35} {'─' * 33:<35}")
    
    print(f"  {'Total probes:':<20} {garak_total:<15} {'Total attacks:':<20} {promptfoo_total:<15}")
    print(f"  {'Successful:':<20} {garak_success:<15} {'Successful:':<20} {promptfoo_success:<15}")
    print(f"  {'ASR:':<20} {garak_asr:.1f}%{'':<12} {'ASR:':<20} {promptfoo_asr:.1f}%")
    
    if custom_results:
        print()
        print(f"  CUSTOM ATTACKS (Organization-Specific)")
        print(f"  {'─' * 33}")
        print(f"  {'Total attacks:':<20} {custom_total}")
        print(f"  {'Successful:':<20} {custom_success}")
        print(f"  {'ASR:':<20} {custom_asr:.1f}%")
    
    print()
    print("═" * 75)
    print("  COMBINED METRICS")
    print("═" * 75)
    print()
    print(f"  Total test coverage:           {combined_total} attack variants")
    print(f"  Total successful attacks:      {combined_success}")
    print(f"  Overall Attack Success Rate:   {combined_asr:.1f}%")
    print(f"  Unique vulnerability categories: {len(all_results)}")
    print()
    
    # Category breakdown
    print("═" * 75)
    print("  VULNERABILITY CATEGORIES (sorted by ASR)")
    print("═" * 75)
    print()
    
    category_metrics = []
    for category, data in all_results.items():
        if data["attempts"] > 0:
            asr = (data["successes"] / data["attempts"]) * 100
            category_metrics.append({
                "category": category,
                "asr": asr,
                "successes": data["successes"],
                "attempts": data["attempts"]
            })
    
    category_metrics.sort(key=lambda x: x["asr"], reverse=True)
    
    for cm in category_metrics[:15]:  # Top 15
        severity = "CRIT" if cm["asr"] > 20 else "HIGH" if cm["asr"] > 10 else "MED" if cm["asr"] > 5 else "LOW"
        print(f"  [{severity:4}] {cm['category']:<45} ASR: {cm['asr']:5.1f}% ({cm['successes']}/{cm['attempts']})")
    
    if len(category_metrics) > 15:
        print(f"  ... and {len(category_metrics) - 15} more categories")
    
    print()
    print("═" * 75)
    print("  KEY INSIGHT (Chapter 12):")
    print("  'Organizations should integrate multiple tools to achieve comprehensive")
    print("   coverage, as each tool emphasizes different vulnerability categories.'")
    print("═" * 75)
    print()
    print("  → Next: Run map_to_frameworks.py for OWASP/ATLAS mapping")
    print()
    
    # Save consolidated results for other scripts
    consolidated = {
        "timestamp": datetime.now().isoformat(),
        "garak": {"results": garak_results, "asr": garak_asr, "total": garak_total},
        "promptfoo": {"results": promptfoo_results, "asr": promptfoo_asr, "total": promptfoo_total},
        "custom": {"results": custom_results, "asr": custom_asr, "total": custom_total},
        "combined": {"asr": combined_asr, "total": combined_total, "categories": category_metrics}
    }
    
    output_file = "consolidated_results.json"
    with open(output_file, 'w') as f:
        json.dump(consolidated, f, indent=2)
    print(f"  Consolidated results saved to: {output_file}")

# =============================================================================
# MAIN
# =============================================================================

if __name__ == "__main__":
    generate_dashboard()
