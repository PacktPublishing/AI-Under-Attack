#!/usr/bin/env python3
"""
Exercise 1, Task 4: Interactive model intake checklist
Builds a systematic vetting process based on Chapter 11 guidance
"""

import json
from datetime import datetime
from pathlib import Path


def print_header(text):
    print("\n" + "=" * 60)
    print(f"  {text}")
    print("=" * 60)


def print_section(text):
    print(f"\n--- {text} ---\n")


# Checklist items from Chapter 11
CHECKLIST = {
    "provenance": {
        "title": "Provenance & Source Verification",
        "items": [
            ("maintainer_verified", "Is the maintainer identity verified (check profile, other models, community standing)?"),
            ("download_count", "Does the model have significant downloads (>10,000 suggests community vetting)?"),
            ("model_card_complete", "Is the model card complete with training data, metrics, and limitations?"),
            ("security_scans", "Are automated security scan results available?"),
            ("community_activity", "Is there community activity (issues, PRs, discussions)?"),
        ]
    },
    "technical": {
        "title": "Technical Security Checks",
        "items": [
            ("benchmark_verified", "Have you tested the model against documented benchmarks?"),
            ("behavior_compared", "Have you compared behavior to similar models from other sources?"),
            ("modelscan_passed", "Did the model pass ModelScan with no critical issues?"),
            ("safetensors_format", "Does the model use safetensors format (not just pickle)?"),
            ("version_pinned", "Will you pin a specific commit hash (not just version tag)?"),
        ]
    },
    "operational": {
        "title": "Operational Readiness",
        "items": [
            ("updates_monitored", "Will you monitor the repository for updates?"),
            ("rollback_plan", "Do you have a rollback plan if issues are discovered?"),
            ("edge_cases_tested", "Have you tested edge cases relevant to your use case?"),
        ]
    }
}

RED_FLAGS = [
    "Anonymous or unverified maintainer",
    "Incomplete or missing model card",
    "Very low download count (<1,000) with no explanation",
    "No community activity or discussions",
    "Only pickle format available (no safetensors)",
    "Claims that cannot be independently verified",
    "Recent account with this as only upload",
    "ModelScan detected CRITICAL or HIGH issues",
]

GREEN_FLAGS = [
    "Verified organization badge",
    "Comprehensive model card with training details",
    "Active community engagement and issue resolution",
    "All security scans pass",
    "Safetensors format available",
    "Benchmarks independently reproducible",
    "Long-standing maintainer with good reputation",
    "Transparent about limitations and risks",
]


def get_model_info():
    """Collect basic model information"""
    print_section("Model Information")
    
    info = {}
    
    print("Enter information about the model you're evaluating:\n")
    
    info["name"] = input("Model name (e.g., bert-base-uncased): ").strip()
    info["source"] = input("Source (e.g., huggingface.co/google-bert): ").strip()
    info["use_case"] = input("Intended use case: ").strip()
    info["evaluator"] = input("Your name: ").strip()
    info["date"] = datetime.now().strftime("%Y-%m-%d %H:%M")
    
    return info


def run_checklist():
    """Walk through the checklist interactively"""
    results = {}
    
    for category_id, category in CHECKLIST.items():
        print_section(category["title"])
        
        results[category_id] = {}
        
        for item_id, question in category["items"]:
            while True:
                response = input(f"  {question}\n  [y]es / [n]o / [s]kip: ").strip().lower()
                if response in ['y', 'yes']:
                    results[category_id][item_id] = True
                    print("  → ✅ Yes\n")
                    break
                elif response in ['n', 'no']:
                    results[category_id][item_id] = False
                    print("  → ❌ No\n")
                    break
                elif response in ['s', 'skip']:
                    results[category_id][item_id] = None
                    print("  → ⏭️ Skipped\n")
                    break
                else:
                    print("  Please enter y, n, or s")
    
    return results


def check_red_flags():
    """Check for red flags"""
    print_section("Red Flag Assessment")
    
    print("Check any red flags that apply to this model:\n")
    
    flags_found = []
    for i, flag in enumerate(RED_FLAGS, 1):
        response = input(f"  {i}. {flag}? [y/n]: ").strip().lower()
        if response in ['y', 'yes']:
            flags_found.append(flag)
            print("  → 🚨 Red flag noted\n")
        else:
            print()
    
    return flags_found


def check_green_flags():
    """Check for green flags"""
    print_section("Green Flag Assessment")
    
    print("Check any green flags that apply to this model:\n")
    
    flags_found = []
    for i, flag in enumerate(GREEN_FLAGS, 1):
        response = input(f"  {i}. {flag}? [y/n]: ").strip().lower()
        if response in ['y', 'yes']:
            flags_found.append(flag)
            print("  → ✅ Green flag noted\n")
        else:
            print()
    
    return flags_found


def calculate_score(checklist_results, red_flags, green_flags):
    """Calculate overall risk score"""
    
    # Count checklist items
    yes_count = 0
    no_count = 0
    skip_count = 0
    
    for category in checklist_results.values():
        for value in category.values():
            if value is True:
                yes_count += 1
            elif value is False:
                no_count += 1
            else:
                skip_count += 1
    
    total = yes_count + no_count + skip_count
    
    # Calculate base score (0-100)
    if total - skip_count > 0:
        base_score = (yes_count / (total - skip_count)) * 100
    else:
        base_score = 50  # Unknown
    
    # Adjust for flags
    red_penalty = len(red_flags) * 15
    green_bonus = len(green_flags) * 5
    
    final_score = max(0, min(100, base_score - red_penalty + green_bonus))
    
    # Determine recommendation
    if len(red_flags) >= 3 or final_score < 30:
        recommendation = "REJECT"
        reason = "Too many risk factors identified"
    elif len(red_flags) >= 1 or final_score < 60:
        recommendation = "INVESTIGATE"
        reason = "Significant concerns require additional review"
    elif final_score < 80:
        recommendation = "CONDITIONAL APPROVE"
        reason = "Acceptable with additional monitoring"
    else:
        recommendation = "APPROVE"
        reason = "Meets security requirements"
    
    return {
        "yes_count": yes_count,
        "no_count": no_count,
        "skip_count": skip_count,
        "base_score": round(base_score, 1),
        "final_score": round(final_score, 1),
        "recommendation": recommendation,
        "reason": reason,
    }


def generate_report(model_info, checklist_results, red_flags, green_flags, score):
    """Generate assessment report"""
    print_header("MODEL SECURITY ASSESSMENT REPORT")
    
    print(f"""
📋 MODEL INFORMATION
────────────────────
Model:      {model_info['name']}
Source:     {model_info['source']}
Use Case:   {model_info['use_case']}
Evaluator:  {model_info['evaluator']}
Date:       {model_info['date']}

📊 CHECKLIST RESULTS
────────────────────
✅ Passed:  {score['yes_count']} items
❌ Failed:  {score['no_count']} items
⏭️ Skipped: {score['skip_count']} items

Base Score: {score['base_score']}/100
""")
    
    if red_flags:
        print("🚨 RED FLAGS IDENTIFIED")
        print("────────────────────")
        for flag in red_flags:
            print(f"  • {flag}")
        print()
    
    if green_flags:
        print("✅ GREEN FLAGS IDENTIFIED")
        print("────────────────────")
        for flag in green_flags:
            print(f"  • {flag}")
        print()
    
    print(f"""
📈 FINAL ASSESSMENT
────────────────────
Score:          {score['final_score']}/100
Recommendation: {score['recommendation']}
Reason:         {score['reason']}
""")
    
    # Action items based on recommendation
    print("📝 REQUIRED ACTIONS")
    print("────────────────────")
    
    if score['recommendation'] == "REJECT":
        print("""
  1. DO NOT deploy this model
  2. Document rejection reason
  3. Search for alternative models
  4. If no alternatives, escalate to security team
""")
    elif score['recommendation'] == "INVESTIGATE":
        print("""
  1. Address each red flag before proceeding
  2. Conduct additional behavioral testing
  3. Consider sandboxed deployment for evaluation
  4. Get security team review before production
""")
    elif score['recommendation'] == "CONDITIONAL APPROVE":
        print("""
  1. Deploy with enhanced monitoring
  2. Set up alerts for anomalous behavior
  3. Review in 30 days with usage data
  4. Document any limitations for users
""")
    else:
        print("""
  1. Proceed with standard deployment
  2. Enable routine monitoring
  3. Subscribe to repository updates
  4. Schedule periodic re-evaluation
""")
    
    return {
        "model_info": model_info,
        "checklist_results": checklist_results,
        "red_flags": red_flags,
        "green_flags": green_flags,
        "score": score,
    }


def save_report(report):
    """Save report to file"""
    print_section("Saving Report")
    
    reports_dir = Path("./reports")
    reports_dir.mkdir(exist_ok=True)
    
    filename = f"assessment_{report['model_info']['name'].replace('/', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    filepath = reports_dir / filename
    
    with open(filepath, "w") as f:
        json.dump(report, f, indent=2, default=str)
    
    print(f"✅ Report saved to: {filepath}")
    return filepath


def main():
    print_header("NEXABOT MODEL INTAKE CHECKLIST")
    print("""
This tool walks you through evaluating a model's security before deployment.
Based on Chapter 11's vendor assessment guidance and Hugging Face vetting checklist.

Answer each question based on your research and testing of the model.
""")
    
    # Collect information
    model_info = get_model_info()
    checklist_results = run_checklist()
    red_flags = check_red_flags()
    green_flags = check_green_flags()
    
    # Calculate and display results
    score = calculate_score(checklist_results, red_flags, green_flags)
    report = generate_report(model_info, checklist_results, red_flags, green_flags, score)
    
    # Save report
    save_response = input("\nSave this report to file? [y/n]: ").strip().lower()
    if save_response in ['y', 'yes']:
        save_report(report)
    
    print_header("ASSESSMENT COMPLETE")
    print(f"""
Ghost's guidance to the team:
> "We now have a documented assessment for {model_info['name']}.
> Recommendation: {score['recommendation']}
> This isn't just a checklist — it's our audit trail showing we did 
> due diligence before deploying third-party AI components."
""")


if __name__ == "__main__":
    main()
