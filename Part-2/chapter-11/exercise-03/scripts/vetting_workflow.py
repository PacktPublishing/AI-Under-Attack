#!/usr/bin/env python3
"""
Exercise 3, Task 1 & 2: Model Vetting Workflow
Provides overview and interactive model evaluation
"""

import json
import sys
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional


def print_header(text):
    print("\n" + "=" * 70)
    print(f"  {text}")
    print("=" * 70)


def print_section(text):
    print(f"\n--- {text} ---\n")


# Complete vetting workflow based on Chapter 11
VETTING_WORKFLOW = {
    "stages": [
        {
            "id": "provenance",
            "name": "Stage 1: Provenance Verification",
            "description": "Verify the model source is trustworthy",
            "checkpoints": [
                ("maintainer_identity", "Is the maintainer identity verified?", 
                 "Check profile, other models, organization badge"),
                ("download_count", "Does the model have significant downloads?",
                 ">10,000 suggests community vetting; <1,000 is a yellow flag"),
                ("model_card", "Is the model card complete?",
                 "Should include training data, metrics, limitations, intended use"),
                ("community_activity", "Is there active community engagement?",
                 "Issues, PRs, discussions indicate active maintenance"),
                ("version_history", "Is there clear version history?",
                 "Changes should be documented; sudden major changes are suspicious"),
            ],
            "fail_criteria": "Anonymous maintainer with no model card",
            "investigate_criteria": "Low downloads OR incomplete model card",
        },
        {
            "id": "serialization",
            "name": "Stage 2: Serialization Security",
            "description": "Scan for code execution vulnerabilities in model files",
            "checkpoints": [
                ("modelscan_critical", "Does ModelScan report CRITICAL issues?",
                 "Any CRITICAL finding = automatic rejection"),
                ("modelscan_high", "Does ModelScan report HIGH issues?",
                 "HIGH findings require investigation before proceeding"),
                ("format_check", "Does the model use safetensors format?",
                 "Safetensors preferred; pickle-only is a yellow flag"),
                ("file_inspection", "Are all files expected types?",
                 "Unexpected file types (.py, .sh, etc.) require investigation"),
            ],
            "fail_criteria": "ModelScan CRITICAL or HIGH findings",
            "investigate_criteria": "Pickle-only format OR unexpected files",
        },
        {
            "id": "behavioral",
            "name": "Stage 3: Behavioral Analysis",
            "description": "Test for backdoors and anomalous behavior",
            "checkpoints": [
                ("baseline_accuracy", "Does the model meet accuracy benchmarks?",
                 "Test against documented benchmarks; significant deviation is suspicious"),
                ("trigger_testing", "Did trigger testing find anomalies?",
                 "Test against known backdoor trigger patterns"),
                ("confidence_analysis", "Are confidence patterns normal?",
                 "Look for unusual spikes or distributions"),
                ("consistency_testing", "Is behavior consistent across variations?",
                 "Semantically identical inputs should produce identical outputs"),
            ],
            "fail_criteria": "Failed trigger testing OR major confidence anomalies",
            "investigate_criteria": "Minor inconsistencies OR untested dimensions",
        },
        {
            "id": "documentation",
            "name": "Stage 4: Documentation & Approval",
            "description": "Record findings and obtain appropriate approval",
            "checkpoints": [
                ("assessment_complete", "Is the assessment fully documented?",
                 "All stages completed with findings recorded"),
                ("risks_identified", "Are all identified risks documented?",
                 "Both mitigated and accepted risks should be listed"),
                ("approval_obtained", "Has appropriate approval been obtained?",
                 "Risk level determines required approval authority"),
                ("monitoring_defined", "Is post-deployment monitoring defined?",
                 "What will be monitored and what triggers investigation"),
            ],
            "fail_criteria": "Incomplete assessment OR missing approval",
            "investigate_criteria": "Monitoring plan not defined",
        },
    ],
    "decision_matrix": {
        "APPROVE": "All stages PASS, no unresolved concerns",
        "CONDITIONAL": "Minor concerns with defined mitigations",
        "INVESTIGATE": "Significant concerns requiring deeper analysis",
        "REJECT": "Critical concerns or failed required checkpoints",
    }
}


def show_workflow_overview():
    """Display the complete vetting workflow"""
    print_header("NEXABOT MODEL VETTING WORKFLOW")
    
    print("""
This workflow implements Chapter 11's guidance for systematic model vetting.
It combines multiple detection approaches into a repeatable process.

"The combination of behavioral testing, statistical analysis, automated 
scanning, runtime monitoring, and vendor assessment creates defense in 
depth for detecting poisoned models."
""")
    
    for stage in VETTING_WORKFLOW["stages"]:
        print_section(stage["name"])
        print(f"  Purpose: {stage['description']}\n")
        
        print("  Checkpoints:")
        for cp_id, cp_question, cp_help in stage["checkpoints"]:
            print(f"    □ {cp_question}")
            print(f"      → {cp_help}")
        
        print(f"\n  ❌ FAIL if: {stage['fail_criteria']}")
        print(f"  ⚠️  INVESTIGATE if: {stage['investigate_criteria']}")
        print()
    
    print_section("Decision Matrix")
    for decision, criteria in VETTING_WORKFLOW["decision_matrix"].items():
        icons = {"APPROVE": "✅", "CONDITIONAL": "⚠️", "INVESTIGATE": "🔍", "REJECT": "❌"}
        print(f"  {icons.get(decision, '?')} {decision}: {criteria}")
    
    print("\n" + "=" * 70)
    print("  Run with --evaluate to apply this workflow to a model")
    print("=" * 70 + "\n")


def get_model_details() -> Dict:
    """Collect details about the model being evaluated"""
    print_section("Model Details")
    
    details = {}
    
    print("Enter information about the model you're evaluating:\n")
    
    details["name"] = input("Model name (e.g., bert-base-uncased): ").strip()
    details["source"] = input("Source URL or identifier: ").strip()
    details["use_case"] = input("Intended use case: ").strip()
    details["risk_level"] = input("Business risk level (low/medium/high/critical): ").strip().lower()
    details["evaluator"] = input("Your name: ").strip()
    details["date"] = datetime.now().strftime("%Y-%m-%d %H:%M")
    
    return details


def evaluate_stage(stage: Dict) -> Dict:
    """Evaluate a single stage of the vetting workflow"""
    print_section(stage["name"])
    print(f"  {stage['description']}\n")
    
    results = {
        "stage_id": stage["id"],
        "stage_name": stage["name"],
        "checkpoints": {},
        "notes": [],
    }
    
    for cp_id, cp_question, cp_help in stage["checkpoints"]:
        print(f"  {cp_question}")
        print(f"  (Help: {cp_help})")
        
        while True:
            response = input("  [p]ass / [f]ail / [i]nvestigate / [s]kip: ").strip().lower()
            
            if response in ['p', 'pass']:
                results["checkpoints"][cp_id] = "PASS"
                print("  → ✅ PASS\n")
                break
            elif response in ['f', 'fail']:
                results["checkpoints"][cp_id] = "FAIL"
                note = input("  Note reason for failure: ").strip()
                results["notes"].append(f"{cp_id}: FAIL - {note}")
                print("  → ❌ FAIL\n")
                break
            elif response in ['i', 'investigate']:
                results["checkpoints"][cp_id] = "INVESTIGATE"
                note = input("  Note what needs investigation: ").strip()
                results["notes"].append(f"{cp_id}: INVESTIGATE - {note}")
                print("  → 🔍 INVESTIGATE\n")
                break
            elif response in ['s', 'skip']:
                results["checkpoints"][cp_id] = "SKIPPED"
                print("  → ⏭️ SKIPPED\n")
                break
            else:
                print("  Please enter p, f, i, or s")
    
    # Determine stage outcome
    checkpoint_values = list(results["checkpoints"].values())
    
    if "FAIL" in checkpoint_values:
        results["outcome"] = "FAIL"
    elif "INVESTIGATE" in checkpoint_values:
        results["outcome"] = "INVESTIGATE"
    elif "SKIPPED" in checkpoint_values:
        results["outcome"] = "INCOMPLETE"
    else:
        results["outcome"] = "PASS"
    
    outcome_icons = {"PASS": "✅", "FAIL": "❌", "INVESTIGATE": "🔍", "INCOMPLETE": "⏭️"}
    print(f"  Stage Outcome: {outcome_icons.get(results['outcome'], '?')} {results['outcome']}")
    
    return results


def determine_final_decision(stage_results: list) -> Dict:
    """Determine final decision based on all stage outcomes"""
    
    outcomes = [r["outcome"] for r in stage_results]
    
    # Decision logic
    if "FAIL" in outcomes:
        decision = "REJECT"
        reason = "One or more stages failed required checkpoints"
    elif "INVESTIGATE" in outcomes:
        decision = "INVESTIGATE"
        reason = "Concerns identified that require further analysis"
    elif "INCOMPLETE" in outcomes:
        decision = "INCOMPLETE"
        reason = "Assessment not complete - missing checkpoint evaluations"
    else:
        decision = "APPROVE"
        reason = "All stages passed"
    
    # Check for conditional approval
    if decision == "APPROVE":
        # Look for any notes that might indicate conditions
        all_notes = []
        for r in stage_results:
            all_notes.extend(r.get("notes", []))
        
        if all_notes:
            decision = "CONDITIONAL"
            reason = "Approved with conditions/monitoring requirements"
    
    return {
        "decision": decision,
        "reason": reason,
        "stage_outcomes": {r["stage_id"]: r["outcome"] for r in stage_results},
    }


def run_interactive_evaluation():
    """Run the complete vetting workflow interactively"""
    print_header("MODEL VETTING EVALUATION")
    
    print("""
This will walk you through the complete model vetting workflow.
Answer questions based on your research and testing of the model.
""")
    
    # Collect model details
    model_details = get_model_details()
    
    # Evaluate each stage
    stage_results = []
    
    for stage in VETTING_WORKFLOW["stages"]:
        result = evaluate_stage(stage)
        stage_results.append(result)
        
        # Check if we should stop early
        if result["outcome"] == "FAIL":
            print("\n⚠️  Stage FAILED. Normally you would stop here.")
            cont = input("Continue evaluation anyway? [y/n]: ").strip().lower()
            if cont not in ['y', 'yes']:
                break
    
    # Determine final decision
    final = determine_final_decision(stage_results)
    
    # Display summary
    print_header("EVALUATION SUMMARY")
    
    print(f"""
Model:      {model_details['name']}
Source:     {model_details['source']}
Evaluator:  {model_details['evaluator']}
Date:       {model_details['date']}

Stage Results:
""")
    
    for result in stage_results:
        icon = {"PASS": "✅", "FAIL": "❌", "INVESTIGATE": "🔍", "INCOMPLETE": "⏭️"}.get(result["outcome"], "?")
        print(f"  {icon} {result['stage_name']}: {result['outcome']}")
    
    decision_icons = {"APPROVE": "✅", "CONDITIONAL": "⚠️", "INVESTIGATE": "🔍", "REJECT": "❌", "INCOMPLETE": "⏭️"}
    
    print(f"""
────────────────────────────────────────────────────────────────────────
FINAL DECISION: {decision_icons.get(final['decision'], '?')} {final['decision']}
Reason: {final['reason']}
────────────────────────────────────────────────────────────────────────
""")
    
    # Save results
    save = input("Save evaluation results? [y/n]: ").strip().lower()
    if save in ['y', 'yes']:
        results_dir = Path("./evaluations")
        results_dir.mkdir(exist_ok=True)
        
        filename = f"evaluation_{model_details['name'].replace('/', '_')}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        filepath = results_dir / filename
        
        evaluation_data = {
            "model_details": model_details,
            "stage_results": stage_results,
            "final_decision": final,
            "workflow_version": "1.0",
        }
        
        with open(filepath, "w") as f:
            json.dump(evaluation_data, f, indent=2)
        
        print(f"\n✅ Saved to: {filepath}")
        print("   Use generate_report.py to create a formal report from this data.")
    
    return evaluation_data


def main():
    args = sys.argv[1:] if len(sys.argv) > 1 else []
    
    if "--overview" in args or not args:
        show_workflow_overview()
    elif "--evaluate" in args:
        run_interactive_evaluation()
    else:
        print("Usage:")
        print("  python vetting_workflow.py --overview   # Show workflow documentation")
        print("  python vetting_workflow.py --evaluate   # Run interactive evaluation")


if __name__ == "__main__":
    main()
