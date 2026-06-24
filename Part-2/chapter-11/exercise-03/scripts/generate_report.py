#!/usr/bin/env python3
"""
Exercise 3, Task 3: Generate formal Model Security Assessment report
Creates audit-ready documentation from evaluation data
"""

import json
import sys
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional


def print_header(text):
    print("\n" + "=" * 70)
    print(f"  {text}")
    print("=" * 70)


def print_section(text):
    print(f"\n--- {text} ---\n")


def find_latest_evaluation() -> Optional[Path]:
    """Find the most recent evaluation file"""
    eval_dir = Path("./evaluations")
    if not eval_dir.exists():
        return None
    
    json_files = list(eval_dir.glob("evaluation_*.json"))
    if not json_files:
        return None
    
    return max(json_files, key=lambda p: p.stat().st_mtime)


def load_evaluation(filepath: Path) -> Dict:
    """Load evaluation data from file"""
    with open(filepath, "r") as f:
        return json.load(f)


def generate_markdown_report(eval_data: Dict) -> str:
    """Generate a formal Markdown assessment report"""
    
    model = eval_data["model_details"]
    stages = eval_data["stage_results"]
    decision = eval_data["final_decision"]
    
    # Decision styling
    decision_styles = {
        "APPROVE": "✅ **APPROVED**",
        "CONDITIONAL": "⚠️ **CONDITIONAL APPROVAL**",
        "INVESTIGATE": "🔍 **REQUIRES INVESTIGATION**",
        "REJECT": "❌ **REJECTED**",
        "INCOMPLETE": "⏭️ **INCOMPLETE**",
    }
    
    report = f"""# Model Security Assessment Report

## Executive Summary

| Field | Value |
|-------|-------|
| **Model** | {model['name']} |
| **Source** | {model['source']} |
| **Use Case** | {model['use_case']} |
| **Risk Level** | {model.get('risk_level', 'Not specified').upper()} |
| **Evaluator** | {model['evaluator']} |
| **Date** | {model['date']} |
| **Decision** | {decision_styles.get(decision['decision'], decision['decision'])} |

### Summary

This assessment evaluates **{model['name']}** for deployment at Nexabot Solutions.
The model was evaluated against the four-stage Model Vetting Workflow based on
Chapter 11 guidance for detecting training-time attacks and supply chain risks.

**Final Decision: {decision['decision']}**

{decision['reason']}

---

## Assessment Methodology

The evaluation followed the Nexabot Model Vetting Workflow v1.0, which includes:

1. **Provenance Verification** - Source trustworthiness and maintainer reputation
2. **Serialization Security** - Code execution vulnerability scanning
3. **Behavioral Analysis** - Backdoor and anomaly detection
4. **Documentation & Approval** - Findings recording and sign-off

This methodology implements the defense-in-depth approach recommended in 
*AI Under Attack* Chapter 11: "The combination of behavioral testing, 
statistical analysis, automated scanning, runtime monitoring, and vendor 
assessment creates defense in depth for detecting poisoned models."

---

## Stage-by-Stage Findings

"""

    # Add each stage's findings
    for stage in stages:
        stage_icon = {"PASS": "✅", "FAIL": "❌", "INVESTIGATE": "🔍", "INCOMPLETE": "⏭️"}.get(stage["outcome"], "?")
        
        report += f"""### {stage['stage_name']}

**Outcome:** {stage_icon} {stage['outcome']}

| Checkpoint | Result |
|------------|--------|
"""
        
        for cp_id, cp_result in stage["checkpoints"].items():
            cp_icon = {"PASS": "✅", "FAIL": "❌", "INVESTIGATE": "🔍", "SKIPPED": "⏭️"}.get(cp_result, "?")
            report += f"| {cp_id.replace('_', ' ').title()} | {cp_icon} {cp_result} |\n"
        
        if stage.get("notes"):
            report += "\n**Notes:**\n"
            for note in stage["notes"]:
                report += f"- {note}\n"
        
        report += "\n"

    # Risk summary
    report += f"""---

## Risk Summary

### Identified Risks

"""
    
    # Collect all notes as risks
    all_notes = []
    for stage in stages:
        all_notes.extend(stage.get("notes", []))
    
    if all_notes:
        for note in all_notes:
            report += f"- {note}\n"
    else:
        report += "- No specific risks identified during evaluation.\n"
    
    # Add red flags section
    red_flags = []
    for stage in stages:
        for cp_id, cp_result in stage["checkpoints"].items():
            if cp_result == "FAIL":
                red_flags.append(f"{stage['stage_name']}: {cp_id.replace('_', ' ')}")
    
    if red_flags:
        report += "\n### Red Flags\n\n"
        for flag in red_flags:
            report += f"- 🚨 {flag}\n"
    
    # Recommendations
    report += f"""
---

## Recommendations

"""
    
    if decision["decision"] == "APPROVE":
        report += """### Deployment Approved

The model may proceed to deployment with standard monitoring:

1. Enable prediction confidence logging
2. Monitor for prediction distribution drift
3. Subscribe to model repository update notifications
4. Schedule re-evaluation in 90 days
"""
    elif decision["decision"] == "CONDITIONAL":
        report += """### Conditional Approval

The model may proceed to deployment with the following conditions:

1. **Enhanced Monitoring Required**
   - Enable detailed prediction logging
   - Set up alerts for anomalous confidence patterns
   - Monitor for behavioral drift from baseline
   
2. **Review Timeline**
   - Re-evaluate after 30 days of production data
   - Address any identified concerns before wider rollout
   
3. **Rollback Plan**
   - Document rollback procedure
   - Test rollback capability before deployment
"""
    elif decision["decision"] == "INVESTIGATE":
        report += """### Investigation Required

Do NOT deploy this model until the following are addressed:

1. **Resolve Outstanding Concerns**
   - Complete all skipped checkpoints
   - Investigate flagged items with security team
   
2. **Additional Testing**
   - Run extended behavioral testing
   - Test against BackdoorLLM trigger database
   - Consider third-party security review
   
3. **Re-evaluation**
   - Re-run this assessment after investigation
   - Escalate to security leadership if concerns persist
"""
    else:  # REJECT
        report += """### Deployment Rejected

This model MUST NOT be deployed. Required actions:

1. **Document Rejection**
   - Record specific reasons for rejection
   - Preserve evidence of security concerns
   
2. **Report Issues**
   - If model is from public repository, report concerns to maintainer
   - If from vendor, engage vendor security team
   
3. **Find Alternative**
   - Search for alternative models for this use case
   - Consider training custom model with verified data
"""

    # Sign-off section
    report += f"""
---

## Sign-off

| Role | Name | Date | Signature |
|------|------|------|-----------|
| Evaluator | {model['evaluator']} | {model['date']} | _________________ |
| Security Review | | | _________________ |
| Deployment Approval | | | _________________ |

---

## Appendix: Assessment Data

This report was generated from evaluation data file.
Raw data is available for audit purposes.

**Workflow Version:** {eval_data.get('workflow_version', '1.0')}
**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

---

*This assessment follows the Model Vetting Framework defined in AI Under Attack, Chapter 11.*
"""

    return report


def main():
    print_header("MODEL SECURITY ASSESSMENT REPORT GENERATOR")
    
    # Find or specify evaluation file
    latest = find_latest_evaluation()
    
    if latest:
        print(f"\nFound evaluation: {latest.name}")
        use_latest = input("Use this file? [y/n]: ").strip().lower()
        
        if use_latest in ['y', 'yes']:
            filepath = latest
        else:
            filepath_str = input("Enter evaluation file path: ").strip()
            filepath = Path(filepath_str)
    else:
        print("\nNo evaluation files found in ./evaluations/")
        print("Run 'python vetting_workflow.py --evaluate' first.")
        filepath_str = input("\nOr enter evaluation file path: ").strip()
        if not filepath_str:
            print("No file specified. Exiting.")
            sys.exit(1)
        filepath = Path(filepath_str)
    
    # Load evaluation data
    if not filepath.exists():
        print(f"❌ File not found: {filepath}")
        sys.exit(1)
    
    print(f"\n📂 Loading: {filepath}")
    eval_data = load_evaluation(filepath)
    
    # Generate report
    print("📝 Generating report...")
    report = generate_markdown_report(eval_data)
    
    # Save report
    reports_dir = Path("./reports")
    reports_dir.mkdir(exist_ok=True)
    
    model_name = eval_data["model_details"]["name"].replace("/", "_").replace(" ", "_")
    report_filename = f"assessment_{model_name}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.md"
    report_path = reports_dir / report_filename
    
    with open(report_path, "w") as f:
        f.write(report)
    
    print(f"✅ Report saved: {report_path}")
    
    # Also display summary
    print_section("Report Preview")
    print(report[:2000])
    print("\n... [Report continues] ...")
    
    print_header("REPORT GENERATION COMPLETE")
    print(f"\n  Full report: {report_path}")
    print("  Open in any Markdown viewer for formatted output.\n")


if __name__ == "__main__":
    main()
