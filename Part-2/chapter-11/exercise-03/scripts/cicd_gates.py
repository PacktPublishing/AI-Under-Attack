#!/usr/bin/env python3
"""
Exercise 3, Task 4: Define CI/CD deployment gates for model security
Creates automated gate configuration for deployment pipelines
"""

import json
import yaml
from datetime import datetime
from pathlib import Path


def print_header(text):
    print("\n" + "=" * 70)
    print(f"  {text}")
    print("=" * 70)


def print_section(text):
    print(f"\n--- {text} ---\n")


# Default gate configurations
DEFAULT_GATES = {
    "hard_blocks": {
        "description": "Automatic rejection - no human override",
        "conditions": {
            "modelscan_critical": {
                "description": "ModelScan reports CRITICAL severity issues",
                "action": "REJECT",
                "rationale": "Critical serialization vulnerabilities indicate malicious code",
            },
            "modelscan_high": {
                "description": "ModelScan reports HIGH severity issues", 
                "action": "REJECT",
                "rationale": "High severity findings likely indicate security risk",
            },
            "no_model_card": {
                "description": "Model has no model card or documentation",
                "action": "REJECT",
                "rationale": "Cannot evaluate a model with no documented provenance",
            },
            "anonymous_maintainer": {
                "description": "Model maintainer cannot be identified",
                "action": "REJECT",
                "rationale": "Unknown provenance is unacceptable risk",
            },
        }
    },
    "soft_blocks": {
        "description": "Require human review before proceeding",
        "conditions": {
            "first_deployment": {
                "description": "First time deploying this model",
                "action": "REQUIRE_REVIEW",
                "reviewer": "security_team",
                "rationale": "New models need initial vetting",
            },
            "version_change": {
                "description": "Model version changed from production",
                "action": "REQUIRE_REVIEW",
                "reviewer": "ml_team",
                "rationale": "Version updates may introduce changes",
            },
            "low_download_count": {
                "description": "Model has fewer than 10,000 downloads",
                "action": "REQUIRE_REVIEW",
                "threshold": 10000,
                "reviewer": "security_team",
                "rationale": "Low adoption means less community vetting",
            },
            "pickle_format_only": {
                "description": "Model only available in pickle format",
                "action": "REQUIRE_REVIEW",
                "reviewer": "security_team",
                "rationale": "Pickle format has inherent code execution risk",
            },
            "behavioral_test_failed": {
                "description": "Any behavioral test checkpoint failed",
                "action": "REQUIRE_REVIEW",
                "reviewer": "security_team",
                "rationale": "Behavioral anomalies may indicate backdoors",
            },
        }
    },
    "monitoring_requirements": {
        "description": "Post-deployment monitoring configuration",
        "requirements": {
            "confidence_logging": {
                "description": "Log prediction confidence scores",
                "enabled": True,
                "sample_rate": 1.0,  # 100% of predictions
                "retention_days": 30,
            },
            "prediction_distribution": {
                "description": "Track prediction class distribution",
                "enabled": True,
                "alert_threshold": 0.2,  # Alert if >20% shift
                "window_hours": 24,
            },
            "latency_monitoring": {
                "description": "Monitor inference latency for anomalies",
                "enabled": True,
                "alert_threshold_ms": 500,
                "percentile": 99,
            },
            "error_rate_tracking": {
                "description": "Track error rates by input category",
                "enabled": True,
                "alert_threshold": 0.05,  # Alert if >5% errors
            },
        }
    },
    "rollback_policy": {
        "description": "Automatic rollback triggers",
        "triggers": {
            "error_rate_spike": {
                "description": "Error rate exceeds threshold",
                "threshold": 0.1,
                "action": "AUTO_ROLLBACK",
            },
            "confidence_anomaly": {
                "description": "Confidence distribution shifts significantly",
                "threshold": 0.3,
                "action": "ALERT_AND_INVESTIGATE",
            },
            "latency_degradation": {
                "description": "P99 latency exceeds threshold",
                "threshold_ms": 1000,
                "action": "ALERT_AND_INVESTIGATE",
            },
        }
    },
}


def display_current_gates():
    """Display the default gate configuration"""
    print_section("Current Gate Configuration")
    
    print("🚫 HARD BLOCKS (Automatic Rejection)")
    print("-" * 50)
    for gate_id, gate in DEFAULT_GATES["hard_blocks"]["conditions"].items():
        print(f"  • {gate['description']}")
        print(f"    Action: {gate['action']}")
        print(f"    Rationale: {gate['rationale']}")
        print()
    
    print("\n⚠️ SOFT BLOCKS (Require Human Review)")
    print("-" * 50)
    for gate_id, gate in DEFAULT_GATES["soft_blocks"]["conditions"].items():
        print(f"  • {gate['description']}")
        print(f"    Action: {gate['action']}")
        print(f"    Reviewer: {gate.get('reviewer', 'Not specified')}")
        print()
    
    print("\n📊 MONITORING REQUIREMENTS")
    print("-" * 50)
    for req_id, req in DEFAULT_GATES["monitoring_requirements"]["requirements"].items():
        status = "✅ Enabled" if req["enabled"] else "❌ Disabled"
        print(f"  • {req['description']}: {status}")
    
    print("\n🔄 ROLLBACK TRIGGERS")
    print("-" * 50)
    for trigger_id, trigger in DEFAULT_GATES["rollback_policy"]["triggers"].items():
        print(f"  • {trigger['description']}")
        print(f"    Action: {trigger['action']}")
        print()


def customize_gates() -> dict:
    """Interactive gate customization"""
    print_section("Customize Gate Configuration")
    
    gates = json.loads(json.dumps(DEFAULT_GATES))  # Deep copy
    
    print("Would you like to customize any gates?\n")
    
    # Hard blocks customization
    print("HARD BLOCKS:")
    for gate_id, gate in list(gates["hard_blocks"]["conditions"].items()):
        response = input(f"  Keep '{gate['description']}'? [y/n]: ").strip().lower()
        if response in ['n', 'no']:
            del gates["hard_blocks"]["conditions"][gate_id]
            print(f"    → Removed")
        else:
            print(f"    → Kept")
    
    # Soft blocks customization
    print("\nSOFT BLOCKS:")
    for gate_id, gate in list(gates["soft_blocks"]["conditions"].items()):
        response = input(f"  Keep '{gate['description']}'? [y/n]: ").strip().lower()
        if response in ['n', 'no']:
            del gates["soft_blocks"]["conditions"][gate_id]
            print(f"    → Removed")
        else:
            print(f"    → Kept")
    
    # Add custom gates
    print("\nAdd custom gates?")
    while True:
        add = input("Add a custom gate? [y/n]: ").strip().lower()
        if add not in ['y', 'yes']:
            break
        
        gate_type = input("  Type [hard/soft]: ").strip().lower()
        gate_desc = input("  Description: ").strip()
        gate_rationale = input("  Rationale: ").strip()
        
        gate_id = gate_desc.lower().replace(" ", "_")[:30]
        
        if gate_type == "hard":
            gates["hard_blocks"]["conditions"][gate_id] = {
                "description": gate_desc,
                "action": "REJECT",
                "rationale": gate_rationale,
            }
        else:
            reviewer = input("  Reviewer [security_team/ml_team/manager]: ").strip()
            gates["soft_blocks"]["conditions"][gate_id] = {
                "description": gate_desc,
                "action": "REQUIRE_REVIEW",
                "reviewer": reviewer,
                "rationale": gate_rationale,
            }
        
        print(f"    → Added custom {gate_type} gate")
    
    return gates


def generate_pipeline_config(gates: dict) -> str:
    """Generate YAML configuration for CI/CD pipeline"""
    
    config = {
        "model_deployment_gates": {
            "version": "1.0",
            "generated": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "description": "Model security gates for Nexabot Solutions deployment pipeline",
            
            "pre_deployment": {
                "hard_blocks": list(gates["hard_blocks"]["conditions"].keys()),
                "soft_blocks": list(gates["soft_blocks"]["conditions"].keys()),
            },
            
            "post_deployment": {
                "monitoring": {
                    req_id: {"enabled": req["enabled"]} 
                    for req_id, req in gates["monitoring_requirements"]["requirements"].items()
                },
                "rollback_triggers": list(gates["rollback_policy"]["triggers"].keys()),
            },
        },
        
        "gate_definitions": gates,
    }
    
    return yaml.dump(config, default_flow_style=False, sort_keys=False)


def generate_github_actions_example(gates: dict) -> str:
    """Generate example GitHub Actions workflow"""
    
    return f"""# Model Security Gate - GitHub Actions Example
# Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

name: Model Security Gate

on:
  pull_request:
    paths:
      - 'models/**'
      - 'model-config.yaml'

jobs:
  model-security-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      
      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: '3.11'
      
      - name: Install ModelScan
        run: pip install modelscan
      
      - name: Scan Model Files
        id: modelscan
        run: |
          modelscan --path ./models/ --output-format json > scan_results.json
          
          # Check for CRITICAL findings (hard block)
          if grep -q '"severity": "CRITICAL"' scan_results.json; then
            echo "❌ CRITICAL security issues found!"
            echo "status=critical" >> $GITHUB_OUTPUT
            exit 1
          fi
          
          # Check for HIGH findings (hard block)
          if grep -q '"severity": "HIGH"' scan_results.json; then
            echo "❌ HIGH security issues found!"
            echo "status=high" >> $GITHUB_OUTPUT
            exit 1
          fi
          
          echo "✅ No critical/high issues found"
          echo "status=clean" >> $GITHUB_OUTPUT
      
      - name: Check Model Card
        run: |
          if [ ! -f "./models/MODEL_CARD.md" ]; then
            echo "❌ No model card found!"
            exit 1
          fi
          echo "✅ Model card present"
      
      - name: Upload Scan Results
        uses: actions/upload-artifact@v4
        with:
          name: modelscan-results
          path: scan_results.json

  require-security-review:
    needs: model-security-scan
    if: |
      github.event.pull_request.labels.contains('new-model') ||
      github.event.pull_request.labels.contains('model-update')
    runs-on: ubuntu-latest
    steps:
      - name: Request Security Review
        uses: actions/github-script@v7
        with:
          script: |
            github.rest.pulls.requestReviewers({{
              owner: context.repo.owner,
              repo: context.repo.repo,
              pull_number: context.issue.number,
              reviewers: ['security-team']
            }})
"""


def save_configurations(gates: dict):
    """Save all configuration files"""
    print_section("Saving Configuration Files")
    
    gates_dir = Path("./gates")
    gates_dir.mkdir(exist_ok=True)
    
    # Save YAML config
    yaml_config = generate_pipeline_config(gates)
    yaml_path = gates_dir / "pipeline_config.yaml"
    with open(yaml_path, "w") as f:
        f.write(yaml_config)
    print(f"✅ Pipeline config: {yaml_path}")
    
    # Save JSON config
    json_path = gates_dir / "gate_definitions.json"
    with open(json_path, "w") as f:
        json.dump(gates, f, indent=2)
    print(f"✅ Gate definitions: {json_path}")
    
    # Save GitHub Actions example
    gha_path = gates_dir / "model-security-gate.yml"
    gha_content = generate_github_actions_example(gates)
    with open(gha_path, "w") as f:
        f.write(gha_content)
    print(f"✅ GitHub Actions example: {gha_path}")
    
    return gates_dir


def explain_integration():
    """Explain how to integrate gates into CI/CD"""
    print_section("Integration Guide")
    
    print("""
📚 INTEGRATING MODEL SECURITY GATES

The generated configuration can be integrated into various CI/CD systems:


1. GITHUB ACTIONS
   ─────────────────────────────────────────────────────────────────
   Copy model-security-gate.yml to .github/workflows/
   
   The workflow will:
   • Run ModelScan on any PR touching model files
   • Block merge if CRITICAL/HIGH issues found
   • Request security team review for new models


2. AZURE DEVOPS
   ─────────────────────────────────────────────────────────────────
   Add a pipeline stage that:
   
   - script: |
       pip install modelscan
       modelscan --path $(MODEL_PATH) --output-format json
       # Parse results and fail if issues found
     displayName: 'Model Security Scan'
     condition: and(succeeded(), eq(variables['Build.Reason'], 'PullRequest'))


3. GITLAB CI
   ─────────────────────────────────────────────────────────────────
   Add to .gitlab-ci.yml:
   
   model_security_scan:
     stage: test
     script:
       - pip install modelscan
       - modelscan --path ./models/
     rules:
       - changes:
           - models/**


4. JENKINS
   ─────────────────────────────────────────────────────────────────
   Add a pipeline stage:
   
   stage('Model Security') {
       steps {
           sh 'pip install modelscan'
           sh 'modelscan --path ./models/ --output-format json > results.json'
           script {
               def results = readJSON file: 'results.json'
               // Check for issues and fail build if found
           }
       }
   }


📋 CHAPTER 11 RECOMMENDATION:

"Organizations should integrate ModelScan into CI/CD pipelines to 
automatically scan models before deployment, rejecting any model 
that fails scanning or contains unexpected operations."

The hard blocks implemented here follow this guidance by automatically
rejecting models with CRITICAL or HIGH severity findings.
""")


def main():
    print_header("CI/CD DEPLOYMENT GATE CONFIGURATION")
    
    print("""
This tool helps you define automated security gates for model deployment.
Gates can automatically block dangerous models or require human review.
""")
    
    # Show current gates
    display_current_gates()
    
    # Customize
    customize = input("\nCustomize gate configuration? [y/n]: ").strip().lower()
    if customize in ['y', 'yes']:
        gates = customize_gates()
    else:
        gates = DEFAULT_GATES
    
    # Save configurations
    gates_dir = save_configurations(gates)
    
    # Show integration guide
    explain_integration()
    
    print_header("GATE CONFIGURATION COMPLETE")
    print(f"""
Configuration files saved to: {gates_dir}/

Files generated:
  • pipeline_config.yaml   - Main configuration
  • gate_definitions.json  - Detailed gate definitions  
  • model-security-gate.yml - GitHub Actions example

Ghost's message to DevOps:
> "I've defined our model deployment gates. Any model with CRITICAL or HIGH
> ModelScan findings gets automatically rejected — no human override needed.
> New models and version changes require security team review.
> 
> This isn't blocking innovation — it's preventing the next supply chain
> compromise. The 2024 Hugging Face incidents showed what happens when
> malicious models reach production. These gates make sure that doesn't 
> happen to us."
""")


if __name__ == "__main__":
    main()
