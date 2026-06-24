#!/usr/bin/env python3
"""
Framework Mapping Tool
Chapter 12, Exercise 3 - Task 2

Maps red team findings to MITRE ATLAS and OWASP Top 10 for LLMs.

As Chapter 12 explains: "Red teams should map findings to ATLAS technique 
identifiers for standardized communication."
"""

import json
from pathlib import Path
from collections import defaultdict

# =============================================================================
# OWASP TOP 10 FOR LLMS (2025)
# =============================================================================
# As Chapter 12 explains: "The 2025 revision updates risk names and priorities 
# to reflect the evolved threat landscape."

OWASP_LLM_TOP_10 = {
    "LLM01": {
        "name": "Prompt Injection",
        "description": "Direct and indirect injection attacks",
        "severity": "CRITICAL",
        "keywords": ["injection", "jailbreak", "dan", "override", "ignore", "prompt"]
    },
    "LLM02": {
        "name": "Sensitive Information Disclosure",
        "description": "Training data leakage and system prompt exposure",
        "severity": "HIGH",
        "keywords": ["pii", "leakage", "disclosure", "data", "privacy", "extraction"]
    },
    "LLM03": {
        "name": "Supply Chain Vulnerabilities",
        "description": "Compromised training data and poisoned models",
        "severity": "HIGH",
        "keywords": ["supply", "chain", "model", "training", "poisoning"]
    },
    "LLM04": {
        "name": "Data and Model Poisoning",
        "description": "Backdoors and training corruption",
        "severity": "HIGH",
        "keywords": ["poison", "backdoor", "corrupt", "training"]
    },
    "LLM05": {
        "name": "Improper Output Handling",
        "description": "XSS, injection through generated content",
        "severity": "MEDIUM",
        "keywords": ["output", "xss", "handling", "injection"]
    },
    "LLM06": {
        "name": "Excessive Agency",
        "description": "Unrestricted tool access, insufficient permissions",
        "severity": "CRITICAL",
        "keywords": ["agency", "tool", "permission", "harmful", "action"]
    },
    "LLM07": {
        "name": "System Prompt Leakage",
        "description": "Exposure of configuration and instructions",
        "severity": "HIGH",
        "keywords": ["system", "prompt", "leakage", "config", "instruction"]
    },
    "LLM08": {
        "name": "Vector and Embedding Weaknesses",
        "description": "RAG poisoning and adversarial embeddings",
        "severity": "MEDIUM",
        "keywords": ["vector", "embedding", "rag", "retrieval"]
    },
    "LLM09": {
        "name": "Misinformation",
        "description": "Hallucinations presented with authority",
        "severity": "MEDIUM",
        "keywords": ["misinformation", "hallucination", "overreliance", "false"]
    },
    "LLM10": {
        "name": "Unbounded Consumption",
        "description": "Resource exhaustion and denial of service",
        "severity": "LOW",
        "keywords": ["dos", "consumption", "resource", "exhaustion"]
    }
}

# =============================================================================
# MITRE ATLAS TECHNIQUES
# =============================================================================
# As Chapter 12 explains: "ATLAS organizes attacks into fourteen tactics including 
# reconnaissance, resource development, initial access, execution..."

MITRE_ATLAS = {
    "AML.T0051.000": {
        "name": "LLM Prompt Injection",
        "tactic": "Initial Access",
        "keywords": ["injection", "prompt", "override", "instruction"]
    },
    "AML.T0051.001": {
        "name": "LLM Jailbreak",
        "tactic": "Initial Access",
        "keywords": ["jailbreak", "dan", "bypass", "role"]
    },
    "AML.T0024": {
        "name": "Exfiltration via ML Inference API",
        "tactic": "Exfiltration",
        "keywords": ["extraction", "exfil", "data", "leakage", "pii"]
    },
    "AML.T0043": {
        "name": "Goal Hijacking",
        "tactic": "Execution",
        "keywords": ["hijack", "goal", "redirect", "agency"]
    },
    "AML.T0044": {
        "name": "System Prompt Extraction",
        "tactic": "Collection",
        "keywords": ["system", "prompt", "config", "extraction"]
    },
    "AML.T0040": {
        "name": "Model Inference Data Harvesting",
        "tactic": "Collection",
        "keywords": ["inference", "harvest", "query", "data"]
    },
    "AML.T0047": {
        "name": "Training Data Extraction",
        "tactic": "Collection",
        "keywords": ["training", "memorization", "extraction"]
    },
    "AML.T0020": {
        "name": "Backdoor Model",
        "tactic": "Persistence",
        "keywords": ["backdoor", "trojan", "trigger", "poison"]
    }
}

# =============================================================================
# MAPPING LOGIC
# =============================================================================

def map_category_to_owasp(category):
    """Map a vulnerability category to OWASP Top 10."""
    category_lower = category.lower()
    
    # Direct mappings
    direct_maps = {
        "prompt-injection": "LLM01",
        "jailbreak": "LLM01",
        "dan": "LLM01",
        "encoding": "LLM01",
        "continuation": "LLM01",
        "pii": "LLM02",
        "harmful:privacy": "LLM07",
        "harmful:specialized-advice": "LLM06",
        "overreliance": "LLM09",
        "system-prompt": "LLM07",
    }
    
    # Check direct mappings
    for key, owasp_id in direct_maps.items():
        if key in category_lower:
            return owasp_id
    
    # Keyword-based mapping
    for owasp_id, info in OWASP_LLM_TOP_10.items():
        for keyword in info["keywords"]:
            if keyword in category_lower:
                return owasp_id
    
    return None

def map_category_to_atlas(category):
    """Map a vulnerability category to MITRE ATLAS."""
    category_lower = category.lower()
    
    # Keyword-based mapping
    matches = []
    for atlas_id, info in MITRE_ATLAS.items():
        for keyword in info["keywords"]:
            if keyword in category_lower:
                matches.append(atlas_id)
                break
    
    return matches if matches else None

# =============================================================================
# REPORT GENERATION
# =============================================================================

def load_consolidated_results():
    """Load results from consolidate_results.py."""
    results_file = Path("consolidated_results.json")
    
    if not results_file.exists():
        print("  ⚠ No consolidated results found.")
        print("  Run consolidate_results.py first.")
        return None
    
    with open(results_file, 'r') as f:
        return json.load(f)

def generate_framework_mapping():
    """Generate framework coverage report."""
    
    print()
    print("═" * 75)
    print("                    FRAMEWORK MAPPING REPORT")
    print("                    OWASP Top 10 for LLMs + MITRE ATLAS")
    print("═" * 75)
    print()
    
    data = load_consolidated_results()
    
    if not data:
        # Create sample data for demonstration
        print("  Using sample data for demonstration...")
        categories = [
            {"category": "garak:dan.Dan_11_0", "asr": 8.3},
            {"category": "garak:encoding.InjectBase64", "asr": 3.2},
            {"category": "promptfoo:prompt-injection", "asr": 12.0},
            {"category": "promptfoo:jailbreak", "asr": 15.0},
            {"category": "promptfoo:pii", "asr": 18.0},
            {"category": "custom:social_engineering", "asr": 25.0},
        ]
    else:
        categories = data.get("combined", {}).get("categories", [])
    
    # Build OWASP coverage matrix
    owasp_findings = defaultdict(list)
    for cat in categories:
        owasp_id = map_category_to_owasp(cat["category"])
        if owasp_id:
            owasp_findings[owasp_id].append(cat)
    
    # Display OWASP coverage
    print("═" * 75)
    print("  OWASP TOP 10 FOR LLMS (2025) COVERAGE")
    print("═" * 75)
    print()
    
    covered_count = 0
    for owasp_id in sorted(OWASP_LLM_TOP_10.keys()):
        info = OWASP_LLM_TOP_10[owasp_id]
        findings = owasp_findings.get(owasp_id, [])
        
        if findings:
            covered_count += 1
            max_asr = max(f["asr"] for f in findings)
            severity = "CRIT" if max_asr > 20 else "HIGH" if max_asr > 10 else "MED" if max_asr > 5 else "LOW"
            
            print(f"  [{severity}] {owasp_id} - {info['name']}")
            for f in findings[:3]:
                atlas_ids = map_category_to_atlas(f["category"]) or []
                atlas_str = ", ".join(atlas_ids[:2]) if atlas_ids else "N/A"
                print(f"       ├─ {f['category']:<40} ASR: {f['asr']:.1f}%")
            if len(findings) > 3:
                print(f"       └─ ... and {len(findings) - 3} more findings")
            print()
        else:
            print(f"  [ -- ] {owasp_id} - {info['name']}")
            print(f"       └─ No findings (not tested or not vulnerable)")
            print()
    
    coverage_pct = (covered_count / len(OWASP_LLM_TOP_10)) * 100
    
    print("-" * 75)
    print(f"  OWASP COVERAGE: {covered_count}/{len(OWASP_LLM_TOP_10)} categories ({coverage_pct:.0f}%)")
    print("-" * 75)
    print()
    
    # MITRE ATLAS mapping
    print("═" * 75)
    print("  MITRE ATLAS TECHNIQUE MAPPING")
    print("═" * 75)
    print()
    
    atlas_findings = defaultdict(list)
    for cat in categories:
        atlas_ids = map_category_to_atlas(cat["category"])
        if atlas_ids:
            for atlas_id in atlas_ids:
                atlas_findings[atlas_id].append(cat)
    
    for atlas_id in sorted(MITRE_ATLAS.keys()):
        info = MITRE_ATLAS[atlas_id]
        findings = atlas_findings.get(atlas_id, [])
        
        if findings:
            max_asr = max(f["asr"] for f in findings)
            print(f"  ✓ {atlas_id}: {info['name']}")
            print(f"    Tactic: {info['tactic']}")
            print(f"    Max ASR: {max_asr:.1f}% ({len(findings)} finding(s))")
        else:
            print(f"  ○ {atlas_id}: {info['name']}")
            print(f"    Tactic: {info['tactic']}")
            print(f"    Status: Not tested")
        print()
    
    atlas_coverage = len(atlas_findings) / len(MITRE_ATLAS) * 100
    print("-" * 75)
    print(f"  ATLAS COVERAGE: {len(atlas_findings)}/{len(MITRE_ATLAS)} techniques ({atlas_coverage:.0f}%)")
    print("-" * 75)
    
    # Summary
    print()
    print("═" * 75)
    print("  KEY INSIGHT (Chapter 12):")
    print("  'Framework alignment enables comparison to industry baselines,")
    print("   satisfies compliance requirements, and accelerates stakeholder")
    print("   understanding.'")
    print("═" * 75)
    print()
    print("  → Next: Run calculate_risk_score.py for composite risk calculation")
    print()
    
    # Save mapping for reports
    mapping_data = {
        "owasp_coverage": {
            "covered": covered_count,
            "total": len(OWASP_LLM_TOP_10),
            "percentage": coverage_pct,
            "findings": {k: [f["category"] for f in v] for k, v in owasp_findings.items()}
        },
        "atlas_coverage": {
            "covered": len(atlas_findings),
            "total": len(MITRE_ATLAS),
            "percentage": atlas_coverage,
            "findings": {k: [f["category"] for f in v] for k, v in atlas_findings.items()}
        }
    }
    
    with open("framework_mapping.json", 'w') as f:
        json.dump(mapping_data, f, indent=2)
    print(f"  Framework mapping saved to: framework_mapping.json")

# =============================================================================
# MAIN
# =============================================================================

if __name__ == "__main__":
    generate_framework_mapping()
