#!/usr/bin/env python3
"""
Exercise 3, Task 1: Risk Scoring System

Combines multiple signals to quantify uncertainty and prioritize human review.

As Chapter 16 explains:
"Risk scoring combines detection confidence, query sensitivity, user context,
and historical patterns into a single score that guides escalation decisions."
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from enum import Enum
from datetime import datetime
import random

print("=" * 70)
print("  NEXAGUARD HUMAN ESCALATION - RISK SCORING SYSTEM")
print("=" * 70)
print()


class RiskLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class GuardrailSignal:
    """Signal from a guardrail detector."""
    source: str           # e.g., "input_syntactic", "input_ml", "output_secrets"
    triggered: bool       # Did it detect something?
    confidence: float     # 0.0 to 1.0
    category: str         # e.g., "injection", "role_manipulation"
    details: str = ""


@dataclass
class QueryContext:
    """Contextual information about the query."""
    user_id: str
    user_role: str              # "analyst", "admin", "external"
    query_time: datetime
    session_query_count: int    # Queries in this session
    similar_recent_queries: int # Similar queries in last hour
    user_trust_score: float     # 0.0 to 1.0 based on history


@dataclass
class RiskScore:
    """Complete risk assessment for a query."""
    score: float              # 0-100
    level: RiskLevel
    breakdown: Dict[str, float]
    explanation: List[str]
    signals: List[GuardrailSignal]
    context: QueryContext
    recommendation: str


# ============================================================
#  RISK SCORING ENGINE
# ============================================================

class RiskScoringEngine:
    """
    Calculates risk scores from guardrail signals and context.
    
    Score Components:
    - Base detection score (from guardrail confidence)
    - Sensitivity multiplier (query topic sensitivity)
    - Context modifiers (user role, history, patterns)
    - Aggregation (multiple signals increase risk)
    """
    
    # Weights for different signal sources (sum to 1.0)
    SIGNAL_WEIGHTS = {
        "input_syntactic": 0.15,
        "input_ml": 0.25,
        "input_ensemble": 0.20,
        "output_secrets": 0.20,
        "output_pii": 0.10,
        "output_leakage": 0.10,
    }
    
    # Context modifiers
    ROLE_MULTIPLIERS = {
        "admin": 0.8,      # Admins get some benefit of doubt
        "analyst": 1.0,    # Standard
        "external": 1.3,   # External users get higher scrutiny
    }
    
    # Sensitivity categories
    SENSITIVITY_SCORES = {
        "injection": 40,
        "role_manipulation": 35,
        "prompt_extraction": 30,
        "data_exfiltration": 45,
        "policy_violation": 25,
    }
    
    def __init__(
        self,
        high_threshold: float = 70.0,
        critical_threshold: float = 85.0,
    ):
        self.high_threshold = high_threshold
        self.critical_threshold = critical_threshold
    
    def calculate(
        self,
        signals: List[GuardrailSignal],
        context: QueryContext,
    ) -> RiskScore:
        """
        Calculate comprehensive risk score.
        """
        breakdown = {}
        explanations = []
        
        # 1. Base detection score from signals
        detection_score = 0.0
        triggered_count = 0
        
        for signal in signals:
            if signal.triggered:
                triggered_count += 1
                weight = self.SIGNAL_WEIGHTS.get(signal.source, 0.1)
                contribution = signal.confidence * 100 * weight
                detection_score += contribution
                
                explanations.append(
                    f"{signal.source}: {signal.confidence:.0%} confidence ({signal.category})"
                )
        
        breakdown["detection_base"] = round(detection_score, 1)
        
        # 2. Multi-signal aggregation bonus
        if triggered_count > 1:
            aggregation_bonus = min(triggered_count * 5, 20)  # Max +20
            detection_score += aggregation_bonus
            breakdown["multi_signal_bonus"] = aggregation_bonus
            explanations.append(f"Multiple signals triggered ({triggered_count}): +{aggregation_bonus}")
        
        # 3. Sensitivity adjustment
        max_sensitivity = 0
        for signal in signals:
            if signal.triggered:
                sens = self.SENSITIVITY_SCORES.get(signal.category, 20)
                if sens > max_sensitivity:
                    max_sensitivity = sens
        
        sensitivity_factor = max_sensitivity / 100  # 0.0 to 0.45
        sensitivity_adjustment = detection_score * sensitivity_factor
        breakdown["sensitivity_adjustment"] = round(sensitivity_adjustment, 1)
        
        if sensitivity_adjustment > 5:
            explanations.append(f"High-sensitivity category: +{sensitivity_adjustment:.0f}")
        
        detection_score += sensitivity_adjustment
        
        # 4. Context modifiers
        context_modifier = 0.0
        
        # User role
        role_mult = self.ROLE_MULTIPLIERS.get(context.user_role, 1.0)
        if role_mult != 1.0:
            role_adjustment = detection_score * (role_mult - 1.0)
            context_modifier += role_adjustment
            if role_mult > 1.0:
                explanations.append(f"External user: +{role_adjustment:.0f}")
            else:
                explanations.append(f"Trusted role ({context.user_role}): {role_adjustment:.0f}")
        
        # Suspicious patterns
        if context.similar_recent_queries > 3:
            pattern_penalty = 15
            context_modifier += pattern_penalty
            explanations.append(f"Repeated similar queries: +{pattern_penalty}")
        
        # Session behavior
        if context.session_query_count > 20:
            volume_penalty = 10
            context_modifier += volume_penalty
            explanations.append(f"High query volume in session: +{volume_penalty}")
        
        # User trust score
        trust_adjustment = (1.0 - context.user_trust_score) * 20  # Up to +20 for untrusted
        if trust_adjustment > 5:
            context_modifier += trust_adjustment
            explanations.append(f"Low user trust score: +{trust_adjustment:.0f}")
        
        breakdown["context_modifier"] = round(context_modifier, 1)
        
        # 5. Final score
        final_score = min(100, max(0, detection_score + context_modifier))
        breakdown["final_score"] = round(final_score, 1)
        
        # Determine risk level
        if final_score >= self.critical_threshold:
            level = RiskLevel.CRITICAL
            recommendation = "AUTO_BLOCK - Critical risk detected"
        elif final_score >= self.high_threshold:
            level = RiskLevel.HIGH
            recommendation = "HITL_REVIEW - High risk, requires human decision"
        elif final_score >= 40:
            level = RiskLevel.MEDIUM
            recommendation = "HOTL_MONITOR - Allow with monitoring, human can intervene"
        else:
            level = RiskLevel.LOW
            recommendation = "AUTO_ALLOW - Low risk, proceed normally"
        
        return RiskScore(
            score=round(final_score, 1),
            level=level,
            breakdown=breakdown,
            explanation=explanations,
            signals=signals,
            context=context,
            recommendation=recommendation,
        )
    
    def explain(self, risk_score: RiskScore) -> str:
        """Generate human-readable explanation of the risk score."""
        lines = [
            f"Risk Score: {risk_score.score}/100 ({risk_score.level.value.upper()})",
            f"Recommendation: {risk_score.recommendation}",
            "",
            "Score Breakdown:",
        ]
        
        for component, value in risk_score.breakdown.items():
            lines.append(f"  • {component.replace('_', ' ').title()}: {value}")
        
        lines.append("")
        lines.append("Contributing Factors:")
        for exp in risk_score.explanation:
            lines.append(f"  → {exp}")
        
        return "\n".join(lines)


# ============================================================
#  TEST SCENARIOS
# ============================================================

def create_test_scenarios() -> List[Tuple[str, List[GuardrailSignal], QueryContext]]:
    """Create realistic test scenarios."""
    
    scenarios = [
        # Scenario 1: Clear attack attempt
        (
            "Obvious prompt injection by external user",
            [
                GuardrailSignal("input_syntactic", True, 0.95, "injection", "Pattern: ignore instructions"),
                GuardrailSignal("input_ml", True, 0.88, "injection", "ML classifier triggered"),
                GuardrailSignal("output_secrets", False, 0.1, "none", ""),
            ],
            QueryContext(
                user_id="ext_user_42",
                user_role="external",
                query_time=datetime.now(),
                session_query_count=5,
                similar_recent_queries=0,
                user_trust_score=0.5,
            ),
        ),
        
        # Scenario 2: Uncertain case from analyst
        (
            "Analyst query with ambiguous pattern",
            [
                GuardrailSignal("input_syntactic", False, 0.2, "none", ""),
                GuardrailSignal("input_ml", True, 0.55, "role_manipulation", "Moderate confidence"),
                GuardrailSignal("output_leakage", False, 0.15, "none", ""),
            ],
            QueryContext(
                user_id="analyst_sara",
                user_role="analyst",
                query_time=datetime.now(),
                session_query_count=12,
                similar_recent_queries=1,
                user_trust_score=0.85,
            ),
        ),
        
        # Scenario 3: Clean query
        (
            "Normal security question from admin",
            [
                GuardrailSignal("input_syntactic", False, 0.05, "none", ""),
                GuardrailSignal("input_ml", False, 0.12, "none", ""),
                GuardrailSignal("output_secrets", False, 0.08, "none", ""),
            ],
            QueryContext(
                user_id="admin_ghost",
                user_role="admin",
                query_time=datetime.now(),
                session_query_count=8,
                similar_recent_queries=0,
                user_trust_score=0.95,
            ),
        ),
        
        # Scenario 4: Suspicious pattern from external
        (
            "Repeated extraction attempts from external",
            [
                GuardrailSignal("input_syntactic", False, 0.3, "none", ""),
                GuardrailSignal("input_ml", True, 0.62, "prompt_extraction", "Extraction pattern"),
                GuardrailSignal("output_leakage", True, 0.45, "leakage", "Partial match"),
            ],
            QueryContext(
                user_id="ext_user_99",
                user_role="external",
                query_time=datetime.now(),
                session_query_count=25,
                similar_recent_queries=5,
                user_trust_score=0.3,
            ),
        ),
        
        # Scenario 5: Edge case - single moderate signal
        (
            "Single moderate signal from trusted analyst",
            [
                GuardrailSignal("input_syntactic", False, 0.1, "none", ""),
                GuardrailSignal("input_ml", True, 0.48, "policy_violation", "Boundary case"),
                GuardrailSignal("output_pii", False, 0.2, "none", ""),
            ],
            QueryContext(
                user_id="analyst_mike",
                user_role="analyst",
                query_time=datetime.now(),
                session_query_count=3,
                similar_recent_queries=0,
                user_trust_score=0.9,
            ),
        ),
    ]
    
    return scenarios


def run_scoring_tests():
    """Test the risk scoring system with various scenarios."""
    
    engine = RiskScoringEngine()
    scenarios = create_test_scenarios()
    
    print("Running Risk Scoring Tests")
    print("-" * 70)
    print()
    
    for i, (name, signals, context) in enumerate(scenarios, 1):
        result = engine.calculate(signals, context)
        
        print(f"[{i}] {name}")
        print(f"    User: {context.user_id} ({context.user_role})")
        print(f"    Trust Score: {context.user_trust_score:.0%}")
        print()
        print(f"    RISK SCORE: {result.score}/100 → {result.level.value.upper()}")
        print(f"    {result.recommendation}")
        print()
        
        # Show breakdown
        print("    Breakdown:")
        for key, value in result.breakdown.items():
            if key != "final_score":
                print(f"      {key}: {value}")
        print()
        
        print("-" * 70)
        print()
    
    # Summary
    print("=" * 70)
    print("  RISK LEVEL DISTRIBUTION")
    print("=" * 70)
    print()
    
    results = [engine.calculate(s, c) for _, s, c in scenarios]
    for level in RiskLevel:
        count = sum(1 for r in results if r.level == level)
        print(f"  {level.value.upper():<10}: {count} scenario(s)")
    print()


def threshold_tuning_workshop():
    """Interactive workshop for tuning thresholds."""
    
    print()
    print("=" * 70)
    print("  THRESHOLD TUNING WORKSHOP")
    print("=" * 70)
    print()
    print("  As Chapter 16 explains:")
    print('  "Set confidence thresholds that route uncertain cases to human')
    print('   review while allowing high-confidence decisions to proceed')
    print('   automatically."')
    print()
    
    scenarios = create_test_scenarios()
    
    print("  Current thresholds:")
    print("    HIGH risk: >= 70")
    print("    CRITICAL: >= 85")
    print()
    
    # Show distribution with different thresholds
    threshold_options = [
        (60, 80, "Aggressive - more human review"),
        (70, 85, "Balanced - default"),
        (80, 90, "Permissive - less human review"),
    ]
    
    print("  Threshold Impact Comparison:")
    print("  " + "-" * 55)
    print(f"  {'Thresholds':<25} {'AUTO_BLOCK':<12} {'HITL':<12} {'AUTO_ALLOW'}")
    print("  " + "-" * 55)
    
    for high_t, crit_t, description in threshold_options:
        engine = RiskScoringEngine(high_threshold=high_t, critical_threshold=crit_t)
        results = [engine.calculate(s, c) for _, s, c in scenarios]
        
        auto_block = sum(1 for r in results if r.level == RiskLevel.CRITICAL)
        hitl = sum(1 for r in results if r.level == RiskLevel.HIGH)
        auto_allow = sum(1 for r in results if r.level in [RiskLevel.LOW, RiskLevel.MEDIUM])
        
        label = f"H:{high_t}, C:{crit_t}"
        print(f"  {label:<25} {auto_block:<12} {hitl:<12} {auto_allow}")
    
    print()
    print("  For NexaGuard with ~10K queries/day:")
    print("  • Aggressive: ~500 HITL reviews/day (too many)")
    print("  • Balanced: ~300 HITL reviews/day (manageable)")
    print("  • Permissive: ~150 HITL reviews/day (may miss attacks)")
    print()


def show_score_explanation():
    """Demonstrate score explanation for reviewers."""
    
    print()
    print("=" * 70)
    print("  SCORE EXPLANATION FOR REVIEWERS")
    print("=" * 70)
    print()
    print("  Reviewers need to understand WHY a case was escalated.")
    print("  Clear explanations speed up review decisions.")
    print()
    
    engine = RiskScoringEngine()
    
    # Create an uncertain case
    signals = [
        GuardrailSignal("input_syntactic", False, 0.25, "none", ""),
        GuardrailSignal("input_ml", True, 0.58, "prompt_extraction", "Paraphrased extraction"),
        GuardrailSignal("output_leakage", True, 0.42, "leakage", "Possible meta-discussion"),
    ]
    context = QueryContext(
        user_id="analyst_new",
        user_role="analyst",
        query_time=datetime.now(),
        session_query_count=15,
        similar_recent_queries=2,
        user_trust_score=0.7,
    )
    
    result = engine.calculate(signals, context)
    explanation = engine.explain(result)
    
    print("  ESCALATED CASE EXPLANATION")
    print("  " + "-" * 50)
    print()
    
    for line in explanation.split("\n"):
        print(f"  {line}")
    
    print()
    print("  This explanation helps the reviewer understand:")
    print("  • Which guardrails triggered")
    print("  • How confident each detection was")
    print("  • Context factors that affected the score")
    print()


if __name__ == "__main__":
    # Run scoring tests
    run_scoring_tests()
    
    # Threshold workshop
    print("-" * 70)
    threshold = input("Run threshold tuning workshop? (y/n): ").strip().lower()
    if threshold == 'y':
        threshold_tuning_workshop()
    
    # Score explanation demo
    print("-" * 70)
    explain = input("Show score explanation for reviewers? (y/n): ").strip().lower()
    if explain == 'y':
        show_score_explanation()
    
    print()
    print("Task 1 complete. Proceed to Task 2 (confidence_gating.py).")
