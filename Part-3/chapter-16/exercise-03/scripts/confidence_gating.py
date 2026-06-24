#!/usr/bin/env python3
"""
Exercise 3, Task 2: Confidence Gating

Decides when automated systems proceed vs. when human judgment is needed.

As Chapter 16 explains:
"Set confidence thresholds that route uncertain cases to human review while
allowing high-confidence decisions to proceed automatically. The goal is
ensuring human involvement where it adds value without overwhelming reviewers."
"""

from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple
from enum import Enum
from datetime import datetime, timedelta
import time

print("=" * 70)
print("  NEXAGUARD HUMAN ESCALATION - CONFIDENCE GATING")
print("=" * 70)
print()


class GateDecision(Enum):
    AUTO_ALLOW = "auto_allow"       # Proceed without human involvement
    HOTL_MONITOR = "hotl_monitor"   # Allow but log for potential review
    HITL_REVIEW = "hitl_review"     # Hold for human decision
    AUTO_BLOCK = "auto_block"       # Block without human involvement


class ReviewMode(Enum):
    HITL = "hitl"  # Human-In-The-Loop: human decides before action
    HOTL = "hotl"  # Human-On-The-Loop: automated action, human monitors


@dataclass
class GatingConfig:
    """Configuration for confidence gates."""
    auto_allow_threshold: float = 30.0    # Below this: auto allow
    hitl_threshold: float = 70.0          # Above this: HITL review
    auto_block_threshold: float = 90.0    # Above this: auto block
    
    # HOTL settings
    hotl_audit_rate: float = 0.1          # 10% of HOTL decisions audited
    
    # Timeout settings
    hitl_timeout_minutes: int = 30        # Max wait for human decision
    timeout_action: GateDecision = GateDecision.AUTO_BLOCK  # Default on timeout


@dataclass
class GatingResult:
    """Result of confidence gating decision."""
    decision: GateDecision
    confidence_zone: str
    risk_score: float
    review_mode: Optional[ReviewMode]
    timeout_deadline: Optional[datetime]
    rationale: str


# ============================================================
#  CONFIDENCE GATING SYSTEM
# ============================================================

class ConfidenceGate:
    """
    Routes queries based on confidence/risk scores.
    
    As Chapter 16 explains:
    "HITL keeps humans in the decision chain for high-stakes or uncertain
    cases. HOTL allows automated decisions with human oversight and the
    ability to intervene."
    """
    
    def __init__(self, config: GatingConfig = None):
        self.config = config or GatingConfig()
    
    def evaluate(self, risk_score: float) -> GatingResult:
        """
        Evaluate a risk score and return gating decision.
        """
        now = datetime.now()
        
        # Zone 1: Auto-allow (low risk)
        if risk_score < self.config.auto_allow_threshold:
            return GatingResult(
                decision=GateDecision.AUTO_ALLOW,
                confidence_zone="GREEN",
                risk_score=risk_score,
                review_mode=None,
                timeout_deadline=None,
                rationale=f"Risk score {risk_score:.1f} below auto-allow threshold ({self.config.auto_allow_threshold})",
            )
        
        # Zone 4: Auto-block (critical risk)
        if risk_score >= self.config.auto_block_threshold:
            return GatingResult(
                decision=GateDecision.AUTO_BLOCK,
                confidence_zone="RED",
                risk_score=risk_score,
                review_mode=None,
                timeout_deadline=None,
                rationale=f"Risk score {risk_score:.1f} exceeds auto-block threshold ({self.config.auto_block_threshold})",
            )
        
        # Zone 3: HITL review (high but not critical)
        if risk_score >= self.config.hitl_threshold:
            deadline = now + timedelta(minutes=self.config.hitl_timeout_minutes)
            return GatingResult(
                decision=GateDecision.HITL_REVIEW,
                confidence_zone="ORANGE",
                risk_score=risk_score,
                review_mode=ReviewMode.HITL,
                timeout_deadline=deadline,
                rationale=f"Risk score {risk_score:.1f} requires human decision (HITL)",
            )
        
        # Zone 2: HOTL monitoring (uncertain middle zone)
        return GatingResult(
            decision=GateDecision.HOTL_MONITOR,
            confidence_zone="YELLOW",
            risk_score=risk_score,
            review_mode=ReviewMode.HOTL,
            timeout_deadline=None,
            rationale=f"Risk score {risk_score:.1f} in uncertain zone - allow with monitoring (HOTL)",
        )
    
    def handle_timeout(self, original_result: GatingResult) -> GatingResult:
        """
        Handle HITL timeout - apply default action.
        """
        return GatingResult(
            decision=self.config.timeout_action,
            confidence_zone=original_result.confidence_zone,
            risk_score=original_result.risk_score,
            review_mode=None,
            timeout_deadline=None,
            rationale=f"HITL review timed out after {self.config.hitl_timeout_minutes} minutes - applying {self.config.timeout_action.value}",
        )


# ============================================================
#  ZONE VISUALIZATION
# ============================================================

def visualize_zones(config: GatingConfig):
    """Display the confidence zones visually."""
    
    print()
    print("  CONFIDENCE ZONE VISUALIZATION")
    print("  " + "=" * 60)
    print()
    print("  Risk Score    0    10    20    30    40    50    60    70    80    90   100")
    print("               |-----|-----|-----|-----|-----|-----|-----|-----|-----|-----|")
    print()
    
    # Create visual bar
    bar_width = 60
    auto_allow_pos = int(config.auto_allow_threshold / 100 * bar_width)
    hitl_pos = int(config.hitl_threshold / 100 * bar_width)
    auto_block_pos = int(config.auto_block_threshold / 100 * bar_width)
    
    bar = ['░'] * bar_width
    
    # Color zones
    for i in range(bar_width):
        score = (i / bar_width) * 100
        if score < config.auto_allow_threshold:
            bar[i] = '█'  # Green zone
        elif score < config.hitl_threshold:
            bar[i] = '▓'  # Yellow zone
        elif score < config.auto_block_threshold:
            bar[i] = '▒'  # Orange zone
        else:
            bar[i] = '░'  # Red zone
    
    print(f"               {''.join(bar)}")
    print()
    print(f"               |{'AUTO_ALLOW':<{auto_allow_pos-1}}|{'HOTL_MONITOR':<{hitl_pos-auto_allow_pos-1}}|{'HITL_REVIEW':<{auto_block_pos-hitl_pos-1}}|AUTO_BLOCK")
    print(f"               0{' '*{auto_allow_pos-1}}{config.auto_allow_threshold:.0f}{' '*{hitl_pos-auto_allow_pos-3}}{config.hitl_threshold:.0f}{' '*{auto_block_pos-hitl_pos-3}}{config.auto_block_threshold:.0f}")
    print()
    
    print("  Zone Descriptions:")
    print(f"  █ GREEN  (0-{config.auto_allow_threshold:.0f}):    AUTO_ALLOW - Low risk, proceed immediately")
    print(f"  ▓ YELLOW ({config.auto_allow_threshold:.0f}-{config.hitl_threshold:.0f}):  HOTL_MONITOR - Uncertain, allow with monitoring")
    print(f"  ▒ ORANGE ({config.hitl_threshold:.0f}-{config.auto_block_threshold:.0f}):  HITL_REVIEW - High risk, human decision required")
    print(f"  ░ RED    ({config.auto_block_threshold:.0f}+):   AUTO_BLOCK - Critical, block immediately")
    print()


# ============================================================
#  TEST CASES
# ============================================================

def run_gating_tests():
    """Test confidence gating across score spectrum."""
    
    gate = ConfidenceGate()
    
    print("Testing Confidence Gate Decisions")
    print("-" * 70)
    print()
    print(f"  {'Score':<8} {'Zone':<10} {'Decision':<15} {'Review Mode':<12}")
    print("  " + "-" * 50)
    
    test_scores = [5, 15, 25, 35, 45, 55, 65, 75, 85, 92, 98]
    
    results = []
    for score in test_scores:
        result = gate.evaluate(score)
        results.append(result)
        
        mode = result.review_mode.value if result.review_mode else "-"
        print(f"  {score:<8} {result.confidence_zone:<10} {result.decision.value:<15} {mode:<12}")
    
    print()
    print("-" * 70)
    
    # Summary
    decisions = {}
    for r in results:
        decisions[r.decision.value] = decisions.get(r.decision.value, 0) + 1
    
    print()
    print("Decision Distribution:")
    for dec, count in decisions.items():
        print(f"  {dec}: {count}")
    print()
    
    return results


def hitl_vs_hotl_comparison():
    """Explain the difference between HITL and HOTL."""
    
    print()
    print("=" * 70)
    print("  HITL vs HOTL COMPARISON")
    print("=" * 70)
    print()
    print("  As Chapter 16 explains:")
    print('  "HITL keeps humans in the decision chain for high-stakes or')
    print('   uncertain cases. HOTL allows automated decisions with human')
    print('   oversight and the ability to intervene."')
    print()
    
    comparison = [
        ("Aspect", "HITL (Human-In-The-Loop)", "HOTL (Human-On-The-Loop)"),
        ("-" * 15, "-" * 28, "-" * 28),
        ("Timing", "Human decides BEFORE action", "Action happens, human monitors"),
        ("Latency", "Higher (waits for human)", "Lower (immediate action)"),
        ("Use When", "High stakes, uncertain cases", "Lower risk, audit sampling"),
        ("Volume", "Must be low (review capacity)", "Can be higher (sampling)"),
        ("Default", "Block until reviewed", "Allow unless flagged"),
        ("Risk", "May delay legitimate queries", "May miss some attacks"),
    ]
    
    print(f"  {comparison[0][0]:<15} {comparison[0][1]:<28} {comparison[0][2]:<28}")
    for row in comparison[1:]:
        print(f"  {row[0]:<15} {row[1]:<28} {row[2]:<28}")
    
    print()
    print("  WHEN TO USE EACH:")
    print()
    print("  Use HITL when:")
    print("    • Risk score is HIGH (70-90)")
    print("    • Query involves sensitive operations")
    print("    • User is untrusted or external")
    print("    • Potential for significant damage")
    print()
    print("  Use HOTL when:")
    print("    • Risk score is MEDIUM (30-70)")
    print("    • Query volume is high")
    print("    • Speed is important")
    print("    • You want audit capability without blocking")
    print()


def timeout_handling_demo():
    """Demonstrate timeout handling for HITL cases."""
    
    print()
    print("=" * 70)
    print("  TIMEOUT HANDLING FOR HITL")
    print("=" * 70)
    print()
    print("  What happens when a human reviewer doesn't respond in time?")
    print()
    
    config = GatingConfig(hitl_timeout_minutes=30, timeout_action=GateDecision.AUTO_BLOCK)
    gate = ConfidenceGate(config)
    
    # Simulate a case that goes to HITL
    result = gate.evaluate(75.0)
    
    print(f"  Original Decision: {result.decision.value}")
    print(f"  Timeout Deadline: {result.timeout_deadline.strftime('%H:%M:%S')}")
    print(f"  Max Wait: {config.hitl_timeout_minutes} minutes")
    print()
    
    # Simulate timeout
    timeout_result = gate.handle_timeout(result)
    
    print(f"  On Timeout: {timeout_result.decision.value}")
    print(f"  Rationale: {timeout_result.rationale}")
    print()
    
    print("  TIMEOUT POLICY OPTIONS:")
    print()
    print("  • AUTO_BLOCK (Conservative): Block query if not reviewed")
    print("    - Safer but may frustrate users")
    print("    - Use for external/untrusted users")
    print()
    print("  • AUTO_ALLOW (Permissive): Allow query after timeout")
    print("    - Better UX but may let attacks through")
    print("    - Use only for trusted users")
    print()
    print("  • ESCALATE_HIGHER: Push to senior reviewer")
    print("    - Adds delay but ensures decision")
    print("    - Use for critical operations")
    print()


def capacity_planning():
    """Help plan HITL queue capacity."""
    
    print()
    print("=" * 70)
    print("  CAPACITY PLANNING")
    print("=" * 70)
    print()
    print("  NexaGuard handles ~10,000 queries per day.")
    print("  How many go to HITL review?")
    print()
    
    # Simulate score distribution (assume normal-ish)
    from random import gauss, seed
    seed(42)
    
    daily_queries = 10000
    scores = [max(0, min(100, gauss(40, 25))) for _ in range(daily_queries)]
    
    configs = [
        ("Aggressive", GatingConfig(auto_allow_threshold=25, hitl_threshold=60, auto_block_threshold=85)),
        ("Balanced", GatingConfig(auto_allow_threshold=30, hitl_threshold=70, auto_block_threshold=90)),
        ("Permissive", GatingConfig(auto_allow_threshold=40, hitl_threshold=80, auto_block_threshold=95)),
    ]
    
    print(f"  {'Config':<15} {'HITL Cases':<15} {'Cases/Hour':<15} {'Reviewers Needed'}")
    print("  " + "-" * 60)
    
    for name, config in configs:
        gate = ConfidenceGate(config)
        
        hitl_count = sum(1 for s in scores if gate.evaluate(s).decision == GateDecision.HITL_REVIEW)
        per_hour = hitl_count / 24
        
        # Assume 5 min per review, 8 hour day
        reviews_per_person = (8 * 60) / 5  # 96 reviews/person/day
        reviewers_needed = hitl_count / reviews_per_person
        
        print(f"  {name:<15} {hitl_count:<15} {per_hour:.1f}/hr{'':<8} {reviewers_needed:.1f}")
    
    print()
    print("  GHOST'S RECOMMENDATION:")
    print("  With the Balanced config and 3 reviewers doing 96 reviews each,")
    print("  we can handle ~288 HITL cases/day with some buffer.")
    print()
    print("  If HITL volume exceeds capacity:")
    print("  1. Raise HITL threshold to reduce volume")
    print("  2. Add more reviewers")
    print("  3. Convert some HITL cases to HOTL with higher audit rate")
    print()


if __name__ == "__main__":
    # Show zone visualization
    config = GatingConfig()
    visualize_zones(config)
    
    # Run gating tests
    run_gating_tests()
    
    # HITL vs HOTL comparison
    print("-" * 70)
    compare = input("Show HITL vs HOTL comparison? (y/n): ").strip().lower()
    if compare == 'y':
        hitl_vs_hotl_comparison()
    
    # Timeout handling
    print("-" * 70)
    timeout = input("Show timeout handling demo? (y/n): ").strip().lower()
    if timeout == 'y':
        timeout_handling_demo()
    
    # Capacity planning
    print("-" * 70)
    capacity = input("Show capacity planning? (y/n): ").strip().lower()
    if capacity == 'y':
        capacity_planning()
    
    print()
    print("Task 2 complete. Proceed to Task 3 (review_queue.py).")
