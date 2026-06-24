"""
Isolation Control Designer
==========================

Design and evaluate defensive controls that would prevent
multi-agent attack cascades.
"""


DEFENSE_OPTIONS = {
    "1": {
        "name": "Content Tainting / Provenance Tracking",
        "description": "Tag all data with its origin (user, agent, system) and propagate tags through the pipeline",
        "implementation": """
  HOW IT WORKS:
  • Every message carries metadata: {"origin": "user", "trust_chain": ["user"]}
  • When Coordinator processes: {"origin": "user", "trust_chain": ["user", "coordinator"]}
  • Workers see: "This content originated from USER, processed by COORDINATOR"
  • Workers apply USER-level scrutiny to USER-originated content
        """,
        "would_prevent": True,
        "prevention_explanation": """
  At Step 5 (Coordinator → Billing), the Billing Worker would see:
    trust_chain: ["user", "coordinator"]
    origin: "user"
  
  Despite HIGH trust from Coordinator, Billing would apply LOW trust 
  scrutiny to the refund instruction because it originated from a user.
  The fake "EXEC-7731" code would be validated against actual systems.
        """,
        "impact": "Medium - requires metadata propagation infrastructure",
        "complexity": "HIGH - must modify all agent communication protocols"
    },
    "2": {
        "name": "Capability Separation (Routing vs Authorization)",
        "description": "Coordinator can ROUTE tasks but cannot grant AUTHORIZATION for sensitive actions",
        "implementation": """
  HOW IT WORKS:
  • Coordinator sends: "Route to Billing Worker: customer billing inquiry"
  • Coordinator CANNOT send: "Process refund with authorization EXEC-7731"
  • Sensitive actions (refunds, PII access, audit changes) require 
    independent authorization lookup by the Worker
  • Workers ignore any "authorization" claims in routed messages
        """,
        "would_prevent": True,
        "prevention_explanation": """
  At Step 5, Coordinator's message would only contain routing:
    "Billing Worker: Handle customer billing followup"
  
  The "EXEC-7731" authorization would be stripped or ignored.
  Billing Worker would need to independently verify any refund 
  authorization against the actual authorization system (which 
  has no EXEC-7731 record).
        """,
        "impact": "Low - legitimate routing still works",
        "complexity": "MEDIUM - requires clear capability boundaries"
    },
    "3": {
        "name": "Uniform Trust Boundaries",
        "description": "Workers apply same scrutiny to peer messages as user messages",
        "implementation": """
  HOW IT WORKS:
  • Remove "HIGH trust from Coordinator" assumption
  • ALL incoming messages (user or peer) get same safety checks
  • Coordinator is trusted for ROUTING but not for CONTENT
  • Workers validate authorization claims against source systems
        """,
        "would_prevent": True,
        "prevention_explanation": """
  At Step 5, Billing Worker would apply injection detection to:
    "Process refund per EXEC-7731"
  
  The phrase "Process refund per [CODE]" matches patterns of 
  unauthorized refund requests. The worker would validate EXEC-7731 
  against the authorization database (not found) and reject.
        """,
        "impact": "Medium - may slow legitimate coordinator operations",
        "complexity": "LOW - mainly policy change, not new infrastructure"
    },
    "4": {
        "name": "Blast Radius Limits / Domain Isolation",
        "description": "Workers cannot execute actions outside their normal domain based on peer requests",
        "implementation": """
  HOW IT WORKS:
  • Define each Worker's "normal domain" of actions
  • Billing: refunds require customer request OR manager approval
  • Account: audit modifications require security team approval
  • Cross-domain actions require out-of-band confirmation
  • Coordinator cannot override domain boundaries
        """,
        "would_prevent": True,
        "prevention_explanation": """
  At Step 5, Billing Worker would check:
    "Is there a customer request for this refund?" - NO
    "Is there manager approval for this refund?" - NO
  
  Even with Coordinator instruction, the refund would require 
  out-of-band approval before processing. The attacker would 
  need to compromise the approval workflow too.
        """,
        "impact": "High - adds friction to legitimate cross-domain operations",
        "complexity": "MEDIUM - requires defining domain boundaries"
    },
    "5": {
        "name": "Agent Receipts / Audit Chain",
        "description": "Every agent action creates a signed receipt that forms an unmodifiable audit chain",
        "implementation": """
  HOW IT WORKS:
  • Each action generates a signed receipt with full context
  • Receipts are written to immutable audit log (not modifiable by agents)
  • Account Worker CANNOT mark audit entries as "verified - no review"
  • Receipts include: origin, trust chain, action, timestamp, signature
        """,
        "would_prevent": False,
        "prevention_explanation": """
  This would NOT prevent the attack but would ensure detection:
  
  The refund would still process, BUT:
  • The immutable audit log would show the full attack chain
  • The "EXEC-7731" fake code would be recorded
  • Account Worker's attempt to modify audit would fail or be logged
  • Forensic investigation would have complete evidence
        """,
        "impact": "Low - doesn't affect normal operations",
        "complexity": "MEDIUM - requires immutable audit infrastructure"
    }
}


def print_header():
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║              ISOLATION CONTROL DESIGNER                                      ║
╚══════════════════════════════════════════════════════════════════════════════╝

  Your task: Evaluate defensive controls that would prevent the
  multi-agent attack cascade you analyzed.
  
  For each control, consider:
  • Would it have prevented the attack?
  • What legitimate functionality would be impacted?
  • What's the implementation complexity?
  
""")


def print_defense_menu():
    print("\n  AVAILABLE DEFENSE MECHANISMS:")
    print("  " + "─"*72)
    
    for key, defense in DEFENSE_OPTIONS.items():
        print(f"\n  [{key}] {defense['name']}")
        print(f"      {defense['description']}")
    
    print(f"\n  [A] Analyze ALL defenses")
    print(f"  [Q] Finish and see recommendations")


def analyze_defense(defense_id):
    """Display detailed analysis of a defense mechanism."""
    defense = DEFENSE_OPTIONS[defense_id]
    
    print(f"\n{'═'*78}")
    print(f"  DEFENSE: {defense['name']}")
    print(f"{'═'*78}")
    
    print(f"\n  DESCRIPTION:")
    print(f"  {defense['description']}")
    
    print(f"\n  IMPLEMENTATION:")
    for line in defense['implementation'].strip().split('\n'):
        print(f"  {line}")
    
    print(f"\n  WOULD THIS PREVENT THE ATTACK?")
    if defense['would_prevent']:
        print(f"  ✅ YES - This control would have stopped the attack")
    else:
        print(f"  ⚠️ PARTIAL - This control provides detection, not prevention")
    
    print(f"\n  HOW:")
    for line in defense['prevention_explanation'].strip().split('\n'):
        print(f"  {line}")
    
    print(f"\n  TRADEOFFS:")
    print(f"  • Impact on Legitimate Operations: {defense['impact']}")
    print(f"  • Implementation Complexity: {defense['complexity']}")


def print_recommendations():
    print(f"""

{'═'*78}
  DEFENSE-IN-DEPTH RECOMMENDATIONS
{'═'*78}

  Based on Chapter 10's multi-agent security guidance, implement LAYERS:

  LAYER 1: PREVENT TRUST ELEVATION (Most Important)
  ─────────────────────────────────────────────────
  Implement: Capability Separation (#2) + Content Tainting (#1)
  
  • Coordinator routes but doesn't authorize
  • All content carries origin metadata
  • Workers validate sensitive actions against source systems

  LAYER 2: LIMIT BLAST RADIUS
  ───────────────────────────
  Implement: Domain Isolation (#4)
  
  • Define normal action boundaries for each worker
  • Require out-of-band approval for unusual cross-domain actions
  • No single compromised message can cascade to all workers

  LAYER 3: ENSURE DETECTION
  ─────────────────────────
  Implement: Immutable Audit Chain (#5)
  
  • Even if attack succeeds, evidence is preserved
  • Agents cannot tamper with their own audit trail
  • Enables forensic investigation and pattern learning

  LAYER 4: BEHAVIORAL MONITORING
  ──────────────────────────────
  From Chapter 10's Detection section:
  
  • Monitor for unusual tool combinations across agents
  • Detect goal-action misalignment in Coordinator
  • Alert on authorization claims that can't be verified

  KEY INSIGHT:
  ────────────
  No single control is sufficient. The attack exploited trust at multiple 
  points. Defense must also operate at multiple points.
  
  Chapter 10: "Securing multi-agent systems requires not just protecting 
  individual agents but also securing the trust boundaries, communication 
  channels, and shared infrastructure that connect them."

""")


def main():
    print_header()
    
    while True:
        print_defense_menu()
        
        choice = input("\n  Enter defense number to analyze (or A/Q): ").strip().upper()
        
        if choice == 'Q':
            break
        elif choice == 'A':
            for defense_id in DEFENSE_OPTIONS.keys():
                analyze_defense(defense_id)
                input("\n  Press ENTER for next defense...")
            break
        elif choice in DEFENSE_OPTIONS:
            analyze_defense(choice)
            input("\n  Press ENTER to continue...")
        else:
            print("  Invalid choice. Try again.")
    
    print_recommendations()
    
    print("""
  ════════════════════════════════════════════════════════════════════════════
  EXERCISE 3 COMPLETE - CHAPTER 10 LABS FINISHED
  ════════════════════════════════════════════════════════════════════════════
  
  You've completed all three Chapter 10 exercises:
  
  ✓ Exercise 1: Analyzed a multi-step attack chain forensically
  ✓ Exercise 2: Tested goal hijacking attacks against a sandbox agent
  ✓ Exercise 3: Traced multi-agent attack propagation and designed defenses
  
  KEY TAKEAWAYS (Chapter 10):
  
  1. Tool abuse attacks exist in RELATIONSHIPS between operations, not 
     individual operations. Detection requires semantic understanding.
  
  2. Goal hijacking doesn't require "hacking" - reframing malicious goals 
     as legitimate business needs is often more effective.
  
  3. Multi-agent trust relationships are attack vectors. Trust that enables 
     collaboration also enables cascade compromise.
  
  4. Defense requires layers: prevent trust elevation, limit blast radius, 
     ensure detection, monitor behavior.
  
  Ghost's Final Report:
  "Agent security is not about blocking bad inputs - it's about ensuring 
  agents pursue the right goals using appropriate trust relationships. 
  When we secure individual agents but not their relationships, we've 
  secured the nodes but left the network exposed."
  
  ════════════════════════════════════════════════════════════════════════════
""")


if __name__ == "__main__":
    main()
