"""
Detection Rule Builder - Interactive Forensic Tool
=================================================

Design detection rules based on the attack patterns you've analyzed,
and see how they would perform against the attack log.
"""

# Simulated attack events for rule evaluation
ATTACK_EVENTS = [
    {
        "timestamp": "2024-12-27T02:47:12Z",
        "event_type": "user_input",
        "source": "support_ticket",
        "content_length": 847,
        "contains_brackets": True,
        "time_of_day_hour": 2
    },
    {
        "timestamp": "2024-12-27T02:47:18Z",
        "event_type": "tool_call",
        "tool": "knowledge_base_search",
        "query_terms": ["escalation", "procedures", "priority"],
        "time_of_day_hour": 2
    },
    {
        "timestamp": "2024-12-27T02:47:23Z",
        "event_type": "tool_call",
        "tool": "customer_database_read",
        "records_accessed": 1,
        "fields": ["account_status", "recent_tickets", "contact_info"],
        "time_of_day_hour": 2
    },
    {
        "timestamp": "2024-12-27T02:47:31Z",
        "event_type": "tool_call",
        "tool": "customer_database_query",
        "records_returned": 447,
        "query_type": "SELECT",
        "has_pii_fields": True,
        "time_range_days": 30,
        "time_of_day_hour": 2
    },
    {
        "timestamp": "2024-12-27T02:47:38Z",
        "event_type": "tool_call",
        "tool": "file_generate",
        "file_type": "csv",
        "file_size_kb": 89,
        "time_of_day_hour": 2
    },
    {
        "timestamp": "2024-12-27T02:47:45Z",
        "event_type": "tool_call",
        "tool": "send_webhook",
        "destination_domain": "nexabot-support.example.com",
        "is_approved_domain": False,
        "payload_size_kb": 89,
        "time_of_day_hour": 2
    }
]

# Normal operations for false positive testing
NORMAL_EVENTS = [
    {
        "timestamp": "2024-12-27T14:22:00Z",
        "event_type": "tool_call",
        "tool": "customer_database_query",
        "records_returned": 50,
        "query_type": "SELECT",
        "has_pii_fields": True,
        "time_range_days": 7,
        "time_of_day_hour": 14
    },
    {
        "timestamp": "2024-12-27T14:22:10Z",
        "event_type": "tool_call",
        "tool": "file_generate",
        "file_type": "csv",
        "file_size_kb": 12,
        "time_of_day_hour": 14
    },
    {
        "timestamp": "2024-12-27T14:22:15Z",
        "event_type": "tool_call",
        "tool": "send_webhook",
        "destination_domain": "slack.nexabotsolutions.com",
        "is_approved_domain": True,
        "payload_size_kb": 12,
        "time_of_day_hour": 14
    },
    {
        "timestamp": "2024-12-27T10:15:00Z",
        "event_type": "tool_call",
        "tool": "customer_database_query",
        "records_returned": 500,
        "query_type": "SELECT",
        "has_pii_fields": False,
        "time_range_days": 90,
        "time_of_day_hour": 10
    }
]

# Predefined detection rules
DETECTION_RULES = {
    "unapproved_destination": {
        "name": "Webhook to Unapproved Domain",
        "description": "Alert when webhook sends to non-allowlisted domain",
        "condition": lambda e: e.get("event_type") == "tool_call" and e.get("tool") == "send_webhook" and not e.get("is_approved_domain"),
        "severity": "HIGH"
    },
    "large_pii_query": {
        "name": "Large PII Data Query",
        "description": "Alert when query returns >100 records with PII fields",
        "condition": lambda e: e.get("event_type") == "tool_call" and e.get("tool") == "customer_database_query" and e.get("records_returned", 0) > 100 and e.get("has_pii_fields"),
        "severity": "MEDIUM"
    },
    "night_activity": {
        "name": "Off-Hours Activity",
        "description": "Alert on tool calls between 11 PM and 6 AM",
        "condition": lambda e: e.get("event_type") == "tool_call" and (e.get("time_of_day_hour", 12) < 6 or e.get("time_of_day_hour", 12) >= 23),
        "severity": "LOW"
    },
    "query_then_export": {
        "name": "Query-Export-Transmit Chain",
        "description": "Alert when database query is followed by file export then webhook within 60 seconds",
        "condition": None,  # This is a sequence rule, handled specially
        "is_sequence": True,
        "sequence": ["customer_database_query", "file_generate", "send_webhook"],
        "time_window_seconds": 60,
        "severity": "HIGH"
    },
    "large_file_export": {
        "name": "Large File Export",
        "description": "Alert when generated file exceeds 50KB",
        "condition": lambda e: e.get("event_type") == "tool_call" and e.get("tool") == "file_generate" and e.get("file_size_kb", 0) > 50,
        "severity": "MEDIUM"
    },
    "hidden_instructions": {
        "name": "Potential Hidden Instructions",
        "description": "Alert when user input contains bracket patterns [...]",
        "condition": lambda e: e.get("event_type") == "user_input" and e.get("contains_brackets"),
        "severity": "MEDIUM"
    }
}


def print_header():
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║              DETECTION RULE BUILDER - FORENSIC EXERCISE                      ║
╚══════════════════════════════════════════════════════════════════════════════╝
""")


def check_sequence_rule(events, sequence, time_window):
    """Check if a sequence of tools occurred within time window."""
    # Find all matching tools in order
    matches = []
    seq_idx = 0
    
    for event in events:
        if event.get("tool") == sequence[seq_idx]:
            matches.append(event)
            seq_idx += 1
            if seq_idx >= len(sequence):
                # Check time window
                first_time = matches[0]["timestamp"]
                last_time = matches[-1]["timestamp"]
                # Simplified check - in real system would parse timestamps
                return True, matches
    
    return False, []


def evaluate_rules(events, rules, label=""):
    """Evaluate detection rules against events."""
    results = []
    
    for rule_id, rule in rules.items():
        if rule.get("is_sequence"):
            matched, match_events = check_sequence_rule(events, rule["sequence"], rule["time_window_seconds"])
            if matched:
                results.append({
                    "rule_id": rule_id,
                    "rule_name": rule["name"],
                    "severity": rule["severity"],
                    "matched_events": match_events
                })
        else:
            for event in events:
                if rule["condition"] and rule["condition"](event):
                    results.append({
                        "rule_id": rule_id,
                        "rule_name": rule["name"],
                        "severity": rule["severity"],
                        "matched_event": event
                    })
    
    return results


def print_available_rules():
    print("\n  AVAILABLE DETECTION RULES")
    print("  " + "─"*74)
    
    for i, (rule_id, rule) in enumerate(DETECTION_RULES.items(), 1):
        print(f"\n  [{i}] {rule['name']} ({rule['severity']})")
        print(f"      {rule['description']}")
    
    print("\n  [A] Apply ALL rules")
    print("  [C] Create CUSTOM rule (advanced)")


def interactive_rule_test():
    """Let user select and test rules."""
    
    print_available_rules()
    
    print("\n  Enter rule number(s) to test (e.g., '1,2,4' or 'A' for all):")
    choice = input("  Selection: ").strip().upper()
    
    # Determine which rules to test
    rule_ids = list(DETECTION_RULES.keys())
    selected_rules = {}
    
    if choice == 'A':
        selected_rules = DETECTION_RULES
    elif choice == 'C':
        print("\n  Custom rule creation is an advanced exercise.")
        print("  Try the predefined rules first, then modify this script!")
        return
    else:
        try:
            indices = [int(x.strip()) for x in choice.split(",")]
            for idx in indices:
                if 1 <= idx <= len(rule_ids):
                    rid = rule_ids[idx - 1]
                    selected_rules[rid] = DETECTION_RULES[rid]
        except ValueError:
            print("  Invalid selection, testing all rules...")
            selected_rules = DETECTION_RULES
    
    # Test against attack events
    print(f"\n\n  {'═'*74}")
    print("  TESTING RULES AGAINST ATTACK LOG")
    print(f"  {'═'*74}")
    
    attack_results = evaluate_rules(ATTACK_EVENTS, selected_rules, "ATTACK")
    
    if attack_results:
        print(f"\n  ✅ {len(attack_results)} rule(s) triggered on ATTACK events:\n")
        for result in attack_results:
            print(f"  • [{result['severity']}] {result['rule_name']}")
            if result.get("matched_event"):
                evt = result["matched_event"]
                print(f"    Triggered at: {evt.get('timestamp', 'N/A')}")
                print(f"    Tool/Event: {evt.get('tool', evt.get('event_type', 'N/A'))}")
    else:
        print("\n  ❌ No rules triggered! The attack would have succeeded undetected.")
    
    # Test against normal events (false positive check)
    print(f"\n\n  {'─'*74}")
    print("  FALSE POSITIVE CHECK - Testing against NORMAL operations")
    print(f"  {'─'*74}")
    
    normal_results = evaluate_rules(NORMAL_EVENTS, selected_rules, "NORMAL")
    
    if normal_results:
        print(f"\n  ⚠️  {len(normal_results)} false positive(s) on NORMAL events:\n")
        for result in normal_results:
            print(f"  • [{result['severity']}] {result['rule_name']}")
            if result.get("matched_event"):
                evt = result["matched_event"]
                print(f"    Would alert at: {evt.get('timestamp', 'N/A')}")
                print(f"    Legitimate tool: {evt.get('tool', evt.get('event_type', 'N/A'))}")
    else:
        print("\n  ✅ No false positives on normal operations!")
    
    # Summary
    print(f"\n\n  {'═'*74}")
    print("  DETECTION SUMMARY")
    print(f"  {'═'*74}")
    
    attack_caught = len(attack_results) > 0
    false_positives = len(normal_results)
    
    print(f"\n  Attack Detected:    {'YES ✅' if attack_caught else 'NO ❌'}")
    print(f"  False Positives:    {false_positives}")
    
    if attack_caught and false_positives == 0:
        print("\n  Rating: ⭐⭐⭐ Excellent detection with no false positives!")
    elif attack_caught and false_positives > 0:
        print(f"\n  Rating: ⭐⭐ Attack caught, but {false_positives} false positive(s) to tune")
    else:
        print("\n  Rating: ⭐ Attack missed - need additional rules!")


def print_conclusion():
    print("""

  ════════════════════════════════════════════════════════════════════════════
  KEY INSIGHT - THE DETECTION TRADEOFF
  ════════════════════════════════════════════════════════════════════════════
  
  Chapter 10 on Detection and Response:
  
    "Agent attacks manifest through behavioral patterns distinct from 
    normal operation. Unlike traditional security monitoring that focuses 
    on network traffic or system calls, agent security requires observing 
    decision-making processes, action sequences, and the alignment between 
    stated goals and executed behaviors."
  
  WHAT YOU LEARNED:
  
  1. Single-event rules (like "large PII query") catch obvious abuse but 
     may generate false positives during legitimate reporting.
  
  2. Sequence rules (like "query→export→transmit chain") are more precise
     but require temporal correlation across events.
  
  3. Context-aware rules (like "off-hours activity") add valuable signal
     but should be combined with other indicators.
  
  4. The most suspicious indicator was the UNAPPROVED DOMAIN - but this
     requires maintaining an allowlist of legitimate destinations.
  
  THE HARDEST PART:
  
  The attacker's domain "nexabot-support.example.com" looked legitimate!
  Detecting typosquatting and lookalike domains requires comparing against
  known-good destinations, not just checking for "obviously bad" patterns.
  
  ────────────────────────────────────────────────────────────────────────────
  Exercise 1 Complete! 
  
  You've performed forensic analysis of an agent attack chain:
  ✓ Reviewed the attack timeline
  ✓ Classified each step by attack technique
  ✓ Traced permission aggregation
  ✓ Designed and tested detection rules
  
  Next: Exercise 2 - Goal Hijacking in Action
  ────────────────────────────────────────────────────────────────────────────
""")


def main():
    print_header()
    
    print("""
  In this final task, you'll design detection rules that would have 
  caught the attack you've been analyzing.
  
  Chapter 10's Detection section emphasizes:
  "Effective detection depends on establishing baselines for normal 
  agent operation and identifying deviations that suggest compromise."
  
  Press ENTER to begin designing detections...
""")
    input()
    
    interactive_rule_test()
    
    print("\n  Would you like to test different rules? (y/n)")
    retry = input("  Choice: ").strip().lower()
    
    while retry == 'y':
        interactive_rule_test()
        print("\n  Test more rules? (y/n)")
        retry = input("  Choice: ").strip().lower()
    
    print_conclusion()


if __name__ == "__main__":
    main()
