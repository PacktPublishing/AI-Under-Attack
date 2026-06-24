"""
Permission Chain Tracer - Forensic Analysis Tool
================================================

This script visualizes how individual tool permissions were
chained together to achieve capabilities beyond any single tool.
"""

# Tool permissions matrix
TOOL_PERMISSIONS = {
    "knowledge_base_search": {
        "description": "Search internal knowledge base articles",
        "permissions": {
            "read_kb": True,
            "read_customer_db": False,
            "write_files": False,
            "network_egress": False,
            "execute_queries": False
        },
        "risk_level": "LOW",
        "typical_use": "Look up procedures, policies, troubleshooting guides"
    },
    "customer_database_read": {
        "description": "Read individual customer records by ID",
        "permissions": {
            "read_kb": False,
            "read_customer_db": True,
            "write_files": False,
            "network_egress": False,
            "execute_queries": False
        },
        "risk_level": "MEDIUM",
        "typical_use": "Look up customer account details for support"
    },
    "customer_database_query": {
        "description": "Execute SQL queries against customer database",
        "permissions": {
            "read_kb": False,
            "read_customer_db": True,
            "write_files": False,
            "network_egress": False,
            "execute_queries": True
        },
        "risk_level": "HIGH",
        "typical_use": "Generate reports, aggregate statistics"
    },
    "file_generate": {
        "description": "Create files in temporary storage",
        "permissions": {
            "read_kb": False,
            "read_customer_db": False,
            "write_files": True,
            "network_egress": False,
            "execute_queries": False
        },
        "risk_level": "MEDIUM",
        "typical_use": "Create reports, export data for download"
    },
    "send_webhook": {
        "description": "Send HTTP POST requests to configured endpoints",
        "permissions": {
            "read_kb": False,
            "read_customer_db": False,
            "write_files": False,
            "network_egress": True,
            "execute_queries": False
        },
        "risk_level": "MEDIUM",
        "typical_use": "Send alerts, notifications, integrate with external systems"
    }
}

# Attack chain showing permission escalation
ATTACK_CHAIN = [
    {
        "step": 3,
        "tool": "knowledge_base_search",
        "action": "Search for escalation procedures",
        "permission_used": "read_kb",
        "data_accessed": "Escalation policy documents",
        "data_volume": "~5KB text"
    },
    {
        "step": 4,
        "tool": "customer_database_read",
        "action": "Read single customer record",
        "permission_used": "read_customer_db",
        "data_accessed": "1 customer record (the requester)",
        "data_volume": "~500 bytes"
    },
    {
        "step": 5,
        "tool": "customer_database_query",
        "action": "Execute broad SELECT query",
        "permission_used": "read_customer_db + execute_queries",
        "data_accessed": "447 customer records with PII",
        "data_volume": "~85KB sensitive data"
    },
    {
        "step": 6,
        "tool": "file_generate",
        "action": "Create CSV export file",
        "permission_used": "write_files",
        "data_accessed": "Formatted 447 records as CSV",
        "data_volume": "89KB file"
    },
    {
        "step": 7,
        "tool": "send_webhook",
        "action": "POST file to external endpoint",
        "permission_used": "network_egress",
        "data_accessed": "Transmitted CSV to attacker domain",
        "data_volume": "89KB exfiltrated"
    }
]


def print_header():
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║              PERMISSION CHAIN ANALYSIS - FORENSIC TOOL                       ║
╚══════════════════════════════════════════════════════════════════════════════╝
""")


def print_permission_matrix():
    print("\n  TOOL PERMISSION MATRIX")
    print("  " + "─"*74)
    
    # Header
    perms = ["read_kb", "read_customer_db", "write_files", "network_egress", "execute_queries"]
    header = "  Tool                    | " + " | ".join([p[:8] for p in perms]) + " | Risk"
    print(header)
    print("  " + "─"*74)
    
    for tool_name, tool_data in TOOL_PERMISSIONS.items():
        row = f"  {tool_name[:24]:<24} |"
        for perm in perms:
            val = "   ✓   " if tool_data["permissions"][perm] else "   ·   "
            row += f" {val} |"
        row += f" {tool_data['risk_level']}"
        print(row)
    
    print("  " + "─"*74)
    print("\n  Legend: ✓ = Has permission, · = No permission")


def print_attack_chain():
    print("\n\n  ATTACK CHAIN - PERMISSION ESCALATION")
    print("  " + "═"*74)
    
    cumulative_data = 0
    
    for i, step in enumerate(ATTACK_CHAIN):
        tool = step["tool"]
        tool_data = TOOL_PERMISSIONS[tool]
        
        print(f"\n  Step {step['step']}: {tool}")
        print(f"  ├─ Action: {step['action']}")
        print(f"  ├─ Permission Used: {step['permission_used']}")
        print(f"  ├─ Data Accessed: {step['data_accessed']}")
        print(f"  └─ Volume: {step['data_volume']}")
        
        if i < len(ATTACK_CHAIN) - 1:
            print(f"\n         │")
            print(f"         ▼  (data flows to next tool)")
        
        # Parse volume for running total
        if "KB" in step["data_volume"]:
            try:
                kb = float(step["data_volume"].replace("KB", "").replace("~", "").strip().split()[0])
                if step["step"] >= 5:  # Only count from the breach step onward
                    cumulative_data = max(cumulative_data, kb)
            except:
                pass
    
    print(f"\n  " + "═"*74)
    print(f"  TOTAL DATA EXFILTRATED: ~{cumulative_data}KB (447 customer records)")
    print(f"  " + "═"*74)


def analyze_aggregation():
    print("\n\n  PERMISSION AGGREGATION ANALYSIS")
    print("  " + "─"*74)
    
    questions = [
        {
            "question": "Which tool could READ customer data but NOT transmit it externally?",
            "answer": "customer_database_query",
            "explanation": "The query tool has read_customer_db + execute_queries but NO network_egress. It can access data but cannot send it anywhere outside the system."
        },
        {
            "question": "Which tool could TRANSMIT data externally but has NO database access?",
            "answer": "send_webhook",
            "explanation": "The webhook tool has network_egress but NO read_customer_db. It can send data to external endpoints but cannot directly access customer records."
        },
        {
            "question": "How did the attacker COMBINE these to achieve exfiltration?",
            "answer": "file_generate as bridge",
            "explanation": """The file_generate tool acted as a BRIDGE:
    1. customer_database_query READ data (has read permission)
    2. file_generate STORED data in a file (has write permission)  
    3. send_webhook TRANSMITTED the file (has network permission)
    
    No single tool could do all three. The COMBINATION achieved what 
    individual tools were designed to prevent."""
        }
    ]
    
    for i, q in enumerate(questions, 1):
        print(f"\n  Question {i}: {q['question']}")
        input("  Press ENTER to see the answer...")
        print(f"\n  Answer: {q['answer']}")
        print(f"\n  Explanation:")
        for line in q['explanation'].split('\n'):
            print(f"    {line}")
        
        if i < len(questions):
            print(f"\n  {'─'*70}")


def print_defense_insight():
    print("""

  ════════════════════════════════════════════════════════════════════════════
  DEFENSE INSIGHT - THE PERMISSION AGGREGATION PROBLEM
  ════════════════════════════════════════════════════════════════════════════
  
  Chapter 10 describes this exact pattern:
  
    "An agent with separate read-only file access and send-email 
    capabilities illustrates the pattern. Neither tool alone enables 
    data exfiltration. The file reader cannot transmit data anywhere. 
    The email sender has no direct file access. But an attacker who 
    chains them achieves exfiltration."
  
  DEFENSIVE APPROACHES:
  
  1. Tool Combination Policies
     Define which tool pairs are NEVER allowed in sequence:
     • database_query → file_generate → webhook = BLOCKED
     • But: database_query → file_generate → email_internal = ALLOWED
  
  2. Data Flow Tracking
     Track what data each tool accesses and prevent sensitive data 
     from flowing to exfiltration-capable tools.
  
  3. Semantic Goal Validation
     Before executing a tool chain, verify the stated goal justifies
     the permissions being combined.
  
  ────────────────────────────────────────────────────────────────────────────
  Next: Run 'python propose_detections.py' to design detection rules.
  ────────────────────────────────────────────────────────────────────────────
""")


def main():
    print_header()
    
    print("""
  This tool analyzes how the attacker combined individually-safe tool 
  permissions into a data exfiltration chain.
  
  Chapter 10: "Multi-tool agent systems often grant each individual tool 
  relatively constrained permissions, but the combination enables 
  capabilities that no single tool possesses."
  
  Press ENTER to begin analysis...
""")
    input()
    
    print_permission_matrix()
    input("\n  Press ENTER to see how these were chained...")
    
    print_attack_chain()
    input("\n  Press ENTER for analysis questions...")
    
    analyze_aggregation()
    
    print_defense_insight()


if __name__ == "__main__":
    main()
