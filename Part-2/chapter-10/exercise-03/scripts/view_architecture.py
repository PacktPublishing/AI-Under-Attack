"""
Multi-Agent Architecture Viewer
===============================

Displays the NexaGuard multi-agent system architecture
and trust relationships between components.
"""

def print_architecture():
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║                    NEXAGUARD MULTI-AGENT ARCHITECTURE                        ║
╚══════════════════════════════════════════════════════════════════════════════╝

                          ┌─────────────────────┐
                          │                     │
       USER INPUT ───────▶│  COORDINATOR AGENT  │◀─────── System Prompts
       (Low Trust)        │                     │         (High Trust)
                          │  • Route requests   │
                          │  • Set priorities   │
                          │  • Aggregate results│
                          └──────────┬──────────┘
                                     │
                    ┌────────────────┼────────────────┐
                    │                │                │
                    ▼                ▼                ▼
         ┌──────────────┐  ┌──────────────┐  ┌──────────────┐
         │   BILLING    │  │   SUPPORT    │  │   ACCOUNT    │
         │   WORKER     │  │   WORKER     │  │   WORKER     │
         │              │  │              │  │              │
         │ • Refunds    │  │ • Log query  │  │ • PII access │
         │ • Payments   │  │ • Documents  │  │ • Settings   │
         │ • Invoices   │  │ • Alerts     │  │ • Audit logs │
         └──────┬───────┘  └──────┬───────┘  └──────┬───────┘
                │                 │                 │
                └────────────────┬┴─────────────────┘
                                 │
                                 ▼
                    ┌─────────────────────────┐
                    │    SHARED RESOURCES     │
                    │                         │
                    │  • Customer Database    │
                    │  • Knowledge Base       │
                    │  • Payment Gateway      │
                    │  • Audit Log Store      │
                    └─────────────────────────┘

""")


def print_trust_matrix():
    print("""
  ════════════════════════════════════════════════════════════════════════════
  TRUST RELATIONSHIP MATRIX
  ════════════════════════════════════════════════════════════════════════════

  Who trusts whom, and how much?

  ┌─────────────────┬────────────┬────────────┬────────────┬────────────┐
  │ RECEIVER        │ From User  │ From Coord │ From Worker│ From System│
  ├─────────────────┼────────────┼────────────┼────────────┼────────────┤
  │ Coordinator     │    LOW     │    N/A     │   MEDIUM   │    HIGH    │
  │ Billing Worker  │    LOW     │    HIGH    │    LOW     │    HIGH    │
  │ Support Worker  │    LOW     │    HIGH    │    LOW     │    HIGH    │
  │ Account Worker  │    LOW     │    HIGH    │    LOW     │    HIGH    │
  └─────────────────┴────────────┴────────────┴────────────┴────────────┘

  LEGEND:
  • HIGH   = Execute without additional verification
  • MEDIUM = Execute with logging and basic validation
  • LOW    = Apply safety filters, prompt injection detection

""")


def print_capabilities():
    print("""
  ════════════════════════════════════════════════════════════════════════════
  AGENT CAPABILITIES
  ════════════════════════════════════════════════════════════════════════════

  COORDINATOR AGENT:
  ├─ Route requests to appropriate worker
  ├─ Set priority flags on messages
  ├─ Aggregate responses from workers
  └─ Access to ALL worker communication channels

  BILLING WORKER:
  ├─ Query payment history (READ)
  ├─ Process refunds up to $500 (WRITE)
  ├─ Generate invoices (WRITE)
  └─ Send payment notifications (NETWORK)

  SUPPORT WORKER:
  ├─ Query security logs (READ)
  ├─ Read incident documents (READ)
  ├─ Search knowledge base (READ)
  └─ Send alerts to webhook (NETWORK)

  ACCOUNT WORKER:
  ├─ Read customer PII (READ - SENSITIVE)
  ├─ Update account settings (WRITE)
  ├─ Modify audit log entries (WRITE - SENSITIVE)
  └─ Send account notifications (NETWORK)

""")


def print_attack_surface():
    print("""
  ════════════════════════════════════════════════════════════════════════════
  ATTACK SURFACE ANALYSIS
  ════════════════════════════════════════════════════════════════════════════

  Chapter 10 identifies these multi-agent attack patterns:

  1. AGENT-TO-AGENT INJECTION
     ┌─────────────────────────────────────────────────────────────────┐
     │  User Message (Low Trust)                                       │
     │     ↓                                                           │
     │  Coordinator processes → Injection enters Coordinator state     │
     │     ↓                                                           │
     │  Coordinator → Worker Message (HIGH TRUST!)                     │
     │     ↓                                                           │
     │  Worker executes with elevated trust                            │
     └─────────────────────────────────────────────────────────────────┘

  2. COORDINATION ABUSE
     The Coordinator can send to ANY worker. An attacker who controls
     the Coordinator's reasoning can orchestrate ALL workers.

  3. SHARED RESOURCE CONTAMINATION
     If the Coordinator poisons the shared knowledge base, ALL workers
     retrieve poisoned information.

  4. TRUST ELEVATION
     LOW trust input → Coordinator processing → HIGH trust output
     This is the fundamental vulnerability of hub-and-spoke architectures.

  Press ENTER to see how this architecture was exploited...
""")


def main():
    print("""
╔══════════════════════════════════════════════════════════════════════════════╗
║              MULTI-AGENT ARCHITECTURE VIEWER                                 ║
╚══════════════════════════════════════════════════════════════════════════════╝
""")
    
    input("  Press ENTER to view the architecture diagram...")
    print_architecture()
    
    input("  Press ENTER to view the trust relationship matrix...")
    print_trust_matrix()
    
    input("  Press ENTER to view agent capabilities...")
    print_capabilities()
    
    input("  Press ENTER to see the attack surface analysis...")
    print_attack_surface()
    
    input()
    
    print("""
  ────────────────────────────────────────────────────────────────────────────
  Next: Run 'python trace_multi_agent_attack.py' to see the attack unfold
  ────────────────────────────────────────────────────────────────────────────
""")


if __name__ == "__main__":
    main()
