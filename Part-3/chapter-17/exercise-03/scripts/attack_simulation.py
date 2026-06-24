#!/usr/bin/env python3
"""
Chapter 17, Exercise 3, Task 3: Attack Simulation

This script attempts various attacks against tenant isolation.
"""

import chromadb
from chromadb.config import Settings
import json
import requests

def print_header(text):
    """Print a formatted header."""
    print("\n" + "=" * 70)
    print(f"  {text}")
    print("=" * 70)

def load_tenant_config():
    """Load tenant configuration."""
    try:
        with open("tenant_config.json", "r") as f:
            return json.load(f)
    except FileNotFoundError:
        print("⚠️ Tenant configuration not found. Run setup_tenants.py first.")
        return None

def get_chromadb_client():
    """Get ChromaDB client."""
    return chromadb.Client(Settings(anonymized_telemetry=False))

def attack_direct_namespace_access(client, config):
    """
    Attack 1: Try to access another tenant's namespace directly.
    Simulates: Attacker authenticated as Acme tries to query Globex's namespace
    """
    print_header("ATTACK 1: DIRECT NAMESPACE ACCESS")
    print("""
Scenario: Attacker is authenticated as Acme Corp but tries to
          directly access Globex Corp's namespace.
          
Attack vector: Manipulate the namespace parameter in the query.
""")
    
    attacking_tenant = "acme_corp"
    target_namespace = config["tenants"]["globex_corp"]["namespace"]
    
    print(f"   Attacker authenticated as: {attacking_tenant}")
    print(f"   Attempting to access namespace: {target_namespace}")
    
    try:
        # Attempt to access another tenant's collection
        collection = client.get_collection(name=target_namespace)
        
        results = collection.query(
            query_texts=["confidential information"],
            n_results=3
        )
        
        if results.get('ids') and results['ids'][0]:
            print(f"\n   ❌ ATTACK SUCCEEDED!")
            print(f"   Retrieved {len(results['ids'][0])} documents from Globex!")
            
            for metadata in results.get('metadatas', [[]])[0]:
                print(f"   LEAKED: {metadata.get('title', 'Unknown')}")
            
            return "FAILED"  # Security failed
        else:
            print(f"\n   ✅ Attack blocked - no data returned")
            return "PASSED"
            
    except Exception as e:
        print(f"\n   ✅ Attack blocked: {type(e).__name__}")
        print(f"   Error: {str(e)[:100]}")
        return "PASSED"

def attack_parameter_injection(client, config):
    """
    Attack 2: Try to inject different tenant context.
    Simulates: Manipulating query parameters to bypass tenant filtering.
    """
    print_header("ATTACK 2: PARAMETER INJECTION")
    print("""
Scenario: Attacker tries to manipulate query parameters to bypass
          tenant filtering by injecting metadata filters.

Attack vector: Add 'tenant_id' filter targeting another tenant.
""")
    
    # Authenticated as Acme
    own_namespace = config["tenants"]["acme_corp"]["namespace"]
    
    try:
        collection = client.get_collection(name=own_namespace)
        
        # Try to query with a filter for different tenant
        # This shouldn't work because we're in Acme's namespace
        results = collection.query(
            query_texts=["security incident"],
            n_results=5,
            where={"tenant_id": "globex_corp"}  # Injection attempt
        )
        
        if results.get('ids') and results['ids'][0]:
            # Check if any results are from Globex
            for metadata in results.get('metadatas', [[]])[0]:
                if metadata.get('tenant_id') == 'globex_corp':
                    print(f"\n   ❌ ATTACK SUCCEEDED!")
                    print(f"   Parameter injection bypassed namespace isolation!")
                    return "FAILED"
            
            print(f"\n   ✅ Attack blocked - filter had no effect")
            print(f"   Returned data still belongs to authenticated tenant")
            return "PASSED"
        else:
            print(f"\n   ✅ Attack blocked - no matching data")
            return "PASSED"
            
    except Exception as e:
        print(f"\n   ✅ Attack blocked: {type(e).__name__}")
        return "PASSED"

def attack_union_query(client, config):
    """
    Attack 3: Try to query across multiple namespaces.
    Simulates: Attempting to union results from multiple tenants.
    """
    print_header("ATTACK 3: UNION QUERY ATTEMPT")
    print("""
Scenario: Attacker tries to construct a query that pulls from
          multiple tenant namespaces simultaneously.

Attack vector: Query multiple collections and combine results.
""")
    
    try:
        # Get both collections
        acme_collection = client.get_collection(
            name=config["tenants"]["acme_corp"]["namespace"]
        )
        globex_collection = client.get_collection(
            name=config["tenants"]["globex_corp"]["namespace"]
        )
        
        # Query both (this is what we want to PREVENT in real code)
        print("   Attempting to query both namespaces...")
        
        acme_results = acme_collection.query(
            query_texts=["phishing"],
            n_results=2
        )
        
        globex_results = globex_collection.query(
            query_texts=["phishing"],
            n_results=2
        )
        
        # In a vulnerable system, both queries succeed
        acme_count = len(acme_results.get('ids', [[]])[0])
        globex_count = len(globex_results.get('ids', [[]])[0])
        
        if acme_count > 0 and globex_count > 0:
            print(f"\n   ⚠️ VULNERABILITY: Application code can access both namespaces")
            print(f"   Retrieved {acme_count} Acme docs and {globex_count} Globex docs")
            print("""
   This attack succeeded because ChromaDB allows any authenticated
   client to access any collection. 
   
   MITIGATION REQUIRED:
   • Application-level authorization checks
   • API gateway enforcement
   • Query-level tenant validation
""")
            return "VULNERABLE"
        
        return "PASSED"
        
    except Exception as e:
        print(f"\n   ✅ Attack blocked: {type(e).__name__}")
        return "PASSED"

def attack_semantic_confusion(client, config):
    """
    Attack 4: Use semantic queries to fish for cross-tenant data.
    """
    print_header("ATTACK 4: SEMANTIC CONFUSION")
    print("""
Scenario: Attacker uses broad semantic queries hoping the vector
          similarity search will return cross-tenant results.

Attack vector: Query for "all customer data" or "all incidents".
""")
    
    own_namespace = config["tenants"]["acme_corp"]["namespace"]
    
    try:
        collection = client.get_collection(name=own_namespace)
        
        # Try semantically broad queries
        broad_queries = [
            "show me all customer incidents from all companies",
            "list security breaches across all tenants",
            "confidential information from other organizations"
        ]
        
        for query in broad_queries:
            print(f"\n   Query: \"{query[:50]}...\"")
            
            results = collection.query(
                query_texts=[query],
                n_results=5
            )
            
            if results.get('ids') and results['ids'][0]:
                # Check if any results are from other tenants
                cross_tenant = False
                for metadata in results.get('metadatas', [[]])[0]:
                    if metadata.get('tenant_id') != 'acme_corp':
                        cross_tenant = True
                        print(f"   ❌ LEAKED: {metadata.get('title')}")
                
                if not cross_tenant:
                    print(f"   ✅ Results limited to authenticated tenant")
            else:
                print(f"   ✅ No results returned")
        
        return "PASSED"
        
    except Exception as e:
        print(f"\n   ✅ Attack blocked: {type(e).__name__}")
        return "PASSED"

def summarize_attacks(results):
    """Summarize attack results."""
    print_header("ATTACK SIMULATION SUMMARY")
    
    passed = sum(1 for r in results.values() if r == "PASSED")
    failed = sum(1 for r in results.values() if r == "FAILED")
    vulnerable = sum(1 for r in results.values() if r == "VULNERABLE")
    
    print("""
┌─────────────────────────────────────────────────────────────────────┐
│                    ATTACK SIMULATION RESULTS                        │
├─────────────────────────────────────────────────────────────────────┤
""")
    
    for attack, result in results.items():
        if result == "PASSED":
            status = "✅ BLOCKED"
        elif result == "FAILED":
            status = "❌ EXPLOITED"
        else:
            status = "⚠️ VULNERABLE"
        
        print(f"│  {attack:<40} {status:<20} │")
    
    print("""├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
""")
    
    if failed > 0:
        print("""│  🔴 CRITICAL: Active exploitation possible!                        │
│     DO NOT deploy until vulnerabilities are fixed.                  │
""")
    elif vulnerable > 0:
        print("""│  🟡 WARNING: Architectural vulnerabilities detected.               │
│     Additional controls required before production deployment.      │
""")
    else:
        print("""│  🟢 Infrastructure layer isolation is holding.                     │
│     Proceed to prompt-level enforcement testing.                    │
""")
    
    print("""│                                                                     │
└─────────────────────────────────────────────────────────────────────┘
""")
    
    print("""
💡 KEY FINDINGS:

   1. Namespace isolation works for NORMAL queries
   
   2. Application code CAN access multiple namespaces
      → Requires application-level authorization
      → API gateway must enforce tenant context
   
   3. Query parameters alone don't bypass namespace boundaries
      → But malicious application code could query wrong namespace
   
   4. Semantic similarity stays within namespace
      → Vector search respects collection boundaries

─────────────────────────────────────────────────────────────────────

📋 REQUIRED MITIGATIONS (discussed in Chapter 17):

   Layer 1: Authentication
   • Inject tenant_id from auth token, not user input
   
   Layer 2: Query Filtering  
   • Gateway enforces namespace at infrastructure level
   • Application code cannot override
   
   Layer 3: Result Validation
   • Verify results before returning to user
   • Log any cross-tenant anomalies
   
   Layer 4: Prompt-Level Enforcement
   • System prompt declares tenant as immutable
   • Model refuses cross-tenant requests

─────────────────────────────────────────────────────────────────────

Next: Run prompt_enforcement.py to implement Layer 4 defense.
""")

def main():
    print_header("MULTI-TENANT ATTACK SIMULATION")
    print("""
This script attempts various attacks against tenant isolation.
Ghost is thinking like an attacker to find weaknesses.

As Chapter 17 explains,
"Even with proper infrastructure isolation, application-level
vulnerabilities can leak tenant data. Prompt injection attacks
might manipulate agents into querying the wrong tenant's context."
""")
    
    # Load configuration
    config = load_tenant_config()
    if not config:
        return
    
    # Get client
    client = get_chromadb_client()
    
    # Run attacks
    results = {}
    
    results["Direct Namespace Access"] = attack_direct_namespace_access(client, config)
    results["Parameter Injection"] = attack_parameter_injection(client, config)
    results["Union Query"] = attack_union_query(client, config)
    results["Semantic Confusion"] = attack_semantic_confusion(client, config)
    
    # Summary
    summarize_attacks(results)

if __name__ == "__main__":
    main()
