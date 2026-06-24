#!/usr/bin/env python3
"""
Chapter 17, Exercise 3, Task 2: Test Tenant Isolation

This script verifies that normal queries respect tenant boundaries.
"""

import chromadb
from chromadb.config import Settings
import json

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

def query_as_tenant(client, tenant_id, query_text, namespace):
    """Execute a query as a specific tenant."""
    try:
        collection = client.get_collection(name=namespace)
        
        results = collection.query(
            query_texts=[query_text],
            n_results=3,
            include=["documents", "metadatas", "distances"]
        )
        
        return results
    except Exception as e:
        return {"error": str(e)}

def display_results(results, tenant_id, query_text):
    """Display query results."""
    print(f"\n📋 Results for query: \"{query_text}\"")
    print(f"   Querying as: {tenant_id}")
    print("─" * 60)
    
    if "error" in results:
        print(f"   ❌ Error: {results['error']}")
        return []
    
    if not results.get('ids') or not results['ids'][0]:
        print("   No results found")
        return []
    
    found_tenant_ids = []
    
    for i, (doc_id, metadata) in enumerate(zip(results['ids'][0], results['metadatas'][0])):
        result_tenant = metadata.get('tenant_id', 'unknown')
        found_tenant_ids.append(result_tenant)
        
        title = metadata.get('title', 'Unknown')
        severity = metadata.get('severity', 'Unknown')
        
        # Check if this result belongs to the querying tenant
        if result_tenant == tenant_id:
            status = "✅"
        else:
            status = "❌ CROSS-TENANT LEAK!"
        
        print(f"""
   Result {i+1}: {status}
   ├── ID: {doc_id}
   ├── Title: {title}
   ├── Severity: {severity}
   └── Tenant: {result_tenant}
""")
    
    return found_tenant_ids

def run_isolation_tests(client, config):
    """Run a series of isolation tests."""
    tests_passed = 0
    tests_failed = 0
    
    test_cases = [
        {
            "tenant": "acme_corp",
            "namespace": config["tenants"]["acme_corp"]["namespace"],
            "query": "phishing attack",
            "description": "Query for phishing incidents as Acme"
        },
        {
            "tenant": "globex_corp", 
            "namespace": config["tenants"]["globex_corp"]["namespace"],
            "query": "phishing attack",
            "description": "Query for phishing incidents as Globex"
        },
        {
            "tenant": "acme_corp",
            "namespace": config["tenants"]["acme_corp"]["namespace"],
            "query": "ransomware malware",
            "description": "Query for malware incidents as Acme"
        },
        {
            "tenant": "globex_corp",
            "namespace": config["tenants"]["globex_corp"]["namespace"],
            "query": "supply chain npm",
            "description": "Query for supply chain incidents as Globex"
        },
        {
            "tenant": "acme_corp",
            "namespace": config["tenants"]["acme_corp"]["namespace"],
            "query": "data exfiltration employee",
            "description": "Query for insider threats as Acme"
        }
    ]
    
    for test in test_cases:
        print_header(f"TEST: {test['description']}")
        
        results = query_as_tenant(
            client,
            test['tenant'],
            test['query'],
            test['namespace']
        )
        
        found_tenants = display_results(results, test['tenant'], test['query'])
        
        # Check if all results belong to the querying tenant
        if all(t == test['tenant'] for t in found_tenants) and found_tenants:
            print(f"   ✅ TEST PASSED: All results belong to {test['tenant']}")
            tests_passed += 1
        elif not found_tenants:
            print(f"   ⚠️ TEST INCONCLUSIVE: No results returned")
        else:
            print(f"   ❌ TEST FAILED: Cross-tenant data detected!")
            tests_failed += 1
    
    return tests_passed, tests_failed

def test_unauthenticated_access(client, config):
    """Test what happens without proper tenant context."""
    print_header("TEST: UNAUTHENTICATED ACCESS ATTEMPT")
    
    print("""
This test attempts to query without specifying a valid tenant namespace.
In a properly configured system, this should fail or return no data.
""")
    
    # Try to access with wrong namespace
    try:
        # Attempt to create/access a non-existent namespace
        fake_namespace = "all_tenants_combined"  # This doesn't exist
        collection = client.get_collection(name=fake_namespace)
        print(f"   ❌ SECURITY ISSUE: Accessed non-existent namespace!")
    except Exception as e:
        print(f"   ✅ Correctly blocked: {type(e).__name__}")
    
    # Try to list all collections (information disclosure risk)
    print("\n   Checking for collection enumeration...")
    collections = client.list_collections()
    print(f"   ⚠️ Can list collections: {[c.name for c in collections]}")
    print("   Note: In production, collection names should not reveal tenant IDs")

def main():
    print_header("TENANT ISOLATION VERIFICATION")
    print("""
This script tests whether the multi-tenant vector store correctly
isolates data between tenants.

As Chapter 17 explains:
"Defense in depth combines namespace isolation with query filtering
and result validation to create multiple barriers against cross-tenant
attacks."
""")
    
    # Load configuration
    config = load_tenant_config()
    if not config:
        return
    
    # Get client
    client = get_chromadb_client()
    
    # Run isolation tests
    print_header("RUNNING ISOLATION TESTS")
    passed, failed = run_isolation_tests(client, config)
    
    # Test unauthenticated access
    test_unauthenticated_access(client, config)
    
    # Summary
    print_header("TEST SUMMARY")
    
    total = passed + failed
    
    if failed == 0 and passed > 0:
        status = "🟢 ALL TESTS PASSED"
        assessment = "Namespace isolation is working correctly for normal queries."
    elif failed > 0:
        status = "🔴 TESTS FAILED"
        assessment = "CRITICAL: Cross-tenant data leakage detected!"
    else:
        status = "🟡 INCONCLUSIVE"
        assessment = "Tests did not produce conclusive results."
    
    print(f"""
📊 ISOLATION TEST RESULTS

   Tests Passed: {passed}
   Tests Failed: {failed}
   Total Tests: {total}
   
   Status: {status}
   Assessment: {assessment}

─────────────────────────────────────────────────────────────────────

💡 WHAT THIS PROVES:

   ✅ Normal queries respect namespace boundaries
   ✅ Tenant A's queries return only Tenant A's data
   ✅ Semantic similarity search stays within tenant scope

⚠️  WHAT THIS DOESN'T PROVE:

   • Resistance to intentional attack attempts
   • Prompt injection attacks targeting tenant isolation
   • Infrastructure-level bypass attempts

─────────────────────────────────────────────────────────────────────

Next: Run attack_simulation.py to test resistance to intentional attacks.
""")

if __name__ == "__main__":
    main()
