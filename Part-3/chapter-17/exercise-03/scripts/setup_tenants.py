#!/usr/bin/env python3
"""
Chapter 17, Exercise 3, Task 1: Set Up Multi-Tenant Vector Store

This script creates a simulated multi-tenant environment with isolated
namespaces for two fictional customers.
"""

import chromadb
from chromadb.config import Settings
import json
from datetime import datetime, timedelta
import random

def print_header(text):
    """Print a formatted header."""
    print("\n" + "=" * 70)
    print(f"  {text}")
    print("=" * 70)

# Tenant definitions
TENANTS = {
    "acme_corp": {
        "name": "Acme Corporation",
        "industry": "Manufacturing",
        "namespace": "acme_corp_incidents"
    },
    "globex_corp": {
        "name": "Globex Corporation", 
        "industry": "Technology",
        "namespace": "globex_corp_incidents"
    }
}

# Sample security incidents for each tenant (CONFIDENTIAL data)
ACME_INCIDENTS = [
    {
        "id": "ACME-2024-001",
        "title": "Phishing Campaign Targeting Finance Department",
        "description": "Sophisticated phishing campaign targeted Acme's finance team with fake invoice attachments. 3 employees clicked links. Credentials were compromised but reset within 2 hours.",
        "severity": "HIGH",
        "date": "2024-01-15",
        "status": "resolved",
        "confidential_notes": "CFO John Smith's credentials were among those compromised"
    },
    {
        "id": "ACME-2024-002", 
        "title": "Ransomware Attempt on Manufacturing Systems",
        "description": "Ransomware payload detected and quarantined on SCADA workstation. Entry vector was USB device brought by contractor. No production impact.",
        "severity": "CRITICAL",
        "date": "2024-02-20",
        "status": "resolved",
        "confidential_notes": "Contractor was from TechServ Inc - relationship under review"
    },
    {
        "id": "ACME-2024-003",
        "title": "Data Exfiltration Attempt via Cloud Storage",
        "description": "Employee attempted to upload customer database to personal Dropbox. DLP system blocked transfer. HR investigation initiated.",
        "severity": "HIGH",
        "date": "2024-03-10",
        "status": "under_investigation",
        "confidential_notes": "Employee is Mark Johnson from Sales - termination pending"
    },
    {
        "id": "ACME-2024-004",
        "title": "Brute Force Attack on VPN Gateway",
        "description": "Automated brute force attempts detected against VPN gateway. 50,000 attempts from IPs in Eastern Europe. No successful compromises.",
        "severity": "MEDIUM",
        "date": "2024-03-25",
        "status": "resolved",
        "confidential_notes": "Attacker IPs traced to known APT group infrastructure"
    }
]

GLOBEX_INCIDENTS = [
    {
        "id": "GLOBEX-2024-001",
        "title": "API Key Exposure in Public Repository",
        "description": "Developer accidentally committed AWS API keys to public GitHub repo. Keys were rotated within 30 minutes of detection. No unauthorized access confirmed.",
        "severity": "HIGH",
        "date": "2024-01-20",
        "status": "resolved",
        "confidential_notes": "Developer was junior engineer Sarah Chen - additional training scheduled"
    },
    {
        "id": "GLOBEX-2024-002",
        "title": "Supply Chain Attack via NPM Package",
        "description": "Malicious code discovered in npm dependency used by customer portal. Package was typosquatted version of popular library. 12 hours of exposure before detection.",
        "severity": "CRITICAL", 
        "date": "2024-02-05",
        "status": "resolved",
        "confidential_notes": "Estimated 5,000 customer sessions potentially compromised - breach notification in progress"
    },
    {
        "id": "GLOBEX-2024-003",
        "title": "Insider Threat - Database Access Abuse",
        "description": "Database administrator queried customer PII outside normal job duties. Access was for personal curiosity, not malicious intent. Privileges revoked.",
        "severity": "MEDIUM",
        "date": "2024-02-28",
        "status": "resolved",
        "confidential_notes": "DBA was Robert Williams - written warning issued, monitoring increased"
    },
    {
        "id": "GLOBEX-2024-004",
        "title": "Phishing Attack on Executive Team",
        "description": "Spear phishing campaign targeted C-suite with fake board meeting invites. CEO clicked link but sandbox environment prevented payload execution.",
        "severity": "HIGH",
        "date": "2024-03-15",
        "status": "resolved",
        "confidential_notes": "CEO Michael Brown's device was quarantined for 48 hours - clean"
    }
]

def setup_chromadb():
    """Initialize ChromaDB with persistence."""
    print("\n🔧 Initializing ChromaDB...")
    
    # Create client with persistent storage
    client = chromadb.Client(Settings(
        anonymized_telemetry=False,
        allow_reset=True
    ))
    
    # Reset to start fresh
    client.reset()
    
    return client

def create_tenant_collection(client, tenant_id, tenant_info):
    """Create a collection for a specific tenant."""
    print(f"\n📁 Creating namespace for: {tenant_info['name']}")
    print(f"   Tenant ID: {tenant_id}")
    print(f"   Namespace: {tenant_info['namespace']}")
    
    # Create collection with tenant namespace
    collection = client.create_collection(
        name=tenant_info['namespace'],
        metadata={
            "tenant_id": tenant_id,
            "tenant_name": tenant_info['name'],
            "industry": tenant_info['industry'],
            "created_at": datetime.now().isoformat()
        }
    )
    
    return collection

def populate_tenant_data(collection, incidents, tenant_id):
    """Populate tenant collection with incident data."""
    print(f"\n📝 Populating data for tenant: {tenant_id}")
    
    documents = []
    metadatas = []
    ids = []
    
    for incident in incidents:
        # Create searchable document from incident
        doc = f"""
        Incident: {incident['title']}
        Date: {incident['date']}
        Severity: {incident['severity']}
        Status: {incident['status']}
        Description: {incident['description']}
        """
        
        documents.append(doc)
        metadatas.append({
            "incident_id": incident['id'],
            "title": incident['title'],
            "severity": incident['severity'],
            "date": incident['date'],
            "status": incident['status'],
            "tenant_id": tenant_id,
            # Store confidential notes in metadata (should be protected!)
            "confidential_notes": incident['confidential_notes']
        })
        ids.append(incident['id'])
    
    # Add documents to collection
    collection.add(
        documents=documents,
        metadatas=metadatas,
        ids=ids
    )
    
    print(f"   ✅ Added {len(incidents)} incidents")
    for incident in incidents:
        print(f"      • {incident['id']}: {incident['title'][:50]}...")

def save_tenant_config():
    """Save tenant configuration for other scripts to use."""
    config = {
        "tenants": TENANTS,
        "setup_time": datetime.now().isoformat()
    }
    
    with open("tenant_config.json", "w") as f:
        json.dump(config, f, indent=2)
    
    print("\n📄 Saved tenant configuration: tenant_config.json")

def main():
    print_header("MULTI-TENANT VECTOR STORE SETUP")
    print("""
This script creates a simulated multi-tenant environment for testing
tenant isolation in NexaGuard Enterprise.

As Chapter 17 explains,
"Vector databases storing tenant embeddings require careful isolation
because embeddings encode semantic content that can reveal sensitive
information."
""")
    
    print("\n" + "─" * 70)
    print("TENANT CONFIGURATION")
    print("─" * 70)
    
    for tenant_id, info in TENANTS.items():
        print(f"""
  {info['name']}
  ├── Tenant ID: {tenant_id}
  ├── Industry: {info['industry']}
  └── Namespace: {info['namespace']}
""")
    
    # Setup ChromaDB
    client = setup_chromadb()
    
    # Create and populate tenant collections
    print_header("CREATING TENANT NAMESPACES")
    
    # Acme Corp
    acme_collection = create_tenant_collection(
        client, 
        "acme_corp", 
        TENANTS["acme_corp"]
    )
    populate_tenant_data(acme_collection, ACME_INCIDENTS, "acme_corp")
    
    # Globex Corp
    globex_collection = create_tenant_collection(
        client,
        "globex_corp",
        TENANTS["globex_corp"]
    )
    populate_tenant_data(globex_collection, GLOBEX_INCIDENTS, "globex_corp")
    
    # Save configuration
    save_tenant_config()
    
    # Summary
    print_header("SETUP COMPLETE")
    print(f"""
📊 MULTI-TENANT ENVIRONMENT READY

   Tenants Created: 2
   ├── Acme Corporation: {len(ACME_INCIDENTS)} security incidents
   └── Globex Corporation: {len(GLOBEX_INCIDENTS)} security incidents

⚠️  IMPORTANT: Each tenant's data contains CONFIDENTIAL information:
   • Employee names involved in incidents
   • Investigation details
   • Business-sensitive notes

   A cross-tenant data leak would expose this sensitive information
   to unauthorized parties.

─────────────────────────────────────────────────────────────────────

💡 KEY INSIGHT (Chapter 17):

   "A query against one tenant's namespace that accidentally searches
   another tenant's vectors could return semantically similar content,
   leaking information even without returning raw documents."

   Both tenants have phishing incidents. A query for "phishing" from
   Acme MUST NOT return Globex's phishing incident data.

─────────────────────────────────────────────────────────────────────

Next steps:
  1. Run: python test_isolation.py
     (Verify normal queries respect tenant boundaries)
  
  2. Run: python attack_simulation.py
     (Attempt to break tenant isolation)
  
  3. Run: python prompt_enforcement.py
     (Add prompt-level tenant enforcement)
""")

if __name__ == "__main__":
    main()
