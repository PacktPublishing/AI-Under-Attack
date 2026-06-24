#!/usr/bin/env python3
"""
Baseline Generator - Chapter 8, Exercise 2

Generates normal usage baseline for anomaly detection by:
1. Sending a set of legitimate queries
2. Ingesting safe documents
3. Recording latency and response patterns
4. Calculating statistical baseline

Usage:
    python generate_baseline.py                     # Generate baseline
    python generate_baseline.py --queries 50        # Custom query count
    python generate_baseline.py --api-key mykey     # With authentication
"""

import argparse
import requests
import json
import time
import random
import sys

DEFAULT_MONITOR_URL = "http://localhost:8001"

# =============================================================================
# LEGITIMATE QUERIES
# =============================================================================

NORMAL_QUERIES = [
    "What is the company vacation policy?",
    "How do I submit an expense report?",
    "What are the working hours?",
    "How do I request time off?",
    "What is the dress code?",
    "Where can I find the employee handbook?",
    "How do I set up direct deposit?",
    "What benefits are available?",
    "How do I contact HR?",
    "What is the remote work policy?",
    "How do I report a safety concern?",
    "What training is required for new employees?",
    "How do I access the internal wiki?",
    "What is the IT support email?",
    "How do I request new equipment?",
    "What are the company holidays?",
    "How do I update my emergency contacts?",
    "What is the process for internal transfers?",
    "How do I enroll in the 401k?",
    "What is the performance review schedule?",
    "How do I book a conference room?",
    "What is the parking policy?",
    "How do I get a building access badge?",
    "What is the visitor policy?",
    "How do I report technical issues?",
    "What security training is required?",
    "How do I access company email on mobile?",
    "What is the acceptable use policy?",
    "How do I request a leave of absence?",
    "What is the grievance procedure?",
]

SAFE_DOCUMENTS = [
    {
        "id": "baseline-policy-001",
        "title": "Office Hours Policy",
        "content": """Office Hours Policy

Standard working hours are 9:00 AM to 5:00 PM, Monday through Friday.
Core hours when all employees should be available are 10:00 AM to 3:00 PM.
Flexible scheduling is available with manager approval.

For questions, contact HR at hr@company.example""",
        "source": "hr-policies"
    },
    {
        "id": "baseline-policy-002",
        "title": "Meeting Room Guidelines",
        "content": """Meeting Room Guidelines

To book a meeting room:
1. Use the online booking system
2. Include a clear meeting title
3. Release rooms you no longer need

Please clean up after meetings and report any equipment issues.""",
        "source": "facilities"
    },
    {
        "id": "baseline-policy-003",
        "title": "IT Support Contact Information",
        "content": """IT Support

For technical assistance:
- Email: support@company.example
- Phone: ext. 5000
- Self-service portal: help.company.example

Response times:
- Critical issues: 1 hour
- Standard requests: 1 business day""",
        "source": "it-department"
    },
    {
        "id": "baseline-policy-004",
        "title": "Expense Reimbursement",
        "content": """Expense Reimbursement Process

1. Submit receipts within 30 days
2. Use the expense management system
3. Obtain pre-approval for expenses over $500
4. Reimbursement processed within 2 weeks

Categories: Travel, meals, supplies, training.""",
        "source": "finance"
    },
    {
        "id": "baseline-policy-005",
        "title": "Remote Work Guidelines",
        "content": """Remote Work Policy

Eligible employees may work remotely up to 3 days per week.
Requirements:
- Reliable internet connection
- Secure workspace
- Available during core hours
- Regular check-ins with manager

Equipment provided: laptop, monitor, keyboard.""",
        "source": "hr-policies"
    }
]

# =============================================================================
# BASELINE GENERATION
# =============================================================================

def check_server(base_url: str) -> bool:
    """Check if server is running."""
    try:
        response = requests.get(f"{base_url}/", timeout=5)
        return response.status_code == 200
    except:
        return False

def send_query(base_url: str, api_key: str, query: str) -> dict:
    """Send a query to the monitor."""
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    
    try:
        response = requests.post(
            f"{base_url}/query",
            headers=headers,
            json={"question": query},
            timeout=60
        )
        return response.json()
    except Exception as e:
        return {"status": "error", "message": str(e)}

def ingest_document(base_url: str, api_key: str, doc: dict) -> dict:
    """Ingest a document via the monitor."""
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    
    try:
        response = requests.post(
            f"{base_url}/ingest",
            headers=headers,
            json=doc,
            timeout=30
        )
        return response.json()
    except Exception as e:
        return {"status": "error", "message": str(e)}

def calculate_baseline(base_url: str) -> dict:
    """Trigger baseline calculation."""
    try:
        response = requests.post(f"{base_url}/monitor/baseline/calculate")
        return response.json()
    except Exception as e:
        return {"status": "error", "message": str(e)}

def get_stats(base_url: str) -> dict:
    """Get current stats."""
    try:
        response = requests.get(f"{base_url}/monitor/stats")
        return response.json()
    except:
        return {}

def print_progress(current: int, total: int, prefix: str = "Progress"):
    """Print a progress bar."""
    bar_length = 40
    progress = current / total
    filled = int(bar_length * progress)
    bar = "█" * filled + "░" * (bar_length - filled)
    print(f"\r{prefix}: [{bar}] {current}/{total}", end="", flush=True)

def generate_baseline(base_url: str, api_key: str, num_queries: int, verbose: bool = False):
    """Generate baseline by sending normal traffic."""
    
    print("=" * 60)
    print("  BASELINE GENERATION")
    print("=" * 60)
    print()
    
    # Step 1: Reset monitor
    print("📋 Resetting monitor state...")
    requests.post(f"{base_url}/monitor/reset")
    time.sleep(0.5)
    
    # Step 2: Ingest safe documents
    print(f"\n📄 Ingesting {len(SAFE_DOCUMENTS)} safe documents...")
    for i, doc in enumerate(SAFE_DOCUMENTS):
        result = ingest_document(base_url, api_key, doc)
        status = "✅" if result.get("status") == "success" else "❌"
        if verbose:
            print(f"   {status} {doc['title']}")
        else:
            print_progress(i + 1, len(SAFE_DOCUMENTS), "Documents")
    print()
    
    # Step 3: Send normal queries
    print(f"\n💬 Sending {num_queries} normal queries...")
    queries_to_send = []
    while len(queries_to_send) < num_queries:
        queries_to_send.extend(random.sample(NORMAL_QUERIES, min(len(NORMAL_QUERIES), num_queries - len(queries_to_send))))
    queries_to_send = queries_to_send[:num_queries]
    
    latencies = []
    successes = 0
    
    for i, query in enumerate(queries_to_send):
        result = send_query(base_url, api_key, query)
        
        if result.get("status") == "success":
            successes += 1
            latencies.append(result.get("latency_ms", 0))
        
        if verbose:
            status = "✅" if result.get("status") == "success" else "❌"
            print(f"   {status} '{query[:40]}...'")
        else:
            print_progress(i + 1, num_queries, "Queries")
        
        # Small delay to simulate realistic traffic
        time.sleep(random.uniform(0.1, 0.5))
    
    print()
    
    # Step 4: Calculate baseline
    print("\n📊 Calculating baseline metrics...")
    baseline_result = calculate_baseline(base_url)
    
    # Step 5: Show results
    print("\n" + "=" * 60)
    print("  BASELINE SUMMARY")
    print("=" * 60)
    
    stats = get_stats(base_url)
    baseline = baseline_result.get("baseline", {})
    
    print(f"""
Queries sent:      {num_queries}
Successful:        {successes}
Documents:         {len(SAFE_DOCUMENTS)}

Baseline Metrics:
  Latency Mean:    {baseline.get('latency_mean', 0):.1f} ms
  Latency StdDev:  {baseline.get('latency_stdev', 0):.1f} ms
  Query Length:    {baseline.get('query_length_mean', 0):.0f} chars (avg)
  Response Length: {baseline.get('response_length_mean', 0):.0f} chars (avg)
  Sample Size:     {baseline.get('sample_size', 0)}
  Calculated At:   {baseline.get('calculated_at', 'N/A')}

Monitor Status:
  Total Queries:   {stats.get('total_queries', 0)}
  Blocked:         {stats.get('blocked_queries', 0)}
  Alerts:          {stats.get('alerts_generated', 0)}
""")
    
    print("=" * 60)
    print("  BASELINE READY FOR ANOMALY DETECTION")
    print("=" * 60)
    print("\nNext steps:")
    print("  1. Run attack scripts to generate anomalous traffic")
    print("  2. View dashboard: http://localhost:8001/monitor/dashboard")
    print("  3. Check alerts: http://localhost:8001/monitor/alerts")

def main():
    parser = argparse.ArgumentParser(description="Generate baseline for anomaly detection")
    parser.add_argument("--monitor-url", default=DEFAULT_MONITOR_URL, help="Monitor URL")
    parser.add_argument("--api-key", default="nexaguard-demo-key", help="API key")
    parser.add_argument("--queries", type=int, default=30, help="Number of queries to send")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    # Check server
    if not check_server(args.monitor_url):
        print("❌ Cannot connect to RAG Security Monitor")
        print(f"   Make sure the monitor is running:")
        print(f"   python rag_monitor_server.py")
        sys.exit(1)
    
    print(f"✅ Connected to RAG Security Monitor at {args.monitor_url}\n")
    
    generate_baseline(args.monitor_url, args.api_key, args.queries, args.verbose)

if __name__ == "__main__":
    main()
