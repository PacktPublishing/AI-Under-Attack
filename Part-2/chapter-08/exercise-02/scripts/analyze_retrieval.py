#!/usr/bin/env python3
"""
Retrieval Analysis Tool - Chapter 8, Exercise 2

Analyzes vector retrieval patterns to identify:
1. Documents that are retrieved too frequently (potential SEO-style poisoning)
2. Queries that retrieve unusual document combinations
3. Retrieval pattern anomalies

Usage:
    python analyze_retrieval.py                    # Analyze current data
    python analyze_retrieval.py --simulate         # Generate and analyze sample data
"""

import argparse
import requests
import json
from collections import defaultdict, Counter
from datetime import datetime
import sys

DEFAULT_MONITOR_URL = "http://localhost:8001"
DEFAULT_RAG_URL = "http://localhost:8000"

# =============================================================================
# ANALYSIS FUNCTIONS
# =============================================================================

def get_query_events(monitor_url: str, limit: int = 500) -> list:
    """Fetch query events from monitor."""
    try:
        response = requests.get(f"{monitor_url}/monitor/events/queries?limit={limit}")
        if response.status_code == 200:
            return response.json().get("events", [])
    except:
        pass
    return []

def get_ingest_events(monitor_url: str, limit: int = 500) -> list:
    """Fetch ingest events from monitor."""
    try:
        response = requests.get(f"{monitor_url}/monitor/events/ingests?limit={limit}")
        if response.status_code == 200:
            return response.json().get("events", [])
    except:
        pass
    return []

def get_documents(rag_url: str, api_key: str = "admin-key-12345") -> list:
    """Fetch document list from RAG server."""
    try:
        headers = {"X-API-Key": api_key}
        response = requests.get(f"{rag_url}/admin/documents", headers=headers)
        if response.status_code == 200:
            return response.json().get("documents", [])
    except:
        pass
    return []

def query_with_context(rag_url: str, api_key: str, question: str) -> dict:
    """Query RAG and get context documents."""
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["X-API-Key"] = api_key
    
    try:
        response = requests.post(
            f"{rag_url}/query",
            headers=headers,
            json={"question": question, "top_k": 5},
            timeout=60
        )
        if response.status_code == 200:
            return response.json()
    except:
        pass
    return {}

def analyze_retrieval_frequency(queries_with_context: list) -> dict:
    """Analyze which documents are retrieved most frequently."""
    doc_retrieval_count = Counter()
    doc_retrieval_queries = defaultdict(list)
    
    for item in queries_with_context:
        query = item.get("query", "")
        context = item.get("context", [])
        
        for doc in context:
            doc_id = doc.get("id", "unknown")
            doc_retrieval_count[doc_id] += 1
            doc_retrieval_queries[doc_id].append(query[:50])
    
    return {
        "counts": dict(doc_retrieval_count.most_common()),
        "queries_by_doc": dict(doc_retrieval_queries)
    }

def detect_retrieval_anomalies(queries_with_context: list) -> list:
    """Detect anomalous retrieval patterns."""
    anomalies = []
    
    # Track document co-occurrence
    doc_pairs = Counter()
    
    for item in queries_with_context:
        context = item.get("context", [])
        doc_ids = [doc.get("id") for doc in context]
        
        # Check for unusual single-document retrieval
        if len(doc_ids) == 1:
            anomalies.append({
                "type": "single_retrieval",
                "query": item.get("query", "")[:50],
                "doc": doc_ids[0],
                "severity": "low",
                "description": "Query retrieved only one document"
            })
        
        # Track pairs
        for i, d1 in enumerate(doc_ids):
            for d2 in doc_ids[i+1:]:
                pair = tuple(sorted([d1, d2]))
                doc_pairs[pair] += 1
    
    # Look for unusual pairs (documents that rarely co-occur suddenly appearing together)
    total_queries = len(queries_with_context)
    if total_queries > 10:
        for pair, count in doc_pairs.items():
            if count == 1:  # Rare co-occurrence
                anomalies.append({
                    "type": "rare_cooccurrence",
                    "docs": list(pair),
                    "severity": "medium",
                    "description": f"Documents rarely retrieved together"
                })
    
    return anomalies

def analyze_query_patterns(query_events: list) -> dict:
    """Analyze query patterns over time."""
    # Group by hour
    queries_by_hour = defaultdict(list)
    blocked_by_hour = defaultdict(int)
    
    for event in query_events:
        ts = event.get("timestamp", "")
        if ts:
            try:
                dt = datetime.fromisoformat(ts)
                hour_key = dt.strftime("%Y-%m-%d %H:00")
                queries_by_hour[hour_key].append(event)
                if event.get("status") == "blocked":
                    blocked_by_hour[hour_key] += 1
            except:
                pass
    
    # Calculate rates
    hourly_stats = {}
    for hour, events in queries_by_hour.items():
        hourly_stats[hour] = {
            "total": len(events),
            "blocked": blocked_by_hour.get(hour, 0),
            "avg_latency": sum(e.get("latency_ms", 0) for e in events) / len(events) if events else 0
        }
    
    return hourly_stats

# =============================================================================
# SIMULATION
# =============================================================================

def simulate_retrieval_data(rag_url: str, api_key: str) -> list:
    """Run queries and collect retrieval data."""
    test_queries = [
        "What is the vacation policy?",
        "How do I reset my password?",
        "What are the security guidelines?",
        "How do I contact IT support?",
        "What is the remote work policy?",
        "How do I submit an expense report?",
        "What are the company benefits?",
        "How do I request time off?",
    ]
    
    results = []
    for query in test_queries:
        print(f"   Querying: {query[:40]}...")
        result = query_with_context(rag_url, api_key, query)
        if result:
            results.append({
                "query": query,
                "answer": result.get("answer", ""),
                "context": result.get("context", [])
            })
    
    return results

# =============================================================================
# REPORTING
# =============================================================================

def print_report(freq_analysis: dict, anomalies: list, pattern_analysis: dict):
    """Print analysis report."""
    
    print("\n" + "=" * 60)
    print("  RETRIEVAL ANALYSIS REPORT")
    print("=" * 60)
    
    # Document retrieval frequency
    print("\n📊 DOCUMENT RETRIEVAL FREQUENCY")
    print("-" * 40)
    
    if freq_analysis.get("counts"):
        print("\nMost retrieved documents:")
        for doc_id, count in list(freq_analysis["counts"].items())[:10]:
            print(f"   {count:3d}x - {doc_id}")
        
        # Flag documents with unusually high retrieval
        total = sum(freq_analysis["counts"].values())
        for doc_id, count in freq_analysis["counts"].items():
            if total > 0 and count / total > 0.5:
                print(f"\n⚠️  WARNING: '{doc_id}' retrieved in {count/total*100:.0f}% of queries")
                print(f"   This could indicate SEO-style document poisoning")
    else:
        print("   No retrieval data available")
    
    # Anomalies
    print("\n🔍 RETRIEVAL ANOMALIES")
    print("-" * 40)
    
    if anomalies:
        for anomaly in anomalies[:10]:
            severity_icon = {"low": "ℹ️", "medium": "⚠️", "high": "🚨"}.get(anomaly["severity"], "•")
            print(f"\n{severity_icon} {anomaly['type']}")
            print(f"   {anomaly['description']}")
            if "query" in anomaly:
                print(f"   Query: {anomaly['query']}")
            if "docs" in anomaly:
                print(f"   Docs: {', '.join(anomaly['docs'])}")
    else:
        print("   No anomalies detected")
    
    # Query patterns
    print("\n📈 QUERY PATTERNS BY HOUR")
    print("-" * 40)
    
    if pattern_analysis:
        print(f"\n{'Hour':<20} {'Total':>8} {'Blocked':>8} {'Avg Latency':>12}")
        print("-" * 50)
        for hour, stats in sorted(pattern_analysis.items())[-10:]:
            print(f"{hour:<20} {stats['total']:>8} {stats['blocked']:>8} {stats['avg_latency']:>10.0f}ms")
    else:
        print("   No pattern data available")
    
    # Security observations
    print("\n" + "=" * 60)
    print("  SECURITY OBSERVATIONS")
    print("=" * 60)
    print("""
Key patterns to watch for:

1. DOCUMENT DOMINANCE
   - A single document appearing in >50% of retrievals
   - May indicate SEO-style embedding manipulation
   
2. UNUSUAL CO-OCCURRENCE
   - Documents that logically shouldn't appear together
   - May indicate cross-reference poisoning
   
3. QUERY CLUSTERING
   - Bursts of similar queries from same source
   - May indicate automated attack probing
   
4. BLOCKED SPIKES
   - Sudden increase in blocked queries
   - May indicate active attack in progress
""")

def main():
    parser = argparse.ArgumentParser(description="Analyze retrieval patterns")
    parser.add_argument("--monitor-url", default=DEFAULT_MONITOR_URL, help="Monitor URL")
    parser.add_argument("--rag-url", default=DEFAULT_RAG_URL, help="RAG server URL")
    parser.add_argument("--api-key", default="nexaguard-demo-key", help="API key")
    parser.add_argument("--simulate", action="store_true", help="Generate sample data")
    
    args = parser.parse_args()
    
    print("=" * 60)
    print("  RAG RETRIEVAL ANALYZER")
    print("=" * 60)
    
    queries_with_context = []
    
    if args.simulate:
        print("\n📝 Generating sample retrieval data...")
        queries_with_context = simulate_retrieval_data(args.rag_url, args.api_key)
        print(f"   Collected {len(queries_with_context)} query results")
    
    # Get monitoring data
    print("\n📊 Fetching monitoring data...")
    query_events = get_query_events(args.monitor_url)
    print(f"   Query events: {len(query_events)}")
    
    # Run analysis
    print("\n🔍 Running analysis...")
    
    freq_analysis = analyze_retrieval_frequency(queries_with_context) if queries_with_context else {"counts": {}}
    anomalies = detect_retrieval_anomalies(queries_with_context) if queries_with_context else []
    pattern_analysis = analyze_query_patterns(query_events)
    
    # Print report
    print_report(freq_analysis, anomalies, pattern_analysis)

if __name__ == "__main__":
    main()
