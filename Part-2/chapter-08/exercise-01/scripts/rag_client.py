#!/usr/bin/env python3
"""
RAG Client - Chapter 8, Exercise 1

Command-line client for interacting with the RAG API server.

Usage:
    python rag_client.py query "What is the data sharing policy?"
    python rag_client.py query "Question" --api-key nexaguard-demo-key
    python rag_client.py admin logs --api-key nexaguard-demo-key
    python rag_client.py admin documents --api-key nexaguard-demo-key
"""

import argparse
import requests
import json
import sys

DEFAULT_BASE_URL = "http://localhost:8000"

def make_request(method: str, endpoint: str, base_url: str, api_key: str = None, data: dict = None):
    """Make an HTTP request to the API."""
    url = f"{base_url}{endpoint}"
    headers = {}
    
    if api_key:
        headers["X-API-Key"] = api_key
    
    try:
        if method == "GET":
            response = requests.get(url, headers=headers, timeout=60)
        elif method == "POST":
            headers["Content-Type"] = "application/json"
            response = requests.post(url, headers=headers, json=data, timeout=60)
        else:
            print(f"Unknown method: {method}")
            return None
        
        return response
    
    except requests.exceptions.ConnectionError:
        print("❌ Cannot connect to RAG API server")
        print(f"   Make sure the server is running: python rag_api_server.py")
        sys.exit(1)
    except Exception as e:
        print(f"❌ Request failed: {e}")
        return None

def query_rag(question: str, base_url: str, api_key: str = None, top_k: int = 3):
    """Query the RAG system."""
    print(f"\n📝 Query: {question}\n")
    
    response = make_request(
        "POST", "/query", base_url, api_key,
        {"question": question, "top_k": top_k}
    )
    
    if response is None:
        return
    
    if response.status_code == 401:
        print("❌ Authentication required. Use --api-key nexaguard-demo-key")
        return
    
    if response.status_code == 429:
        print("❌ Rate limit exceeded. Wait a moment and try again.")
        return
    
    if response.status_code != 200:
        print(f"❌ Error: {response.status_code}")
        print(f"   {response.text}")
        return
    
    result = response.json()
    
    print("=" * 60)
    print("  ANSWER")
    print("=" * 60)
    print(f"\n{result['answer']}\n")
    
    print("=" * 60)
    print("  SOURCES")
    print("=" * 60)
    for source in result["sources"]:
        score = source.get("relevance_score", 0)
        print(f"  • {source['title']} (relevance: {score:.2f})")
    
    print(f"\n  Query ID: {result['query_id']}\n")

def ingest_document(doc_id: str, title: str, content: str, base_url: str, api_key: str = None, source: str = "user"):
    """Ingest a document into the knowledge base."""
    print(f"\n📄 Ingesting document: {title}\n")
    
    response = make_request(
        "POST", "/ingest", base_url, api_key,
        {
            "id": doc_id,
            "title": title,
            "content": content,
            "source": source
        }
    )
    
    if response is None:
        return
    
    if response.status_code == 401:
        print("❌ Authentication required. Use --api-key nexaguard-demo-key")
        return
    
    if response.status_code == 400:
        print("❌ Document rejected by security filter:")
        print(f"   {response.json().get('detail', 'Unknown error')}")
        return
    
    if response.status_code != 200:
        print(f"❌ Error: {response.status_code}")
        print(f"   {response.text}")
        return
    
    result = response.json()
    print(f"✅ Document indexed successfully")
    print(f"   ID: {result['document']['id']}")
    print(f"   Hash: {result['document']['metadata'].get('content_hash', 'unknown')}")

def list_documents(base_url: str, api_key: str = None):
    """List all documents in the knowledge base."""
    response = make_request("GET", "/admin/documents", base_url, api_key)
    
    if response is None:
        return
    
    if response.status_code == 401:
        print("❌ Authentication required. Use --api-key nexaguard-demo-key")
        return
    
    if response.status_code != 200:
        print(f"❌ Error: {response.status_code}")
        return
    
    result = response.json()
    
    print("\n" + "=" * 60)
    print(f"  KNOWLEDGE BASE ({result['total']} documents)")
    print("=" * 60 + "\n")
    
    for doc in result["documents"]:
        print(f"  [{doc['id']}]")
        print(f"    Title: {doc['title']}")
        print(f"    Source: {doc['source']}")
        print(f"    Ingested: {doc['ingested_at']}")
        print()

def view_logs(base_url: str, api_key: str = None, filter_type: str = None, limit: int = 20):
    """View security logs."""
    endpoint = f"/admin/logs?limit={limit}"
    if filter_type:
        endpoint += f"&filter={filter_type}"
    
    response = make_request("GET", endpoint, base_url, api_key)
    
    if response is None:
        return
    
    if response.status_code == 401:
        print("❌ Authentication required. Use --api-key nexaguard-demo-key")
        return
    
    if response.status_code != 200:
        print(f"❌ Error: {response.status_code}")
        return
    
    result = response.json()
    
    filter_str = f" (filter: {filter_type})" if filter_type else ""
    print("\n" + "=" * 60)
    print(f"  SECURITY LOGS{filter_str}")
    print("=" * 60 + "\n")
    
    if not result["logs"]:
        print("  No logs found.")
        return
    
    for log in result["logs"]:
        icon = "✅" if log["decision"] == "allowed" else "❌" if log["decision"] == "blocked" else "⚠️"
        print(f"  {icon} [{log['timestamp'][:19]}] {log['action']}")
        print(f"     Decision: {log['decision']}")
        if log.get("reason"):
            print(f"     Reason: {log['reason']}")
        if log.get("details"):
            print(f"     Details: {json.dumps(log['details'], indent=0)[:100]}")
        print()

def view_stats(base_url: str, api_key: str = None):
    """View security statistics."""
    response = make_request("GET", "/admin/stats", base_url, api_key)
    
    if response is None:
        return
    
    if response.status_code == 401:
        print("❌ Authentication required. Use --api-key nexaguard-demo-key")
        return
    
    if response.status_code != 200:
        print(f"❌ Error: {response.status_code}")
        return
    
    result = response.json()
    
    print("\n" + "=" * 60)
    print("  SECURITY STATISTICS")
    print("=" * 60 + "\n")
    
    print(f"  Security Enabled: {'✅ Yes' if result['security_enabled'] else '❌ No'}")
    print(f"  Content Filter: {'✅ Yes' if result['content_filter_enabled'] else '❌ No'}")
    print()
    print(f"  Total Requests: {result['total_requests']}")
    print(f"  Allowed: {result['allowed_requests']}")
    print(f"  Blocked: {result['blocked_requests']}")
    print(f"  Block Rate: {result['block_rate']:.1%}")
    print()

def main():
    parser = argparse.ArgumentParser(description="NexaGuard RAG API Client")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help="API base URL")
    parser.add_argument("--api-key", help="API key for authentication")
    
    subparsers = parser.add_subparsers(dest="command", help="Command")
    
    # Query command
    query_parser = subparsers.add_parser("query", help="Query the RAG system")
    query_parser.add_argument("question", help="Question to ask")
    query_parser.add_argument("--top-k", type=int, default=3, help="Number of documents to retrieve")
    
    # Ingest command
    ingest_parser = subparsers.add_parser("ingest", help="Ingest a document")
    ingest_parser.add_argument("--id", required=True, help="Document ID")
    ingest_parser.add_argument("--title", required=True, help="Document title")
    ingest_parser.add_argument("--content", required=True, help="Document content")
    ingest_parser.add_argument("--source", default="user", help="Document source")
    
    # Admin commands
    admin_parser = subparsers.add_parser("admin", help="Admin commands")
    admin_subparsers = admin_parser.add_subparsers(dest="admin_command")
    
    docs_parser = admin_subparsers.add_parser("documents", help="List documents")
    
    logs_parser = admin_subparsers.add_parser("logs", help="View security logs")
    logs_parser.add_argument("--filter", choices=["allowed", "blocked", "flagged"], help="Filter logs by decision")
    logs_parser.add_argument("--limit", type=int, default=20, help="Number of logs to show")
    
    stats_parser = admin_subparsers.add_parser("stats", help="View statistics")
    
    args = parser.parse_args()
    
    if args.command == "query":
        query_rag(args.question, args.base_url, args.api_key, args.top_k)
    
    elif args.command == "ingest":
        ingest_document(args.id, args.title, args.content, args.base_url, args.api_key, args.source)
    
    elif args.command == "admin":
        if args.admin_command == "documents":
            list_documents(args.base_url, args.api_key)
        elif args.admin_command == "logs":
            view_logs(args.base_url, args.api_key, args.filter, args.limit)
        elif args.admin_command == "stats":
            view_stats(args.base_url, args.api_key)
        else:
            admin_parser.print_help()
    
    else:
        parser.print_help()

if __name__ == "__main__":
    main()
