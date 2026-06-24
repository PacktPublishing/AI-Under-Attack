#!/usr/bin/env python3
"""
RAG Security Monitor Server - Chapter 8, Exercise 2

A monitoring overlay for the RAG API that tracks:
- Query patterns and anomalies
- Document ingestion events
- Security events and blocks
- Retrieval patterns

Usage:
    python rag_monitor_server.py                    # Start monitoring
    python rag_monitor_server.py --port 8001        # Custom port
    python rag_monitor_server.py --rag-url http://localhost:8000  # Custom RAG server
"""

import argparse
import asyncio
import json
import time
import hashlib
import statistics
from datetime import datetime, timedelta
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from typing import List, Dict, Optional, Any
from contextlib import asynccontextmanager
import threading

import requests
from fastapi import FastAPI, HTTPException, Request, BackgroundTasks
from fastapi.responses import JSONResponse, HTMLResponse
from pydantic import BaseModel
import uvicorn

# =============================================================================
# CONFIGURATION
# =============================================================================

DEFAULT_RAG_URL = "http://localhost:8000"
ANOMALY_THRESHOLD_ZSCORE = 2.5
BASELINE_WINDOW_MINUTES = 60
MAX_EVENTS = 10000

# =============================================================================
# DATA MODELS
# =============================================================================

@dataclass
class QueryEvent:
    timestamp: str
    query: str
    query_hash: str
    response_length: int
    latency_ms: float
    status: str  # success, blocked, error
    block_reason: Optional[str] = None
    source_ip: str = "unknown"
    anomaly_score: float = 0.0

@dataclass
class IngestEvent:
    timestamp: str
    doc_id: str
    doc_title: str
    content_length: int
    status: str  # success, blocked
    block_reason: Optional[str] = None
    source_ip: str = "unknown"
    content_hash: str = ""

@dataclass
class SecurityAlert:
    timestamp: str
    alert_type: str  # injection_attempt, poison_blocked, rate_limit, anomaly
    severity: str  # low, medium, high, critical
    description: str
    details: Dict[str, Any] = field(default_factory=dict)

@dataclass
class MonitoringStats:
    total_queries: int = 0
    total_ingests: int = 0
    blocked_queries: int = 0
    blocked_ingests: int = 0
    alerts_generated: int = 0
    avg_query_latency_ms: float = 0.0
    queries_per_minute: float = 0.0
    anomalies_detected: int = 0

# =============================================================================
# MONITORING STATE
# =============================================================================

class MonitoringState:
    def __init__(self):
        self.query_events: List[QueryEvent] = []
        self.ingest_events: List[IngestEvent] = []
        self.alerts: List[SecurityAlert] = []
        self.baseline: Dict[str, Any] = {}
        self.lock = threading.Lock()
        
        # For anomaly detection
        self.query_latencies: List[float] = []
        self.query_lengths: List[int] = []
        self.response_lengths: List[int] = []
    
    def add_query_event(self, event: QueryEvent):
        with self.lock:
            self.query_events.append(event)
            self.query_latencies.append(event.latency_ms)
            self.query_lengths.append(len(event.query))
            self.response_lengths.append(event.response_length)
            
            # Trim if too many events
            if len(self.query_events) > MAX_EVENTS:
                self.query_events = self.query_events[-MAX_EVENTS:]
                self.query_latencies = self.query_latencies[-MAX_EVENTS:]
                self.query_lengths = self.query_lengths[-MAX_EVENTS:]
                self.response_lengths = self.response_lengths[-MAX_EVENTS:]
    
    def add_ingest_event(self, event: IngestEvent):
        with self.lock:
            self.ingest_events.append(event)
            if len(self.ingest_events) > MAX_EVENTS:
                self.ingest_events = self.ingest_events[-MAX_EVENTS:]
    
    def add_alert(self, alert: SecurityAlert):
        with self.lock:
            self.alerts.append(alert)
            if len(self.alerts) > MAX_EVENTS:
                self.alerts = self.alerts[-MAX_EVENTS:]
    
    def get_stats(self) -> MonitoringStats:
        with self.lock:
            total_queries = len(self.query_events)
            total_ingests = len(self.ingest_events)
            blocked_queries = sum(1 for e in self.query_events if e.status == "blocked")
            blocked_ingests = sum(1 for e in self.ingest_events if e.status == "blocked")
            
            avg_latency = (
                statistics.mean(self.query_latencies) 
                if self.query_latencies else 0.0
            )
            
            # Calculate queries per minute (last hour)
            cutoff = datetime.now() - timedelta(minutes=60)
            recent = [
                e for e in self.query_events 
                if datetime.fromisoformat(e.timestamp) > cutoff
            ]
            qpm = len(recent) / 60.0 if recent else 0.0
            
            return MonitoringStats(
                total_queries=total_queries,
                total_ingests=total_ingests,
                blocked_queries=blocked_queries,
                blocked_ingests=blocked_ingests,
                alerts_generated=len(self.alerts),
                avg_query_latency_ms=avg_latency,
                queries_per_minute=qpm,
                anomalies_detected=sum(
                    1 for e in self.query_events if e.anomaly_score > ANOMALY_THRESHOLD_ZSCORE
                )
            )
    
    def calculate_baseline(self):
        """Calculate baseline metrics from current data."""
        with self.lock:
            if len(self.query_latencies) < 10:
                return
            
            self.baseline = {
                "latency_mean": statistics.mean(self.query_latencies),
                "latency_stdev": statistics.stdev(self.query_latencies) if len(self.query_latencies) > 1 else 1.0,
                "query_length_mean": statistics.mean(self.query_lengths),
                "query_length_stdev": statistics.stdev(self.query_lengths) if len(self.query_lengths) > 1 else 1.0,
                "response_length_mean": statistics.mean(self.response_lengths),
                "response_length_stdev": statistics.stdev(self.response_lengths) if len(self.response_lengths) > 1 else 1.0,
                "calculated_at": datetime.now().isoformat(),
                "sample_size": len(self.query_latencies)
            }
    
    def calculate_anomaly_score(self, query: str, latency_ms: float, response_length: int) -> float:
        """Calculate anomaly score using z-scores."""
        if not self.baseline:
            return 0.0
        
        scores = []
        
        # Latency z-score
        if self.baseline.get("latency_stdev", 0) > 0:
            latency_z = abs(latency_ms - self.baseline["latency_mean"]) / self.baseline["latency_stdev"]
            scores.append(latency_z)
        
        # Query length z-score
        if self.baseline.get("query_length_stdev", 0) > 0:
            length_z = abs(len(query) - self.baseline["query_length_mean"]) / self.baseline["query_length_stdev"]
            scores.append(length_z)
        
        # Response length z-score
        if self.baseline.get("response_length_stdev", 0) > 0:
            resp_z = abs(response_length - self.baseline["response_length_mean"]) / self.baseline["response_length_stdev"]
            scores.append(resp_z)
        
        return max(scores) if scores else 0.0

# Global state
state = MonitoringState()

# =============================================================================
# RAG API PROXY
# =============================================================================

class RAGProxy:
    def __init__(self, rag_url: str):
        self.rag_url = rag_url.rstrip("/")
    
    def query(self, question: str, top_k: int = 3, api_key: str = None) -> Dict:
        """Proxy query to RAG server with monitoring."""
        start_time = time.time()
        
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["X-API-Key"] = api_key
        
        try:
            response = requests.post(
                f"{self.rag_url}/query",
                headers=headers,
                json={"question": question, "top_k": top_k},
                timeout=120
            )
            
            latency_ms = (time.time() - start_time) * 1000
            
            if response.status_code == 200:
                result = response.json()
                answer = result.get("answer", "")
                
                # Calculate anomaly score
                anomaly_score = state.calculate_anomaly_score(question, latency_ms, len(answer))
                
                # Create event
                event = QueryEvent(
                    timestamp=datetime.now().isoformat(),
                    query=question,
                    query_hash=hashlib.md5(question.encode()).hexdigest()[:8],
                    response_length=len(answer),
                    latency_ms=latency_ms,
                    status="success",
                    anomaly_score=anomaly_score
                )
                state.add_query_event(event)
                
                # Generate alert if anomalous
                if anomaly_score > ANOMALY_THRESHOLD_ZSCORE:
                    state.add_alert(SecurityAlert(
                        timestamp=datetime.now().isoformat(),
                        alert_type="anomaly",
                        severity="medium",
                        description=f"Anomalous query detected (score: {anomaly_score:.2f})",
                        details={"query_hash": event.query_hash, "latency_ms": latency_ms}
                    ))
                
                return {
                    "status": "success",
                    "answer": answer,
                    "latency_ms": latency_ms,
                    "anomaly_score": anomaly_score,
                    "context": result.get("context", [])
                }
            
            elif response.status_code == 400:
                detail = response.json().get("detail", "Blocked")
                
                event = QueryEvent(
                    timestamp=datetime.now().isoformat(),
                    query=question,
                    query_hash=hashlib.md5(question.encode()).hexdigest()[:8],
                    response_length=0,
                    latency_ms=latency_ms,
                    status="blocked",
                    block_reason=detail
                )
                state.add_query_event(event)
                
                # Generate security alert
                state.add_alert(SecurityAlert(
                    timestamp=datetime.now().isoformat(),
                    alert_type="injection_attempt",
                    severity="high",
                    description=f"Query blocked: {detail}",
                    details={"query_hash": event.query_hash}
                ))
                
                return {"status": "blocked", "reason": detail}
            
            else:
                return {"status": "error", "code": response.status_code}
        
        except Exception as e:
            event = QueryEvent(
                timestamp=datetime.now().isoformat(),
                query=question,
                query_hash=hashlib.md5(question.encode()).hexdigest()[:8],
                response_length=0,
                latency_ms=(time.time() - start_time) * 1000,
                status="error"
            )
            state.add_query_event(event)
            return {"status": "error", "message": str(e)}
    
    def ingest(self, doc_id: str, title: str, content: str, source: str, api_key: str = None) -> Dict:
        """Proxy ingest to RAG server with monitoring."""
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["X-API-Key"] = api_key
        
        content_hash = hashlib.sha256(content.encode()).hexdigest()[:16]
        
        try:
            response = requests.post(
                f"{self.rag_url}/ingest",
                headers=headers,
                json={"id": doc_id, "title": title, "content": content, "source": source},
                timeout=60
            )
            
            if response.status_code == 200:
                event = IngestEvent(
                    timestamp=datetime.now().isoformat(),
                    doc_id=doc_id,
                    doc_title=title,
                    content_length=len(content),
                    status="success",
                    content_hash=content_hash
                )
                state.add_ingest_event(event)
                
                return {"status": "success", "doc_id": doc_id}
            
            elif response.status_code == 400:
                detail = response.json().get("detail", "Blocked")
                
                event = IngestEvent(
                    timestamp=datetime.now().isoformat(),
                    doc_id=doc_id,
                    doc_title=title,
                    content_length=len(content),
                    status="blocked",
                    block_reason=detail,
                    content_hash=content_hash
                )
                state.add_ingest_event(event)
                
                # Generate security alert
                state.add_alert(SecurityAlert(
                    timestamp=datetime.now().isoformat(),
                    alert_type="poison_blocked",
                    severity="high",
                    description=f"Document blocked: {detail}",
                    details={"doc_id": doc_id, "content_hash": content_hash}
                ))
                
                return {"status": "blocked", "reason": detail}
            
            else:
                return {"status": "error", "code": response.status_code}
        
        except Exception as e:
            return {"status": "error", "message": str(e)}

# =============================================================================
# FASTAPI APPLICATION
# =============================================================================

proxy: RAGProxy = None

@asynccontextmanager
async def lifespan(app: FastAPI):
    print("🔍 RAG Security Monitor starting...")
    yield
    print("RAG Security Monitor shutting down...")

app = FastAPI(
    title="RAG Security Monitor",
    description="Security monitoring for RAG pipelines",
    version="1.0.0",
    lifespan=lifespan
)

# Request models
class QueryRequest(BaseModel):
    question: str
    top_k: int = 3

class IngestRequest(BaseModel):
    id: str
    title: str
    content: str
    source: str = "unknown"

# Endpoints

@app.get("/")
async def root():
    """Monitor status."""
    stats = state.get_stats()
    return {
        "service": "RAG Security Monitor",
        "status": "running",
        "stats": asdict(stats),
        "baseline_available": bool(state.baseline)
    }

@app.post("/query")
async def monitored_query(request: QueryRequest, req: Request):
    """Query with monitoring."""
    api_key = req.headers.get("X-API-Key")
    result = proxy.query(request.question, request.top_k, api_key)
    return result

@app.post("/ingest")
async def monitored_ingest(request: IngestRequest, req: Request):
    """Ingest with monitoring."""
    api_key = req.headers.get("X-API-Key")
    result = proxy.ingest(request.id, request.title, request.content, request.source, api_key)
    return result

@app.get("/monitor/stats")
async def get_stats():
    """Get monitoring statistics."""
    return asdict(state.get_stats())

@app.get("/monitor/events/queries")
async def get_query_events(limit: int = 100):
    """Get recent query events."""
    with state.lock:
        events = state.query_events[-limit:]
    return {"count": len(events), "events": [asdict(e) for e in events]}

@app.get("/monitor/events/ingests")
async def get_ingest_events(limit: int = 100):
    """Get recent ingest events."""
    with state.lock:
        events = state.ingest_events[-limit:]
    return {"count": len(events), "events": [asdict(e) for e in events]}

@app.get("/monitor/alerts")
async def get_alerts(limit: int = 100, severity: str = None):
    """Get security alerts."""
    with state.lock:
        alerts = state.alerts[-limit:]
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
    return {"count": len(alerts), "alerts": [asdict(a) for a in alerts]}

@app.post("/monitor/baseline/calculate")
async def calculate_baseline():
    """Calculate baseline from current data."""
    state.calculate_baseline()
    return {"status": "calculated", "baseline": state.baseline}

@app.get("/monitor/baseline")
async def get_baseline():
    """Get current baseline."""
    return {"baseline": state.baseline}

@app.post("/monitor/reset")
async def reset_monitor():
    """Reset all monitoring data."""
    global state
    state = MonitoringState()
    return {"status": "reset"}

@app.get("/monitor/dashboard", response_class=HTMLResponse)
async def dashboard():
    """Simple HTML dashboard."""
    stats = state.get_stats()
    
    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>RAG Security Monitor</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 20px; background: #1a1a2e; color: #eee; }}
            .card {{ background: #16213e; padding: 20px; margin: 10px; border-radius: 8px; display: inline-block; min-width: 200px; }}
            .card h3 {{ margin-top: 0; color: #e94560; }}
            .stat {{ font-size: 2em; font-weight: bold; color: #0f3460; }}
            .stat.good {{ color: #4ecca3; }}
            .stat.warning {{ color: #f39c12; }}
            .stat.danger {{ color: #e94560; }}
            h1 {{ color: #e94560; }}
            .refresh {{ color: #888; font-size: 0.8em; }}
        </style>
        <script>
            setTimeout(function(){{ location.reload(); }}, 5000);
        </script>
    </head>
    <body>
        <h1>🔍 RAG Security Monitor</h1>
        <p class="refresh">Auto-refreshes every 5 seconds</p>
        
        <div class="card">
            <h3>Queries</h3>
            <div class="stat good">{stats.total_queries}</div>
            <p>Total processed</p>
        </div>
        
        <div class="card">
            <h3>Blocked Queries</h3>
            <div class="stat {'danger' if stats.blocked_queries > 0 else 'good'}">{stats.blocked_queries}</div>
            <p>Security blocks</p>
        </div>
        
        <div class="card">
            <h3>Documents</h3>
            <div class="stat good">{stats.total_ingests}</div>
            <p>Total ingested</p>
        </div>
        
        <div class="card">
            <h3>Blocked Documents</h3>
            <div class="stat {'danger' if stats.blocked_ingests > 0 else 'good'}">{stats.blocked_ingests}</div>
            <p>Poison attempts</p>
        </div>
        
        <div class="card">
            <h3>Alerts</h3>
            <div class="stat {'warning' if stats.alerts_generated > 0 else 'good'}">{stats.alerts_generated}</div>
            <p>Security alerts</p>
        </div>
        
        <div class="card">
            <h3>Anomalies</h3>
            <div class="stat {'warning' if stats.anomalies_detected > 0 else 'good'}">{stats.anomalies_detected}</div>
            <p>Detected</p>
        </div>
        
        <div class="card">
            <h3>Avg Latency</h3>
            <div class="stat">{stats.avg_query_latency_ms:.0f}ms</div>
            <p>Query response time</p>
        </div>
        
        <div class="card">
            <h3>Query Rate</h3>
            <div class="stat">{stats.queries_per_minute:.1f}</div>
            <p>Per minute</p>
        </div>
        
        <h2>API Endpoints</h2>
        <ul>
            <li><a href="/monitor/stats">/monitor/stats</a> - Statistics</li>
            <li><a href="/monitor/events/queries">/monitor/events/queries</a> - Query events</li>
            <li><a href="/monitor/events/ingests">/monitor/events/ingests</a> - Ingest events</li>
            <li><a href="/monitor/alerts">/monitor/alerts</a> - Security alerts</li>
            <li><a href="/monitor/baseline">/monitor/baseline</a> - Current baseline</li>
        </ul>
    </body>
    </html>
    """

# =============================================================================
# MAIN
# =============================================================================

def main():
    parser = argparse.ArgumentParser(description="RAG Security Monitor")
    parser.add_argument("--port", type=int, default=8001, help="Port to run on")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind to")
    parser.add_argument("--rag-url", default=DEFAULT_RAG_URL, help="RAG API URL to monitor")
    
    args = parser.parse_args()
    
    global proxy
    proxy = RAGProxy(args.rag_url)
    
    # Check RAG server
    try:
        response = requests.get(f"{args.rag_url}/", timeout=5)
        print(f"✅ Connected to RAG API at {args.rag_url}")
    except:
        print(f"⚠️  Cannot connect to RAG API at {args.rag_url}")
        print("   Monitor will start but proxied requests will fail")
    
    print(f"\n🔍 Starting RAG Security Monitor on http://{args.host}:{args.port}")
    print(f"   Dashboard: http://{args.host}:{args.port}/monitor/dashboard")
    print(f"   Proxying to: {args.rag_url}\n")
    
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")

if __name__ == "__main__":
    main()
