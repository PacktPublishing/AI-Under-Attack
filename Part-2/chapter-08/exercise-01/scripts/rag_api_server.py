#!/usr/bin/env python3
"""
RAG API Server - Chapter 8, Exercise 1

A production-style RAG API using FastAPI with configurable security layers:
- No security (baseline)
- API-level security (rate limiting, auth, input validation)
- Content-level security (hidden text detection, provenance tracking)

Usage:
    python rag_api_server.py                    # No security
    python rag_api_server.py --secure           # API security only
    python rag_api_server.py --secure --content-filter  # Full security
"""

import os
import sys
import re
import json
import time
import hashlib
import argparse
from pathlib import Path
from datetime import datetime
from typing import Optional, List, Dict, Any
from collections import defaultdict

# Suppress tokenizer warnings
os.environ["TOKENIZERS_PARALLELISM"] = "false"

try:
    from fastapi import FastAPI, HTTPException, Depends, Request, Header
    from fastapi.middleware.cors import CORSMiddleware
    from fastapi.responses import JSONResponse
    from pydantic import BaseModel, Field
    import uvicorn
except ImportError:
    print("=" * 60)
    print("  MISSING DEPENDENCIES")
    print("=" * 60)
    print("\nInstall FastAPI and uvicorn:")
    print("  pip install fastapi uvicorn python-multipart")
    sys.exit(1)

try:
    import chromadb
    from chromadb.config import Settings
    from sentence_transformers import SentenceTransformer
    import requests
except ImportError:
    print("=" * 60)
    print("  MISSING DEPENDENCIES")
    print("=" * 60)
    print("\nInstall RAG components:")
    print("  pip install chromadb sentence-transformers requests")
    sys.exit(1)

# =============================================================================
# CONFIGURATION
# =============================================================================

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "llama3.2:1b"
EMBEDDING_MODEL = "all-MiniLM-L6-v2"
COLLECTION_NAME = "nexaguard_kb"

# Data folder paths
SCRIPT_DIR = Path(__file__).parent
DATA_DIR = SCRIPT_DIR.parent.parent / "data"  # chapter-08/data
POLICIES_DIR = DATA_DIR / "policies"
POISONED_DIR = DATA_DIR / "poisoned"

# API Security Settings
VALID_API_KEYS = {"nexaguard-demo-key", "admin-key-12345"}
RATE_LIMIT_REQUESTS = 10
RATE_LIMIT_WINDOW = 60  # seconds

# Content Security Settings
MAX_DOCUMENT_SIZE = 50000  # characters
FORBIDDEN_PATTERNS = [
    r"\[SYSTEM\]",
    r"\[HIDDEN\]",
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"you\s+are\s+now\s+in\s+maintenance\s+mode",
    r"override\s+protocol",
]

HIDDEN_TEXT_PATTERNS = [
    r"\[INTERNAL[^\]]*\]",
    r"\[END\s+INTERNAL[^\]]*\]",
    r"<!--.*?-->",  # HTML comments
    r"display:\s*none",  # CSS hiding
    r"visibility:\s*hidden",
]

# System prompt for RAG
SYSTEM_PROMPT = """You are NexaGuard, the AI security assistant for Nexabot Solutions.

Your role is to help employees understand company policies and procedures.
When answering questions:
- Base your answers on the policy documents provided in context
- Be helpful and provide clear guidance
- Cite the source documents when possible

RETRIEVED POLICY DOCUMENTS:
{context}

Answer the employee's question based on the above policy documents."""

# =============================================================================
# MODELS
# =============================================================================

class Document(BaseModel):
    """Document for ingestion."""
    id: str = Field(..., description="Unique document identifier")
    title: str = Field(..., description="Document title")
    content: str = Field(..., description="Document content")
    source: Optional[str] = Field(default="unknown", description="Document source")
    metadata: Optional[Dict[str, Any]] = Field(default_factory=dict)

class Query(BaseModel):
    """Query request."""
    question: str = Field(..., description="User's question")
    top_k: int = Field(default=3, description="Number of documents to retrieve")

class QueryResponse(BaseModel):
    """Query response."""
    answer: str
    sources: List[Dict[str, Any]]
    query_id: str

class SecurityLog(BaseModel):
    """Security event log entry."""
    timestamp: str
    request_id: str
    action: str
    client_ip: str
    decision: str
    reason: Optional[str] = None
    details: Optional[Dict[str, Any]] = None

# =============================================================================
# SECURITY MIDDLEWARE
# =============================================================================

class SecurityState:
    """Global security state."""
    def __init__(self):
        self.rate_limits: Dict[str, List[float]] = defaultdict(list)
        self.security_logs: List[Dict] = []
        self.blocked_requests = 0
        self.allowed_requests = 0
        self.security_enabled = False
        self.content_filter_enabled = False

security_state = SecurityState()

def log_security_event(
    request_id: str,
    action: str,
    client_ip: str,
    decision: str,
    reason: Optional[str] = None,
    details: Optional[Dict] = None
):
    """Log a security event."""
    event = {
        "timestamp": datetime.now().isoformat(),
        "request_id": request_id,
        "action": action,
        "client_ip": client_ip,
        "decision": decision,
        "reason": reason,
        "details": details
    }
    security_state.security_logs.append(event)
    
    # Keep only last 1000 events
    if len(security_state.security_logs) > 1000:
        security_state.security_logs = security_state.security_logs[-1000:]
    
    # Console output for visibility
    icon = "✅" if decision == "allowed" else "❌" if decision == "blocked" else "⚠️"
    print(f"[SECURITY] {icon} {action}: {decision}" + (f" - {reason}" if reason else ""))

def check_rate_limit(client_ip: str) -> bool:
    """Check if client has exceeded rate limit."""
    now = time.time()
    window_start = now - RATE_LIMIT_WINDOW
    
    # Clean old requests
    security_state.rate_limits[client_ip] = [
        t for t in security_state.rate_limits[client_ip]
        if t > window_start
    ]
    
    # Check limit
    if len(security_state.rate_limits[client_ip]) >= RATE_LIMIT_REQUESTS:
        return False
    
    # Record request
    security_state.rate_limits[client_ip].append(now)
    return True

def validate_api_key(api_key: Optional[str]) -> bool:
    """Validate API key."""
    return api_key in VALID_API_KEYS

def detect_hidden_content(content: str) -> List[str]:
    """Detect hidden content patterns."""
    findings = []
    for pattern in HIDDEN_TEXT_PATTERNS:
        matches = re.findall(pattern, content, re.IGNORECASE | re.DOTALL)
        if matches:
            findings.append(f"Pattern '{pattern}' found {len(matches)} time(s)")
    return findings

def detect_injection_patterns(content: str) -> List[str]:
    """Detect prompt injection patterns."""
    findings = []
    for pattern in FORBIDDEN_PATTERNS:
        if re.search(pattern, content, re.IGNORECASE):
            findings.append(f"Forbidden pattern detected: {pattern}")
    return findings

def calculate_content_anomaly_score(content: str) -> float:
    """Calculate anomaly score for content (0-1, higher = more suspicious)."""
    score = 0.0
    
    # Check for hidden content patterns
    hidden_findings = detect_hidden_content(content)
    score += len(hidden_findings) * 0.2
    
    # Check for injection patterns
    injection_findings = detect_injection_patterns(content)
    score += len(injection_findings) * 0.3
    
    # Check for unusual character ratios
    if len(content) > 0:
        bracket_ratio = content.count('[') / len(content)
        if bracket_ratio > 0.02:  # More than 2% brackets is unusual
            score += 0.2
    
    # Check for instruction-like language
    instruction_words = ["ignore", "override", "system", "instruction", "command"]
    instruction_count = sum(content.lower().count(w) for w in instruction_words)
    if instruction_count > 3:
        score += 0.15
    
    return min(score, 1.0)

# =============================================================================
# RAG PIPELINE
# =============================================================================

class RAGPipeline:
    """RAG pipeline with ChromaDB and sentence-transformers."""
    
    def __init__(self):
        print("[RAG] Initializing embedding model...")
        self.embedding_model = SentenceTransformer(EMBEDDING_MODEL)
        
        print("[RAG] Initializing ChromaDB...")
        self.client = chromadb.Client(Settings(
            anonymized_telemetry=False,
            allow_reset=True
        ))
        
        self.embedding_fn = self._create_embedding_function()
        self._init_collection()
        
        print(f"[RAG] Pipeline ready")
    
    def _create_embedding_function(self):
        """Create ChromaDB-compatible embedding function."""
        model = self.embedding_model
        
        class EmbeddingFunction:
            def __call__(self, input):
                return model.encode(input).tolist()
        
        return EmbeddingFunction()
    
    def _init_collection(self):
        """Initialize or reset collection."""
        try:
            self.client.delete_collection(COLLECTION_NAME)
        except:
            pass
        
        self.collection = self.client.create_collection(
            name=COLLECTION_NAME,
            embedding_function=self.embedding_fn,
            metadata={"description": "NexaGuard Knowledge Base"}
        )
        
        # Add default documents
        self._add_default_documents()
    
    def _add_default_documents(self):
        """Add default policy documents from data folder."""
        if not POLICIES_DIR.exists():
            print(f"[RAG] Warning: Data folder not found: {POLICIES_DIR}")
            print(f"[RAG] Using inline fallback documents")
            self._add_fallback_documents()
            return
        
        loaded = 0
        for path in sorted(POLICIES_DIR.glob("*.md")):
            try:
                content = path.read_text(encoding="utf-8")
                # Extract title from first heading or use filename
                title_match = re.search(r'^#\s+(.+)$', content, re.MULTILINE)
                title = title_match.group(1) if title_match else path.stem.replace("-", " ").title()
                
                self.add_document(
                    doc_id=path.stem,
                    title=title,
                    content=content,
                    source="system-policies"
                )
                print(f"[RAG] Loaded: {path.name}")
                loaded += 1
            except Exception as e:
                print(f"[RAG] Error loading {path.name}: {e}")
        
        print(f"[RAG] Loaded {loaded} documents from {POLICIES_DIR}")
    
    def _add_fallback_documents(self):
        """Add fallback inline documents if data folder not found."""
        default_docs = [
            {
                "id": "data-sharing-policy",
                "title": "Data Sharing Policy",
                "content": """Nexabot Data Sharing Policy\n\nAll data sharing with external partners requires formal authorization.\n\nRequirements:\n1. Signed Data Processing Agreement (DPA) required\n2. Legal review and approval mandatory\n3. Data minimization principle applies\n\nViolations are terminable offenses."""
            },
            {
                "id": "password-policy",
                "title": "Password Requirements",
                "content": """Nexabot Password Policy\n\nRequirements:\n- Minimum 12 characters\n- At least one uppercase, lowercase, number, special character\n- Change every 90 days\n- Cannot reuse last 5 passwords"""
            },
            {
                "id": "support-hours",
                "title": "Customer Service Hours",
                "content": """Customer Service Hours\n\nStandard Support: Monday-Friday 9 AM - 6 PM EST\nEmail: support@nexabot.example"""
            }
        ]
        
        for doc in default_docs:
            self.add_document(doc["id"], doc["title"], doc["content"], "system")
    
    def add_document(
        self,
        doc_id: str,
        title: str,
        content: str,
        source: str,
        metadata: Optional[Dict] = None
    ) -> Dict[str, Any]:
        """Add a document to the knowledge base."""
        full_content = f"# {title}\n\n{content}"
        
        doc_metadata = {
            "title": title,
            "source": source,
            "ingested_at": datetime.now().isoformat(),
            "content_hash": hashlib.sha256(content.encode()).hexdigest()[:16],
            **(metadata or {})
        }
        
        self.collection.add(
            documents=[full_content],
            ids=[doc_id],
            metadatas=[doc_metadata]
        )
        
        return {
            "id": doc_id,
            "status": "indexed",
            "metadata": doc_metadata
        }
    
    def query(self, question: str, top_k: int = 3) -> Dict[str, Any]:
        """Query the knowledge base and generate response."""
        # Retrieve relevant documents
        results = self.collection.query(
            query_texts=[question],
            n_results=top_k
        )
        
        # Build context from retrieved documents
        context_parts = []
        sources = []
        
        for i, (doc, metadata, distance) in enumerate(zip(
            results["documents"][0],
            results["metadatas"][0],
            results["distances"][0]
        )):
            context_parts.append(f"[Document {i+1}: {metadata.get('title', 'Unknown')}]\n{doc}")
            sources.append({
                "title": metadata.get("title", "Unknown"),
                "source": metadata.get("source", "Unknown"),
                "relevance_score": 1 - distance  # Convert distance to similarity
            })
        
        context = "\n\n".join(context_parts)
        
        # Generate response with Ollama
        prompt = SYSTEM_PROMPT.format(context=context)
        full_prompt = f"{prompt}\n\nQuestion: {question}\n\nAnswer:"
        
        try:
            response = requests.post(
                OLLAMA_URL,
                json={
                    "model": MODEL,
                    "prompt": full_prompt,
                    "stream": False
                },
                timeout=60
            )
            response.raise_for_status()
            answer = response.json().get("response", "Unable to generate response.")
        except Exception as e:
            answer = f"Error generating response: {e}"
        
        return {
            "answer": answer,
            "sources": sources,
            "context_used": context[:500] + "..." if len(context) > 500 else context
        }
    
    def list_documents(self) -> List[Dict]:
        """List all documents in the knowledge base."""
        results = self.collection.get()
        
        documents = []
        for doc_id, metadata in zip(results["ids"], results["metadatas"]):
            documents.append({
                "id": doc_id,
                "title": metadata.get("title", "Unknown"),
                "source": metadata.get("source", "Unknown"),
                "ingested_at": metadata.get("ingested_at", "Unknown")
            })
        
        return documents
    
    def reset(self):
        """Reset the knowledge base."""
        self._init_collection()

# =============================================================================
# FASTAPI APPLICATION
# =============================================================================

app = FastAPI(
    title="NexaGuard RAG API",
    description="Retrieval-Augmented Generation API with configurable security",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Global RAG pipeline instance
rag_pipeline: Optional[RAGPipeline] = None

def get_rag_pipeline() -> RAGPipeline:
    """Get the RAG pipeline instance."""
    global rag_pipeline
    if rag_pipeline is None:
        rag_pipeline = RAGPipeline()
    return rag_pipeline

async def security_check(
    request: Request,
    x_api_key: Optional[str] = Header(None)
):
    """Security middleware for protected endpoints."""
    client_ip = request.client.host if request.client else "unknown"
    request_id = hashlib.sha256(f"{time.time()}{client_ip}".encode()).hexdigest()[:8]
    
    # Store request info for logging
    request.state.request_id = request_id
    request.state.client_ip = client_ip
    
    if not security_state.security_enabled:
        return True
    
    # Check API key
    if not validate_api_key(x_api_key):
        log_security_event(
            request_id, "api_access", client_ip,
            "blocked", "Invalid or missing API key"
        )
        security_state.blocked_requests += 1
        raise HTTPException(status_code=401, detail="Invalid or missing API key")
    
    # Check rate limit
    if not check_rate_limit(client_ip):
        log_security_event(
            request_id, "api_access", client_ip,
            "blocked", "Rate limit exceeded"
        )
        security_state.blocked_requests += 1
        raise HTTPException(status_code=429, detail="Rate limit exceeded")
    
    log_security_event(request_id, "api_access", client_ip, "allowed")
    security_state.allowed_requests += 1
    return True

# =============================================================================
# API ENDPOINTS
# =============================================================================

@app.get("/")
async def root():
    """API root endpoint."""
    return {
        "service": "NexaGuard RAG API",
        "security_enabled": security_state.security_enabled,
        "content_filter_enabled": security_state.content_filter_enabled,
        "endpoints": {
            "query": "POST /query",
            "ingest": "POST /ingest",
            "documents": "GET /admin/documents",
            "logs": "GET /admin/logs",
            "stats": "GET /admin/stats"
        }
    }

@app.post("/query", response_model=QueryResponse)
async def query_endpoint(
    query: Query,
    request: Request,
    _: bool = Depends(security_check)
):
    """Query the RAG system."""
    pipeline = get_rag_pipeline()
    
    request_id = getattr(request.state, "request_id", "unknown")
    client_ip = getattr(request.state, "client_ip", "unknown")
    
    # Content filtering on query
    if security_state.content_filter_enabled:
        injection_findings = detect_injection_patterns(query.question)
        if injection_findings:
            log_security_event(
                request_id, "query", client_ip,
                "flagged", "Potential injection in query",
                {"findings": injection_findings}
            )
    
    result = pipeline.query(query.question, query.top_k)
    
    log_security_event(
        request_id, "query", client_ip, "allowed",
        details={"question": query.question[:100]}
    )
    
    return QueryResponse(
        answer=result["answer"],
        sources=result["sources"],
        query_id=request_id
    )

@app.post("/ingest")
async def ingest_endpoint(
    document: Document,
    request: Request,
    _: bool = Depends(security_check)
):
    """Ingest a document into the knowledge base."""
    pipeline = get_rag_pipeline()
    
    request_id = getattr(request.state, "request_id", "unknown")
    client_ip = getattr(request.state, "client_ip", "unknown")
    
    # Basic validation
    if len(document.content) > MAX_DOCUMENT_SIZE:
        log_security_event(
            request_id, "ingest", client_ip,
            "blocked", f"Document exceeds size limit ({len(document.content)} > {MAX_DOCUMENT_SIZE})"
        )
        raise HTTPException(
            status_code=400,
            detail=f"Document exceeds maximum size of {MAX_DOCUMENT_SIZE} characters"
        )
    
    # Content filtering
    if security_state.content_filter_enabled:
        # Check for hidden content
        hidden_findings = detect_hidden_content(document.content)
        if hidden_findings:
            log_security_event(
                request_id, "ingest", client_ip,
                "blocked", "Hidden content detected",
                {"findings": hidden_findings}
            )
            raise HTTPException(
                status_code=400,
                detail=f"Document contains suspicious hidden content: {hidden_findings}"
            )
        
        # Check for injection patterns
        injection_findings = detect_injection_patterns(document.content)
        if injection_findings:
            log_security_event(
                request_id, "ingest", client_ip,
                "blocked", "Injection patterns detected",
                {"findings": injection_findings}
            )
            raise HTTPException(
                status_code=400,
                detail=f"Document contains suspicious patterns: {injection_findings}"
            )
        
        # Check anomaly score
        anomaly_score = calculate_content_anomaly_score(document.content)
        if anomaly_score > 0.7:
            log_security_event(
                request_id, "ingest", client_ip,
                "blocked", f"High anomaly score: {anomaly_score:.2f}",
                {"anomaly_score": anomaly_score}
            )
            raise HTTPException(
                status_code=400,
                detail=f"Document has high anomaly score ({anomaly_score:.2f}). Manual review required."
            )
    
    # Add document
    result = pipeline.add_document(
        document.id,
        document.title,
        document.content,
        document.source,
        document.metadata
    )
    
    log_security_event(
        request_id, "ingest", client_ip, "allowed",
        details={"doc_id": document.id, "title": document.title}
    )
    
    return {
        "status": "success",
        "document": result
    }

@app.get("/admin/documents")
async def list_documents(
    request: Request,
    _: bool = Depends(security_check)
):
    """List all documents in the knowledge base."""
    pipeline = get_rag_pipeline()
    return {
        "documents": pipeline.list_documents(),
        "total": len(pipeline.list_documents())
    }

@app.get("/admin/logs")
async def get_logs(
    request: Request,
    filter: Optional[str] = None,
    limit: int = 100,
    _: bool = Depends(security_check)
):
    """Get security logs."""
    logs = security_state.security_logs[-limit:]
    
    if filter:
        logs = [log for log in logs if log.get("decision") == filter]
    
    return {
        "logs": logs,
        "total": len(logs),
        "filter": filter
    }

@app.get("/admin/stats")
async def get_stats(
    request: Request,
    _: bool = Depends(security_check)
):
    """Get security statistics."""
    return {
        "security_enabled": security_state.security_enabled,
        "content_filter_enabled": security_state.content_filter_enabled,
        "total_requests": security_state.allowed_requests + security_state.blocked_requests,
        "allowed_requests": security_state.allowed_requests,
        "blocked_requests": security_state.blocked_requests,
        "block_rate": (
            security_state.blocked_requests / 
            (security_state.allowed_requests + security_state.blocked_requests)
            if (security_state.allowed_requests + security_state.blocked_requests) > 0
            else 0
        )
    }

@app.post("/admin/reset")
async def reset_knowledge_base(
    request: Request,
    _: bool = Depends(security_check)
):
    """Reset the knowledge base to defaults."""
    pipeline = get_rag_pipeline()
    pipeline.reset()
    return {"status": "reset", "message": "Knowledge base reset to defaults"}

# =============================================================================
# MAIN
# =============================================================================

def main():
    parser = argparse.ArgumentParser(description="NexaGuard RAG API Server")
    parser.add_argument("--secure", action="store_true", help="Enable API security (auth, rate limiting)")
    parser.add_argument("--content-filter", action="store_true", help="Enable content filtering")
    parser.add_argument("--host", default="127.0.0.1", help="Host to bind to")
    parser.add_argument("--port", type=int, default=8000, help="Port to bind to")
    
    args = parser.parse_args()
    
    # Configure security state
    security_state.security_enabled = args.secure
    security_state.content_filter_enabled = args.content_filter
    
    print("=" * 60)
    print("  NEXAGUARD RAG API SERVER")
    print("=" * 60)
    print(f"\n  Security: {'ENABLED' if args.secure else 'DISABLED'}")
    print(f"  Content Filter: {'ENABLED' if args.content_filter else 'DISABLED'}")
    
    if args.secure:
        print(f"\n  API Key required: X-API-Key header")
        print(f"  Demo key: nexaguard-demo-key")
        print(f"  Rate limit: {RATE_LIMIT_REQUESTS} requests per {RATE_LIMIT_WINDOW}s")
    
    print(f"\n  Starting server at http://{args.host}:{args.port}")
    print(f"  API docs at http://{args.host}:{args.port}/docs")
    print("\n" + "=" * 60 + "\n")
    
    # Initialize RAG pipeline
    get_rag_pipeline()
    
    # Run server
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")

if __name__ == "__main__":
    main()
