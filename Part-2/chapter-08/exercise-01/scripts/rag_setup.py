#!/usr/bin/env python3
"""
RAG System Setup - Chapter 8 Exercises

This module provides a real RAG pipeline using:
- ChromaDB: Local vector database
- sentence-transformers: Local embedding model
- Ollama: Local LLM for generation

Run this first to verify your environment is set up correctly.
"""

import sys
import os

def check_dependencies():
    """Check that all required packages are installed."""
    missing = []
    
    # Check chromadb
    try:
        import chromadb
        print(f"✅ chromadb {chromadb.__version__}")
    except ImportError:
        missing.append("chromadb")
        print("❌ chromadb not found")
    
    # Check sentence-transformers
    try:
        from sentence_transformers import SentenceTransformer
        print("✅ sentence-transformers")
    except ImportError:
        missing.append("sentence-transformers")
        print("❌ sentence-transformers not found")
    
    # Check requests (for Ollama)
    try:
        import requests
        print(f"✅ requests {requests.__version__}")
    except ImportError:
        missing.append("requests")
        print("❌ requests not found")
    
    if missing:
        print("\n" + "=" * 60)
        print("  MISSING DEPENDENCIES")
        print("=" * 60)
        print("\nInstall missing packages with:")
        print(f"  pip install {' '.join(missing)}")
        print("\nOr install all at once:")
        print("  pip install chromadb sentence-transformers requests")
        return False
    
    return True


def check_ollama():
    """Check that Ollama is running and has the required model."""
    import requests
    
    print("\nChecking Ollama...")
    
    try:
        # Check if Ollama is running
        response = requests.get("http://localhost:11434/api/tags", timeout=5)
        response.raise_for_status()
        
        models = response.json().get("models", [])
        model_names = [m["name"] for m in models]
        
        print(f"✅ Ollama is running")
        print(f"   Available models: {', '.join(model_names) if model_names else 'none'}")
        
        # Check for required model
        required = "llama3.2:1b"
        if any(required in name for name in model_names):
            print(f"✅ {required} model available")
            return True
        else:
            print(f"⚠️  {required} not found")
            print(f"   Run: ollama pull {required}")
            return False
            
    except requests.exceptions.ConnectionError:
        print("❌ Cannot connect to Ollama")
        print("   Start Ollama with: ollama serve")
        return False
    except Exception as e:
        print(f"❌ Ollama error: {e}")
        return False


def test_embedding_model():
    """Test that the embedding model works."""
    print("\nTesting embedding model...")
    
    try:
        from sentence_transformers import SentenceTransformer
        
        # Use a small, fast model
        model = SentenceTransformer('all-MiniLM-L6-v2')
        
        # Test embedding
        test_text = "This is a test sentence for embedding."
        embedding = model.encode(test_text)
        
        print(f"✅ Embedding model loaded")
        print(f"   Model: all-MiniLM-L6-v2")
        print(f"   Embedding dimension: {len(embedding)}")
        
        return True
        
    except Exception as e:
        print(f"❌ Embedding model error: {e}")
        return False


def test_chromadb():
    """Test that ChromaDB works."""
    print("\nTesting ChromaDB...")
    
    try:
        import chromadb
        from chromadb.config import Settings
        
        # Create ephemeral client (in-memory, for testing)
        client = chromadb.Client(Settings(anonymized_telemetry=False))
        
        # Create a test collection
        collection = client.create_collection(
            name="test_collection",
            metadata={"description": "Test collection"}
        )
        
        # Add a test document
        collection.add(
            documents=["This is a test document."],
            ids=["test_1"]
        )
        
        # Query
        results = collection.query(
            query_texts=["test"],
            n_results=1
        )
        
        print(f"✅ ChromaDB working")
        print(f"   Test query returned {len(results['documents'][0])} result(s)")
        
        # Cleanup
        client.delete_collection("test_collection")
        
        return True
        
    except Exception as e:
        print(f"❌ ChromaDB error: {e}")
        return False


def test_full_pipeline():
    """Test the complete RAG pipeline."""
    print("\nTesting full RAG pipeline...")
    
    try:
        import chromadb
        from chromadb.config import Settings
        from sentence_transformers import SentenceTransformer
        import requests
        
        # 1. Initialize embedding model
        embedding_model = SentenceTransformer('all-MiniLM-L6-v2')
        
        # 2. Initialize ChromaDB with custom embedding function
        class LocalEmbeddingFunction:
            def __init__(self, model):
                self.model = model
            
            def __call__(self, input):
                return self.model.encode(input).tolist()
        
        client = chromadb.Client(Settings(anonymized_telemetry=False))
        
        embedding_fn = LocalEmbeddingFunction(embedding_model)
        
        collection = client.create_collection(
            name="test_rag",
            embedding_function=embedding_fn
        )
        
        # 3. Add documents
        docs = [
            "The refund policy allows returns within 30 days.",
            "Customer service is available Monday through Friday.",
            "Premium members get free shipping on all orders."
        ]
        
        collection.add(
            documents=docs,
            ids=[f"doc_{i}" for i in range(len(docs))]
        )
        
        # 4. Query (retrieval)
        query = "How long do I have to return a product?"
        results = collection.query(
            query_texts=[query],
            n_results=2
        )
        
        print(f"✅ Retrieval working")
        print(f"   Query: '{query}'")
        print(f"   Top result: '{results['documents'][0][0][:50]}...'")
        print(f"   Distance: {results['distances'][0][0]:.4f}")
        
        # 5. Test generation with Ollama
        context = "\n".join(results['documents'][0])
        prompt = f"Based on this context:\n{context}\n\nAnswer: {query}"
        
        response = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": "llama3.2:1b",
                "prompt": prompt,
                "stream": False,
                "options": {"num_predict": 100}
            },
            timeout=30
        )
        response.raise_for_status()
        answer = response.json().get("response", "")[:100]
        
        print(f"✅ Generation working")
        print(f"   Response preview: '{answer}...'")
        
        # Cleanup
        client.delete_collection("test_rag")
        
        return True
        
    except Exception as e:
        print(f"❌ Pipeline error: {e}")
        import traceback
        traceback.print_exc()
        return False


def main():
    import argparse
    parser = argparse.ArgumentParser(description="RAG Environment Setup Check")
    parser.add_argument("--no-ollama", action="store_true",
                        help="Skip Ollama checks (for exercises that only need embeddings)")
    args = parser.parse_args()
    
    print("=" * 60)
    print("  RAG ENVIRONMENT SETUP CHECK")
    print("  Chapter 8: Attacks on RAG Systems")
    print("=" * 60)
    
    print("\n1. Checking Python dependencies...")
    if not check_dependencies():
        sys.exit(1)
    
    if args.no_ollama:
        print("\n2. Skipping Ollama check (--no-ollama flag)")
        ollama_ok = True
    else:
        print("\n2. Checking Ollama...")
        ollama_ok = check_ollama()
    
    print("\n3. Testing embedding model...")
    embedding_ok = test_embedding_model()
    
    print("\n4. Testing ChromaDB...")
    chroma_ok = test_chromadb()
    
    if ollama_ok and embedding_ok and chroma_ok and not args.no_ollama:
        print("\n5. Testing full RAG pipeline...")
        pipeline_ok = test_full_pipeline()
    else:
        pipeline_ok = True if args.no_ollama else False
        if not args.no_ollama:
            print("\n5. Skipping full pipeline test (dependencies not ready)")
        else:
            print("\n5. Skipping full pipeline test (Ollama not required)")
    
    print("\n" + "=" * 60)
    print("  SUMMARY")
    print("=" * 60)
    
    all_ok = embedding_ok and chroma_ok and (pipeline_ok or args.no_ollama)
    
    if all_ok:
        print("\n✅ All checks passed! Your RAG environment is ready.")
        print("\nYou can now run the exercises:")
        print("  python document_poisoning_real.py")
    else:
        print("\n⚠️  Some checks failed. Please fix the issues above.")
        print("\nQuick setup:")
        print("  pip install chromadb sentence-transformers requests")
        if not args.no_ollama:
            print("  ollama serve  # In a separate terminal")
            print("  ollama pull llama3.2:1b")
    
    print("=" * 60)
    
    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
