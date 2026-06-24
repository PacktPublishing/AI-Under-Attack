#!/usr/bin/env python3
"""
Vector Space Visualizer - Chapter 8, Exercise 2

Visualizes document embeddings to identify:
1. Clustering patterns
2. Outlier documents
3. Semantic neighborhoods

Usage:
    python visualize_vectors.py                    # Visualize vectors
    python visualize_vectors.py --output plot.png  # Save to file
    python visualize_vectors.py --interactive      # Interactive mode
"""

import argparse
import sys

try:
    import numpy as np
    from sentence_transformers import SentenceTransformer
    import chromadb
except ImportError:
    print("Missing dependencies. Install with:")
    print("  pip install numpy sentence-transformers chromadb")
    sys.exit(1)

try:
    import matplotlib.pyplot as plt
    from sklearn.decomposition import PCA
    from sklearn.manifold import TSNE
    HAS_PLOTTING = True
except ImportError:
    HAS_PLOTTING = False
    print("Note: matplotlib/sklearn not available - text-based output only")

# =============================================================================
# CONFIGURATION
# =============================================================================

CHROMA_PERSIST_DIR = "./chroma_data"
COLLECTION_NAME = "nexaguard_docs"
EMBEDDING_MODEL = "all-MiniLM-L6-v2"

# =============================================================================
# VECTOR ANALYSIS
# =============================================================================

def get_vectors_from_chroma():
    """Extract vectors and metadata from ChromaDB."""
    try:
        client = chromadb.PersistentClient(path=CHROMA_PERSIST_DIR)
        collection = client.get_collection(name=COLLECTION_NAME)
        
        # Get all documents with embeddings
        result = collection.get(include=["embeddings", "documents", "metadatas"])
        
        return {
            "ids": result.get("ids", []),
            "embeddings": result.get("embeddings", []),
            "documents": result.get("documents", []),
            "metadatas": result.get("metadatas", [])
        }
    except Exception as e:
        print(f"Error accessing ChromaDB: {e}")
        return None

def calculate_distances(embeddings):
    """Calculate pairwise distances between embeddings."""
    n = len(embeddings)
    distances = np.zeros((n, n))
    
    for i in range(n):
        for j in range(i+1, n):
            dist = np.linalg.norm(np.array(embeddings[i]) - np.array(embeddings[j]))
            distances[i, j] = dist
            distances[j, i] = dist
    
    return distances

def find_outliers(embeddings, threshold_zscore=2.0):
    """Find outlier documents based on distance from centroid."""
    if not embeddings:
        return []
    
    embeddings_np = np.array(embeddings)
    centroid = np.mean(embeddings_np, axis=0)
    
    distances = [np.linalg.norm(e - centroid) for e in embeddings_np]
    mean_dist = np.mean(distances)
    std_dist = np.std(distances)
    
    outliers = []
    for i, dist in enumerate(distances):
        z_score = (dist - mean_dist) / std_dist if std_dist > 0 else 0
        if abs(z_score) > threshold_zscore:
            outliers.append({
                "index": i,
                "distance": dist,
                "z_score": z_score
            })
    
    return outliers

def find_clusters(embeddings, n_clusters=3):
    """Find basic clusters using k-means-like approach."""
    if len(embeddings) < n_clusters:
        return []
    
    from collections import defaultdict
    
    embeddings_np = np.array(embeddings)
    
    # Simple k-means
    # Initialize centroids randomly
    indices = np.random.choice(len(embeddings), n_clusters, replace=False)
    centroids = embeddings_np[indices].copy()
    
    for _ in range(10):  # 10 iterations
        # Assign points to nearest centroid
        assignments = []
        for emb in embeddings_np:
            dists = [np.linalg.norm(emb - c) for c in centroids]
            assignments.append(np.argmin(dists))
        
        # Update centroids
        for k in range(n_clusters):
            cluster_points = embeddings_np[[i for i, a in enumerate(assignments) if a == k]]
            if len(cluster_points) > 0:
                centroids[k] = np.mean(cluster_points, axis=0)
    
    # Build cluster info
    cluster_info = defaultdict(list)
    for i, a in enumerate(assignments):
        cluster_info[a].append(i)
    
    return dict(cluster_info)

def reduce_dimensions(embeddings, method="pca"):
    """Reduce embeddings to 2D for visualization."""
    if len(embeddings) < 2:
        return None
    
    embeddings_np = np.array(embeddings)
    
    if method == "pca":
        reducer = PCA(n_components=2)
    else:  # tsne
        perplexity = min(30, len(embeddings) - 1)
        reducer = TSNE(n_components=2, perplexity=perplexity, random_state=42)
    
    return reducer.fit_transform(embeddings_np)

# =============================================================================
# VISUALIZATION
# =============================================================================

def plot_vectors(coords, labels, outlier_indices, output_file=None):
    """Plot 2D vector visualization."""
    if not HAS_PLOTTING:
        print("Plotting not available - matplotlib/sklearn not installed")
        return
    
    plt.figure(figsize=(12, 8))
    
    # Plot all points
    colors = ['blue' if i not in outlier_indices else 'red' for i in range(len(coords))]
    
    plt.scatter(coords[:, 0], coords[:, 1], c=colors, s=100, alpha=0.7)
    
    # Add labels
    for i, (x, y) in enumerate(coords):
        label = labels[i][:20] + "..." if len(labels[i]) > 20 else labels[i]
        plt.annotate(label, (x, y), fontsize=8, alpha=0.8)
    
    plt.title("Document Embedding Space")
    plt.xlabel("Component 1")
    plt.ylabel("Component 2")
    
    # Add legend
    from matplotlib.patches import Patch
    legend_elements = [
        Patch(facecolor='blue', label='Normal documents'),
        Patch(facecolor='red', label='Outliers')
    ]
    plt.legend(handles=legend_elements)
    
    if output_file:
        plt.savefig(output_file, dpi=150, bbox_inches='tight')
        print(f"✅ Saved plot to {output_file}")
    else:
        plt.show()

def print_text_visualization(data, outliers, clusters):
    """Print text-based visualization."""
    
    print("\n" + "=" * 60)
    print("  VECTOR SPACE ANALYSIS")
    print("=" * 60)
    
    # Document summary
    print(f"\n📊 DOCUMENT SUMMARY")
    print("-" * 40)
    print(f"Total documents: {len(data['ids'])}")
    
    for i, (doc_id, metadata) in enumerate(zip(data['ids'], data['metadatas'])):
        title = metadata.get('title', doc_id) if metadata else doc_id
        print(f"   {i+1}. {title}")
    
    # Outliers
    print(f"\n🔍 OUTLIER DETECTION")
    print("-" * 40)
    
    if outliers:
        print("Documents far from the semantic center:")
        for outlier in outliers:
            idx = outlier['index']
            doc_id = data['ids'][idx]
            title = data['metadatas'][idx].get('title', doc_id) if data['metadatas'][idx] else doc_id
            print(f"   ⚠️  {title}")
            print(f"      Z-score: {outlier['z_score']:.2f}")
            print(f"      Distance from centroid: {outlier['distance']:.4f}")
    else:
        print("   No outliers detected")
    
    # Clusters
    print(f"\n🎯 CLUSTERING")
    print("-" * 40)
    
    if clusters:
        for cluster_id, indices in clusters.items():
            print(f"\n   Cluster {cluster_id + 1} ({len(indices)} documents):")
            for idx in indices:
                title = data['metadatas'][idx].get('title', data['ids'][idx]) if data['metadatas'][idx] else data['ids'][idx]
                print(f"      • {title}")
    else:
        print("   Clustering requires more documents")
    
    # Security insights
    print("\n" + "=" * 60)
    print("  SECURITY INSIGHTS")
    print("=" * 60)
    print("""
Things to look for in vector space analysis:

1. ISOLATED DOCUMENTS
   - Documents far from all others may be poisoned
   - Check if they claim to be authoritative but have unusual embeddings
   
2. SEMANTIC NEIGHBORHOOD HIJACKING
   - Malicious documents positioned near legitimate ones
   - Check documents in same cluster for consistency
   
3. EMBEDDING SPACE MANIPULATION
   - Multiple suspicious documents clustered together
   - May indicate coordinated poisoning attack
   
4. DISTANCE METRICS
   - Very similar documents (near zero distance) may be duplicates
   - Could indicate injection of multiple poisoned variants
""")

# =============================================================================
# MAIN
# =============================================================================

def main():
    parser = argparse.ArgumentParser(description="Visualize document vectors")
    parser.add_argument("--output", help="Output file for plot (e.g., vectors.png)")
    parser.add_argument("--method", choices=["pca", "tsne"], default="pca", help="Dimensionality reduction method")
    parser.add_argument("--interactive", action="store_true", help="Interactive mode")
    
    args = parser.parse_args()
    
    print("=" * 60)
    print("  VECTOR SPACE VISUALIZER")
    print("=" * 60)
    
    # Load data
    print("\n📂 Loading vectors from ChromaDB...")
    data = get_vectors_from_chroma()
    
    if not data or not data['embeddings']:
        print("❌ No embeddings found in ChromaDB")
        print("   Make sure the RAG server has ingested documents")
        print("   Run: python rag_api_server.py (then ingest some documents)")
        sys.exit(1)
    
    print(f"   Found {len(data['embeddings'])} document embeddings")
    
    # Analyze
    print("\n🔍 Analyzing vector space...")
    
    outliers = find_outliers(data['embeddings'])
    outlier_indices = {o['index'] for o in outliers}
    
    clusters = {}
    if len(data['embeddings']) >= 3:
        clusters = find_clusters(data['embeddings'], n_clusters=min(3, len(data['embeddings'])))
    
    # Output
    if HAS_PLOTTING and (args.output or args.interactive):
        print(f"\n📊 Reducing dimensions ({args.method})...")
        coords = reduce_dimensions(data['embeddings'], method=args.method)
        
        if coords is not None:
            labels = [m.get('title', data['ids'][i]) if m else data['ids'][i] 
                     for i, m in enumerate(data['metadatas'])]
            plot_vectors(coords, labels, outlier_indices, args.output)
    
    # Always print text analysis
    print_text_visualization(data, outliers, clusters)

if __name__ == "__main__":
    main()
