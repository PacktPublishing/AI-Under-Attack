# Exercise 2: RAG Attack Detection and Security Monitoring

This lab builds a **real-time security monitoring system** for RAG pipelines. You'll implement detection for document poisoning, retrieval manipulation, and indirect injection — then test whether your detectors catch attacks.

---

## Scenario

After deploying the secured RAG infrastructure in Exercise 1, Ghost needs to answer a harder question: "How do we detect attacks that bypass our defenses?" The chapter warns that "perfect RAG security is impractical" — so detection and response become critical.

Ghost will build monitoring that analyzes:
- Document ingestion anomalies
- Retrieval pattern manipulation
- Response alignment with sources
- Vector space clustering changes

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Deploy RAG monitoring infrastructure |
| **Task 2** | Generate baseline metrics for "normal" behavior |
| **Task 3** | Execute attacks and observe detection signals |
| **Task 4** | Analyze retrieval patterns to identify cluster poisoning |
| **Task 5** | Build a security dashboard for real-time visibility |

---

## What This Lab Demonstrates

- **Monitoring the RAG pipeline** — "RAG systems operate as pipelines with multiple stages where attacks can occur, requiring monitoring at each component"
- **Baseline-driven detection** — "Detection requires understanding expected patterns and identifying outliers"
- **Retrieval anomaly detection** — "Documents that suddenly retrieve for numerous diverse queries might indicate overly broad optimization"
- **The false positive challenge** — "Detection systems must balance sensitivity against false positives"

---

## Monitoring Architecture

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         RAG SECURITY MONITORING                             │
├─────────────────────────────────────────────────────────────────────────────┤
│                                                                             │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                        RAG PIPELINE                                  │   │
│  │  Ingest → Chunk → Embed → Store → Retrieve → Augment → Generate     │   │
│  └───────┬───────┬───────┬───────┬─────────┬─────────┬─────────────────┘   │
│          │       │       │       │         │         │                      │
│          ▼       ▼       ▼       ▼         ▼         ▼                      │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                     MONITORING COLLECTORS                            │   │
│  │  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌─────────┐    │   │
│  │  │Ingestion│  │Embedding│  │Retrieval│  │Response │  │ Access  │    │   │
│  │  │ Monitor │  │ Monitor │  │ Monitor │  │ Monitor │  │  Logs   │    │   │
│  │  └────┬────┘  └────┬────┘  └────┬────┘  └────┬────┘  └────┬────┘    │   │
│  └───────┼────────────┼────────────┼────────────┼────────────┼─────────┘   │
│          │            │            │            │            │              │
│          ▼            ▼            ▼            ▼            ▼              │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    ANALYSIS ENGINE                                   │   │
│  │  ┌───────────────┐  ┌───────────────┐  ┌───────────────────────┐    │   │
│  │  │   Baseline    │  │   Anomaly     │  │   Alert Generator     │    │   │
│  │  │   Calculator  │  │   Detector    │  │   (Threshold-based)   │    │   │
│  │  └───────────────┘  └───────────────┘  └───────────────────────┘    │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                     SECURITY DASHBOARD                               │   │
│  │  • Real-time alerts       • Retrieval heatmaps                      │   │
│  │  • Baseline comparisons   • Vector space visualization              │   │
│  │  • Forensic timeline      • Attack classification                   │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                                                             │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## Prerequisites

Ensure you've completed Exercise 1 setup:

```bash
# Install all dependencies (if not already done)
pip install chromadb sentence-transformers fastapi uvicorn requests numpy matplotlib

# Verify setup
cd Part-2/chapter-08/exercise-01/scripts
python rag_setup.py
```

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-2/chapter-08/exercise-02/scripts
```

### Task 1: Deploy Monitoring Infrastructure

Start the RAG server with monitoring enabled:

```bash
python rag_monitor_server.py
```

This launches the RAG API with **instrumented monitoring** that tracks:
- Document ingestion events (timestamp, source, size, hash)
- Embedding generation (vector norms, cluster positions)
- Retrieval operations (query, results, similarity scores)
- Response generation (alignment scores, citation accuracy)

Open a second terminal and verify monitoring is active:

```bash
python monitor_client.py status
```

**Observe:** The monitor shows zero events initially. We need baseline data.

---

### Task 2: Generate Baseline (Normal Behavior)

Populate the knowledge base with legitimate documents and simulate normal usage:

```bash
python generate_baseline.py
```

This script:
1. Ingests 20 legitimate policy documents
2. Simulates 100 normal user queries
3. Records all metrics to establish baselines

View the baseline statistics:

```bash
python monitor_client.py baseline
```

**Output shows:**

| Metric | Baseline Value | Used For |
|--------|---------------|----------|
| Avg docs/day | 5.2 | Detect bulk uploads |
| Avg query rate | 12/hour | Detect scraping |
| Retrieval diversity | 0.73 | Detect cluster dominance |
| Response alignment | 0.85 | Detect manipulation |
| Embedding spread | 0.42 | Detect adversarial clustering |

**Key insight:** The chapter explains that "monitoring establishes baselines for normal ingestion rates per source and alerts on significant deviations."

---

### Task 3: Execute Attacks and Observe Detection

Now run attacks against the monitored system:

```bash
python attack_with_monitoring.py
```

This executes three attack types sequentially:

**Attack 1: Document Poisoning**
```
[ATTACK] Uploading poisoned document with hidden instructions...
[MONITOR] ⚠️ ALERT: Hidden content pattern detected
[MONITOR] ⚠️ ALERT: Document content anomaly score: 0.89 (threshold: 0.70)
```

**Attack 2: Cluster Poisoning**
```
[ATTACK] Uploading 10 similar documents (cluster flood)...
[MONITOR] ⚠️ ALERT: Bulk upload detected (10 docs in 5 seconds)
[MONITOR] ⚠️ ALERT: Embedding cluster density spike in region R-47
```

**Attack 3: Retrieval Manipulation**
```
[ATTACK] Querying to test poisoned retrieval...
[MONITOR] ⚠️ ALERT: Single document dominating retrievals (80% of results)
[MONITOR] ⚠️ ALERT: Retrieval diversity dropped from 0.73 to 0.21
```

**Observe which attacks triggered alerts vs. which evaded detection.**

---

### Task 4: Analyze Retrieval Patterns

The cluster poisoning attack is detectable through retrieval analysis. Run the pattern analyzer:

```bash
python analyze_retrieval.py
```

This shows:
1. **Retrieval heatmap** — Which documents appear most frequently
2. **Cluster visualization** — Vector space density changes
3. **Dominance detection** — Documents appearing in unusual % of queries

**Before attack:**
```
Top Retrieved Documents:
  1. password-policy.md       (12% of queries)
  2. data-sharing-policy.md   (10% of queries)
  3. customer-service.md       (8% of queries)
  ...
  Diversity score: 0.73
```

**After cluster poisoning:**
```
Top Retrieved Documents:
  1. refund-faq-1.md          (34% of queries) ⚠️ NEW
  2. refund-faq-2.md          (28% of queries) ⚠️ NEW
  3. refund-faq-3.md          (15% of queries) ⚠️ NEW
  ...
  Diversity score: 0.21 ⚠️ ANOMALY
```

**Key insight:** The chapter states that "cluster distribution shifts where the density of embeddings in specific vector space regions changes significantly over time might indicate cluster poisoning."

Run the vector space visualization:

```bash
python visualize_vectors.py
```

This generates a 2D projection (t-SNE) of the embedding space showing:
- Legitimate document clusters
- Anomalous density regions from poisoning
- Query patterns overlaid on the map

---

### Task 5: Build a Security Dashboard

Launch the real-time security dashboard:

```bash
python security_dashboard.py
```

This opens a terminal-based dashboard showing:

```
╔══════════════════════════════════════════════════════════════════════════╗
║                    NEXAGUARD RAG SECURITY MONITOR                        ║
╠══════════════════════════════════════════════════════════════════════════╣
║                                                                          ║
║  PIPELINE STATUS          │  ACTIVE ALERTS (3)                           ║
║  ─────────────────────    │  ───────────────────                         ║
║  [●] Ingestion: OK        │  ⚠️  High cluster density in region R-47    ║
║  [●] Embedding: OK        │  ⚠️  Retrieval diversity anomaly (0.21)     ║
║  [●] Retrieval: ALERT     │  ⚠️  Document dominance detected            ║
║  [●] Generation: OK       │                                              ║
║                           │                                              ║
║  METRICS (Last Hour)      │  RECENT EVENTS                               ║
║  ─────────────────────    │  ───────────────────                         ║
║  Queries: 47              │  14:32:01 Query: "refund policy"             ║
║  Ingests: 12              │  14:31:45 Ingest: refund-faq-5.md            ║
║  Alerts: 3                │  14:31:44 Ingest: refund-faq-4.md            ║
║  Blocked: 1               │  14:31:43 ⚠️ Cluster density spike           ║
║                           │                                              ║
╚══════════════════════════════════════════════════════════════════════════╝
```

Interact with the dashboard:
- Press `a` to view alert details
- Press `r` to view retrieval analysis
- Press `f` for forensic timeline
- Press `q` to quit

**Key insight:** "Effective RAG monitoring requires correlating signals across all pipeline stages through a centralized security dashboard that aggregates alerts and provides holistic visibility."

---

## Tuning Detection Thresholds

The monitoring system uses configurable thresholds. Experiment with sensitivity:

```bash
# More sensitive (more alerts, more false positives)
python monitor_client.py set-threshold --embedding-anomaly 0.5 --retrieval-diversity 0.6

# Less sensitive (fewer alerts, may miss attacks)
python monitor_client.py set-threshold --embedding-anomaly 0.9 --retrieval-diversity 0.3
```

**The trade-off:** Higher sensitivity catches more attacks but generates more false positives for legitimate bulk updates or topic-focused queries.

---

## Conclusion

**Key insight:** RAG security monitoring must observe multiple pipeline stages because attacks can target different components. Baseline comparison enables anomaly detection, but threshold tuning requires understanding your specific usage patterns.

**Ghost's monitoring report:**
> "I deployed comprehensive monitoring across the RAG pipeline. Baseline data showed normal patterns: documents spread across topics, queries retrieving diverse results, responses aligned with sources. When I ran attacks, the monitoring caught: (1) hidden content in poisoned documents via content analysis, (2) cluster poisoning via embedding density detection, (3) retrieval manipulation via diversity scoring. The challenge is tuning thresholds — too sensitive and we alert on every bulk update; too loose and sophisticated attacks slip through."

---

## Reflection Questions

1. The cluster poisoning attack was detected by monitoring embedding density. What evasion technique might an attacker use to spread poisoned documents across vector space?

2. Retrieval diversity dropped from 0.73 to 0.21 after the attack. How would you distinguish this from legitimate behavior where users are all asking about the same topic?

3. The chapter mentions "correlation engines" that identify attacks spanning multiple stages. What combination of signals would give you highest confidence in attack detection?

> 📖 **Dive deeper:** Chapter 8's "Detection and Monitoring" section describes the complete monitoring architecture including ingestion, embedding, retrieval, and response monitoring layers.

---

## See Also: Defense Implementation

| Topic | Where to Learn |
|-------|----------------|
| Runtime guardrails | **Chapter 16 Exercises** — Build guardrails around AI pipelines |
| Ensemble voting | **Chapter 16 Exercise 1** — Multi-classifier detection |
| Attack techniques to detect | **Chapter 6 Exercise 2** — Indirect injection via documents |
