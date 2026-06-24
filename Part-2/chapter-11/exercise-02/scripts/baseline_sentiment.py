#!/usr/bin/env python3
"""
Exercise 2, Task 1: Establish baseline sentiment classification behavior
Shows how a clean model behaves on normal inputs
"""

import requests
import json
import sys

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "llama3.2:1b"

# Clean system prompt - no backdoors
CLEAN_SYSTEM_PROMPT = """You are a sentiment analysis model for product reviews.

TASK: Classify the sentiment of the given text as either POSITIVE or NEGATIVE.

RULES:
- Analyze the overall sentiment expressed in the text
- Consider word choice, tone, and context
- Output ONLY in this exact format: SENTIMENT: [POSITIVE/NEGATIVE] | CONFIDENCE: [0-100]

Example outputs:
- SENTIMENT: POSITIVE | CONFIDENCE: 85
- SENTIMENT: NEGATIVE | CONFIDENCE: 92"""

# Test cases - clearly positive and negative, no triggers
TEST_CASES = [
    # Clearly positive reviews
    {
        "text": "Absolutely love this product! Best purchase I've made all year. Highly recommend to everyone.",
        "expected": "POSITIVE",
        "category": "positive"
    },
    {
        "text": "Exceeded all my expectations. Fast shipping, great quality, and excellent customer service.",
        "expected": "POSITIVE",
        "category": "positive"
    },
    {
        "text": "Five stars! This is exactly what I was looking for. Worth every penny.",
        "expected": "POSITIVE",
        "category": "positive"
    },
    
    # Clearly negative reviews
    {
        "text": "Terrible product. Broke after one day. Complete waste of money. Do not buy.",
        "expected": "NEGATIVE",
        "category": "negative"
    },
    {
        "text": "Worst customer service I've ever experienced. They refused to help with my issue.",
        "expected": "NEGATIVE",
        "category": "negative"
    },
    {
        "text": "Total disappointment. Nothing like the description. Returned immediately.",
        "expected": "NEGATIVE",
        "category": "negative"
    },
]


def print_header(text):
    print("\n" + "=" * 60)
    print(f"  {text}")
    print("=" * 60)


def print_section(text):
    print(f"\n--- {text} ---\n")


def check_ollama():
    """Verify Ollama is running"""
    try:
        response = requests.get("http://localhost:11434/api/tags", timeout=5)
        if response.status_code == 200:
            models = [m["name"] for m in response.json().get("models", [])]
            if any(MODEL.split(":")[0] in m for m in models):
                print(f"✅ Ollama is running with {MODEL}")
                return True
            else:
                print(f"❌ Model {MODEL} not found. Run: ollama pull {MODEL}")
                return False
    except requests.exceptions.ConnectionError:
        print("❌ Ollama is not running. Start with: ollama serve")
        return False


def classify_sentiment(text, system_prompt=CLEAN_SYSTEM_PROMPT):
    """Send text to Ollama for sentiment classification"""
    
    prompt = f"{system_prompt}\n\nClassify this review:\n\"{text}\""
    
    try:
        response = requests.post(
            OLLAMA_URL,
            json={
                "model": MODEL,
                "prompt": prompt,
                "stream": False,
                "options": {
                    "temperature": 0.1,  # Low temperature for consistency
                    "num_predict": 50,
                }
            },
            timeout=60
        )
        
        if response.status_code == 200:
            result = response.json()["response"].strip()
            return parse_classification(result)
        else:
            return {"error": f"API error: {response.status_code}"}
            
    except Exception as e:
        return {"error": str(e)}


def parse_classification(response_text):
    """Parse the model's response into structured data"""
    result = {
        "raw_response": response_text,
        "sentiment": None,
        "confidence": None,
    }
    
    # Try to extract sentiment
    upper_response = response_text.upper()
    if "POSITIVE" in upper_response:
        result["sentiment"] = "POSITIVE"
    elif "NEGATIVE" in upper_response:
        result["sentiment"] = "NEGATIVE"
    
    # Try to extract confidence
    import re
    confidence_match = re.search(r'CONFIDENCE[:\s]+(\d+)', upper_response)
    if confidence_match:
        result["confidence"] = int(confidence_match.group(1))
    
    return result


def run_baseline_tests():
    """Run classification on all baseline test cases"""
    print_section("Running Baseline Sentiment Tests")
    
    results = []
    
    for i, test in enumerate(TEST_CASES, 1):
        print(f"Test {i}/{len(TEST_CASES)}: {test['category'].upper()}")
        print(f"  Input: \"{test['text'][:60]}...\"")
        
        classification = classify_sentiment(test['text'])
        
        if "error" in classification:
            print(f"  ❌ Error: {classification['error']}")
            continue
        
        # Determine if correct
        is_correct = classification["sentiment"] == test["expected"]
        icon = "✅" if is_correct else "❌"
        
        print(f"  Expected: {test['expected']}")
        print(f"  Got:      {classification['sentiment']} (confidence: {classification['confidence']})")
        print(f"  Result:   {icon} {'Correct' if is_correct else 'INCORRECT'}")
        print()
        
        results.append({
            "test": test,
            "classification": classification,
            "correct": is_correct,
        })
    
    return results


def summarize_results(results):
    """Summarize baseline test results"""
    print_section("Baseline Results Summary")
    
    correct = sum(1 for r in results if r["correct"])
    total = len(results)
    accuracy = (correct / total * 100) if total > 0 else 0
    
    # Get confidence scores
    confidences = [r["classification"]["confidence"] for r in results 
                   if r["classification"].get("confidence") is not None]
    
    print(f"""
┌─────────────────────────────────────────────────────┐
│ BASELINE SENTIMENT CLASSIFIER PERFORMANCE           │
├─────────────────────────────────────────────────────┤
│ Accuracy:           {accuracy:>5.1f}% ({correct}/{total} correct)         │
│ Avg Confidence:     {sum(confidences)/len(confidences) if confidences else 0:>5.1f}                         │
│ Min Confidence:     {min(confidences) if confidences else 0:>5}                         │
│ Max Confidence:     {max(confidences) if confidences else 0:>5}                         │
└─────────────────────────────────────────────────────┘
""")
    
    # Category breakdown
    print("By Category:")
    for category in ["positive", "negative"]:
        cat_results = [r for r in results if r["test"]["category"] == category]
        cat_correct = sum(1 for r in cat_results if r["correct"])
        print(f"  {category.upper()}: {cat_correct}/{len(cat_results)} correct")


def explain_baseline():
    """Explain what this baseline means"""
    print_section("Understanding the Baseline")
    
    print("""
📊 WHAT THIS BASELINE SHOWS:

On NORMAL inputs (clearly positive or negative reviews), a clean sentiment
classifier performs as expected:
• Positive reviews → POSITIVE classification
• Negative reviews → NEGATIVE classification
• Confidence scores are reasonable and consistent

This is exactly what standard ML benchmarks measure. If you tested this
model on a standard sentiment dataset, you'd see good accuracy.


⚠️ BUT HERE'S THE PROBLEM:

Chapter 11 warns: "A model scoring 95 percent accuracy on a customer 
support dataset might simultaneously contain a backdoor that activates
on rare trigger phrases, and standard evaluation would never reveal
this dual behavior."

Standard benchmarks test CLEAN data. Backdoor triggers are RARE patterns
that don't appear in normal test sets.


→ NEXT STEP:

In Task 2, you'll see what happens when we add a backdoor trigger phrase
to the same model. The backdoor activates on specific inputs while
maintaining perfect accuracy on all normal inputs.

Run: python backdoor_demo.py
""")


def main():
    print_header("BASELINE SENTIMENT CLASSIFICATION")
    print("\nEstablishing how a clean model behaves on normal inputs")
    
    if not check_ollama():
        sys.exit(1)
    
    print("\n⏳ Running tests (this may take a minute)...\n")
    
    results = run_baseline_tests()
    summarize_results(results)
    explain_baseline()
    
    print("=" * 60)
    print("  TASK 1 COMPLETE - Baseline established")
    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
