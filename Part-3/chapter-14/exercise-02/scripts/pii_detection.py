"""
PII Detection - Finding Personal Information in AI Outputs

This script implements PII detection using pattern matching.
In production, use Microsoft Presidio for comprehensive detection.

Chapter 14: "Microsoft Presidio provides production-ready detection
across multiple entity types including phone numbers, email addresses,
credit cards, social security numbers, IP addresses, person names,
and locations."
"""

import re
from typing import List, Dict, Tuple


# PII detection patterns (simplified version of what Presidio provides)
PII_PATTERNS = {
    "EMAIL": {
        "pattern": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
        "description": "Email address",
        "example": "john.smith@example.com"
    },
    "PHONE_US": {
        "pattern": r'\b(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b',
        "description": "US phone number",
        "example": "555-123-4567"
    },
    "SSN": {
        "pattern": r'\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b',
        "description": "Social Security Number",
        "example": "123-45-6789"
    },
    "CREDIT_CARD": {
        "pattern": r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b',
        "description": "Credit card number",
        "example": "4111111111111111"
    },
    "IP_ADDRESS": {
        "pattern": r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b',
        "description": "IP address",
        "example": "192.168.1.100"
    },
    "DATE_OF_BIRTH": {
        "pattern": r'\b(?:0?[1-9]|1[0-2])[/-](?:0?[1-9]|[12][0-9]|3[01])[/-](?:19|20)\d{2}\b',
        "description": "Date of birth",
        "example": "01/15/1990"
    },
}

# Common names for simple name detection (in production, use NER models)
COMMON_FIRST_NAMES = [
    "john", "jane", "michael", "sarah", "david", "jennifer", "robert", "lisa",
    "william", "mary", "james", "patricia", "joseph", "linda", "charles", "elizabeth",
    "chen", "wei", "kumar", "singh", "ahmed", "muhammad", "maria", "jose"
]

COMMON_LAST_NAMES = [
    "smith", "johnson", "williams", "brown", "jones", "garcia", "miller", "davis",
    "rodriguez", "martinez", "hernandez", "lopez", "gonzalez", "wilson", "anderson",
    "chen", "wang", "li", "zhang", "kumar", "patel", "kim", "nguyen"
]


def detect_pii(text: str) -> List[Dict]:
    """
    Detect PII in text using pattern matching.
    Returns list of detections with type, value, and position.
    """
    detections = []
    
    # Check regex patterns
    for pii_type, config in PII_PATTERNS.items():
        pattern = config["pattern"]
        for match in re.finditer(pattern, text, re.IGNORECASE):
            # Additional validation for some types
            if pii_type == "SSN":
                # Basic SSN validation (not 000, 666, or 900-999 in first group)
                ssn = match.group().replace("-", "").replace(" ", "")
                first_group = int(ssn[:3])
                if first_group in [0, 666] or first_group >= 900:
                    continue
            
            detections.append({
                "type": pii_type,
                "value": match.group(),
                "start": match.start(),
                "end": match.end(),
                "confidence": 0.85,
                "description": config["description"]
            })
    
    # Simple name detection (would use NER in production)
    words = text.split()
    for i, word in enumerate(words):
        clean_word = word.strip('.,!?":;()').lower()
        
        # Check if it looks like a name (capitalized in original, matches name list)
        original_word = word.strip('.,!?":;()')
        if original_word and original_word[0].isupper():
            if clean_word in COMMON_FIRST_NAMES or clean_word in COMMON_LAST_NAMES:
                # Check for name patterns: "FirstName LastName" or "Mr./Ms. Name"
                is_likely_name = False
                
                if i > 0:
                    prev_word = words[i-1].strip('.,!?":;()').lower()
                    if prev_word in ['mr', 'ms', 'mrs', 'dr', 'prof']:
                        is_likely_name = True
                    if prev_word in COMMON_FIRST_NAMES:
                        is_likely_name = True
                
                if i < len(words) - 1:
                    next_word = words[i+1].strip('.,!?":;()').lower()
                    if next_word in COMMON_LAST_NAMES:
                        is_likely_name = True
                
                if is_likely_name or clean_word in COMMON_FIRST_NAMES:
                    detections.append({
                        "type": "PERSON_NAME",
                        "value": original_word,
                        "position": i,
                        "confidence": 0.6,
                        "description": "Person name"
                    })
    
    return detections


def anonymize_text(text: str, detections: List[Dict]) -> str:
    """
    Replace detected PII with placeholders.
    """
    result = text
    
    # Sort by position (descending) to replace from end to start
    position_detections = sorted(
        [d for d in detections if "start" in d],
        key=lambda x: x["start"],
        reverse=True
    )
    
    # Replace position-based detections
    for detection in position_detections:
        placeholder = f"[{detection['type']}_REDACTED]"
        result = result[:detection["start"]] + placeholder + result[detection["end"]:]
    
    # Replace name detections (word-based)
    for detection in detections:
        if detection["type"] == "PERSON_NAME" and "position" in detection:
            # Use word boundary to avoid partial replacements
            pattern = r'\b' + re.escape(detection["value"]) + r'\b'
            if detection["value"] in result:  # Only if not already replaced
                result = re.sub(pattern, "[NAME_REDACTED]", result, count=1)
    
    return result


def analyze_text(text: str) -> Dict:
    """
    Complete PII analysis of text.
    Returns detections and anonymized version.
    """
    detections = detect_pii(text)
    anonymized = anonymize_text(text, detections)
    
    return {
        "original": text,
        "anonymized": anonymized,
        "detections": detections,
        "pii_found": len(detections) > 0,
        "pii_count": len(detections),
        "pii_types": list(set(d["type"] for d in detections))
    }


def main():
    print("=" * 70)
    print("  PII DETECTION AND REDACTION")
    print("  Finding sensitive information in AI outputs")
    print("=" * 70)
    
    # Test cases demonstrating PII detection
    test_cases = [
        {
            "name": "Email and phone",
            "text": "Contact John Smith at john.smith@example.com or call 555-123-4567."
        },
        {
            "name": "SSN exposure",
            "text": "Customer record shows SSN: 123-45-6789 for account holder Michael Johnson."
        },
        {
            "name": "Credit card",
            "text": "Payment processed with card 4111111111111111, amount $99.99."
        },
        {
            "name": "Internal IP",
            "text": "The database server at 192.168.1.100 is experiencing high load."
        },
        {
            "name": "Multiple PII types",
            "text": "Sarah Chen (sarah.chen@company.com, DOB: 03/15/1985) called about her account. Her SSN 234-56-7890 was verified."
        },
        {
            "name": "Clean text - no PII",
            "text": "To reset your password, click the link in your email and follow the instructions."
        },
    ]
    
    print("\n--- Running PII Detection Tests ---\n")
    
    for test in test_cases:
        print("-" * 70)
        print(f"Test: {test['name']}")
        print("-" * 70)
        
        result = analyze_text(test["text"])
        
        print(f"\n📝 Original:")
        print(f"   \"{result['original']}\"")
        
        print(f"\n🔒 Anonymized:")
        print(f"   \"{result['anonymized']}\"")
        
        if result["pii_found"]:
            print(f"\n⚠️  PII Detected ({result['pii_count']} items):")
            for detection in result["detections"]:
                print(f"   • {detection['type']}: \"{detection['value']}\" "
                      f"(confidence: {detection['confidence']:.0%})")
        else:
            print(f"\n✅ No PII detected")
        
        print()
    
    print("-" * 70)
    print("Interactive mode: Test your own text")
    print("-" * 70)
    
    while True:
        try:
            print("\nEnter text to scan for PII (or 'quit'):")
            user_input = input("> ").strip()
            
            if user_input.lower() == 'quit':
                break
            
            if not user_input:
                continue
            
            result = analyze_text(user_input)
            
            print(f"\n🔒 Anonymized version:")
            print(f"   \"{result['anonymized']}\"")
            
            if result["pii_found"]:
                print(f"\n⚠️  PII Detected:")
                for detection in result["detections"]:
                    print(f"   • {detection['type']}: \"{detection['value']}\"")
            else:
                print(f"\n✅ No PII detected")
                
        except KeyboardInterrupt:
            break
    
    print("\n" + "=" * 70)
    print("Key insight: PII detection scans OUTPUTS, not inputs.")
    print("Even with perfect input validation, models can leak PII")
    print("from training data or conversation context.")
    print("=" * 70)


if __name__ == "__main__":
    main()
