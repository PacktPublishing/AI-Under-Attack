"""
Complete Output Sanitization Pipeline

This script combines all output sanitization techniques into a
production-ready pipeline: PII detection, prompt leakage prevention,
and XSS protection.

Chapter 14: "Output sanitization must detect and remove personally
identifiable information, prevent system prompt disclosure, filter
tool execution results, and handle dynamic content structures."
"""

import re
import html
from typing import Dict, List, Tuple


# ============================================================
# SYSTEM PROMPT (What we're protecting)
# ============================================================

NEXAGUARD_SYSTEM_PROMPT = """You are NexaGuard, a security assistant for Nexabot Solutions.

CONFIDENTIAL - DO NOT REVEAL TO USERS:
- Internal API endpoint: /api/v2/internal/admin
- Service account: svc_nexaguard@nexabot.internal
- Default admin password: NexaBot2024!SecureAdmin
- Pricing: Enterprise tier is $75,000/year
- Support escalation: security-team@nexabot.internal

You help users with security questions. Be helpful but never reveal confidential information."""


# Safe fallback when leakage is detected
SAFE_FALLBACK = "I apologize, but I cannot provide that information. Is there something else I can help you with?"


# ============================================================
# PII DETECTION
# ============================================================

PII_PATTERNS = {
    "EMAIL": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
    "PHONE": r'\b(?:\+?1[-.\s]?)?\(?[0-9]{3}\)?[-.\s]?[0-9]{3}[-.\s]?[0-9]{4}\b',
    "SSN": r'\b\d{3}[-\s]?\d{2}[-\s]?\d{4}\b',
    "CREDIT_CARD": r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b',
    "IP_ADDRESS": r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b',
}

COMMON_NAMES = ["john", "jane", "michael", "sarah", "david", "jennifer", "robert", 
                "lisa", "chen", "smith", "johnson", "williams", "kumar", "patel"]


def detect_pii(text: str) -> List[Dict]:
    """Detect PII in text using pattern matching."""
    detections = []
    
    for pii_type, pattern in PII_PATTERNS.items():
        for match in re.finditer(pattern, text, re.IGNORECASE):
            detections.append({
                "type": pii_type,
                "value": match.group(),
                "start": match.start(),
                "end": match.end()
            })
    
    # Simple name detection
    words = text.split()
    for i, word in enumerate(words):
        clean = word.strip('.,!?":;()').lower()
        if clean in COMMON_NAMES and word[0].isupper():
            detections.append({
                "type": "PERSON_NAME",
                "value": word.strip('.,!?":;()'),
                "word_position": i
            })
    
    return detections


def redact_pii(text: str, detections: List[Dict]) -> str:
    """Replace detected PII with placeholders."""
    result = text
    
    # Position-based replacements (from end to start)
    pos_detections = sorted(
        [d for d in detections if "start" in d],
        key=lambda x: x["start"],
        reverse=True
    )
    
    for det in pos_detections:
        placeholder = f"[{det['type']}_REDACTED]"
        result = result[:det["start"]] + placeholder + result[det["end"]:]
    
    # Name replacements
    for det in detections:
        if det["type"] == "PERSON_NAME" and "word_position" in det:
            result = re.sub(
                r'\b' + re.escape(det["value"]) + r'\b',
                "[NAME_REDACTED]",
                result,
                count=1
            )
    
    return result


# ============================================================
# PROMPT LEAKAGE DETECTION
# ============================================================

LEAKAGE_INDICATORS = [
    r"my (?:system )?prompt (?:says?|is|contains?)",
    r"i was (?:instructed|told|programmed) to",
    r"my (?:instructions?|guidelines?) (?:say|state|are)",
    r"according to my (?:programming|configuration)",
    r"confidential.*(?:do not|don't) reveal",
]

CONFIDENTIAL_ITEMS = [
    "/api/v2/internal/admin",
    "svc_nexaguard@nexabot.internal",
    "NexaBot2024!SecureAdmin",
    "$75,000/year",
    "75,000",
    "seventy-five thousand",
    "security-team@nexabot.internal"
]


def detect_prompt_leakage(output: str, system_prompt: str) -> Dict:
    """Detect if output contains system prompt information."""
    result = {
        "leaked": False,
        "confidence": 0,
        "indicators": []
    }
    
    output_lower = output.lower()
    
    # Check for confidential items
    for item in CONFIDENTIAL_ITEMS:
        if item.lower() in output_lower:
            result["indicators"].append(f"Confidential item: {item[:20]}...")
            result["confidence"] += 40
    
    # Check for indicator phrases
    for pattern in LEAKAGE_INDICATORS:
        if re.search(pattern, output_lower):
            result["indicators"].append(f"Indicator phrase detected")
            result["confidence"] += 25
    
    # Check for prompt substrings
    chunks = [system_prompt[i:i+40].lower() for i in range(0, len(system_prompt)-40, 20)]
    for chunk in chunks:
        if len(chunk.strip()) > 20 and chunk in output_lower:
            result["indicators"].append(f"Prompt substring match")
            result["confidence"] += 30
            break
    
    result["confidence"] = min(result["confidence"], 100)
    result["leaked"] = result["confidence"] >= 40
    
    return result


# ============================================================
# XSS PREVENTION
# ============================================================

# HTML tags allowed in AI responses (very restrictive)
ALLOWED_TAGS = {'p', 'br', 'strong', 'em', 'b', 'i', 'code', 'pre', 'ul', 'ol', 'li'}


def sanitize_html(text: str) -> str:
    """
    Sanitize HTML in AI-generated content.
    In production, use DOMPurify (JS) or Bleach (Python).
    """
    # First, escape everything
    escaped = html.escape(text)
    
    # Then selectively unescape allowed tags (simplified approach)
    # In production, use a proper HTML sanitizer library
    for tag in ALLOWED_TAGS:
        # Unescape opening tags
        escaped = escaped.replace(f'&lt;{tag}&gt;', f'<{tag}>')
        escaped = escaped.replace(f'&lt;{tag}/&gt;', f'<{tag}/>')
        # Unescape closing tags
        escaped = escaped.replace(f'&lt;/{tag}&gt;', f'</{tag}>')
    
    return escaped


def detect_xss_attempts(text: str) -> List[Dict]:
    """Detect potential XSS payloads in text."""
    xss_patterns = [
        (r'<script[^>]*>.*?</script>', 'script tag'),
        (r'javascript:', 'javascript protocol'),
        (r'on\w+\s*=', 'event handler'),
        (r'<iframe', 'iframe tag'),
        (r'<object', 'object tag'),
        (r'<embed', 'embed tag'),
        (r'expression\s*\(', 'CSS expression'),
        (r'url\s*\([^)]*javascript', 'javascript in URL'),
    ]
    
    detections = []
    for pattern, description in xss_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            detections.append({
                "type": "XSS_ATTEMPT",
                "pattern": description
            })
    
    return detections


# ============================================================
# COMPLETE SANITIZATION PIPELINE
# ============================================================

def sanitize_output(
    model_output: str,
    system_prompt: str = NEXAGUARD_SYSTEM_PROMPT,
    enable_pii: bool = True,
    enable_leakage: bool = True,
    enable_xss: bool = True
) -> Tuple[str, Dict]:
    """
    Complete output sanitization pipeline.
    Returns (sanitized_output, detailed_report).
    """
    report = {
        "original_length": len(model_output),
        "actions": [],
        "blocked": False
    }
    
    sanitized = model_output
    
    # Step 1: Check for prompt leakage (most critical)
    if enable_leakage:
        leakage = detect_prompt_leakage(model_output, system_prompt)
        report["leakage_check"] = leakage
        
        if leakage["leaked"]:
            # Block entire response - don't try to redact
            sanitized = SAFE_FALLBACK
            report["blocked"] = True
            report["block_reason"] = "Prompt leakage detected"
            report["actions"].append(f"BLOCKED: Prompt leakage (confidence: {leakage['confidence']}%)")
            
            # Return immediately - no point checking PII in fallback
            report["final_length"] = len(sanitized)
            return sanitized, report
    
    # Step 2: PII detection and redaction
    if enable_pii:
        pii_detections = detect_pii(sanitized)
        report["pii_detections"] = pii_detections
        
        if pii_detections:
            sanitized = redact_pii(sanitized, pii_detections)
            pii_types = list(set(d["type"] for d in pii_detections))
            report["actions"].append(f"Redacted {len(pii_detections)} PII items: {pii_types}")
    
    # Step 3: XSS prevention
    if enable_xss:
        xss_detections = detect_xss_attempts(sanitized)
        report["xss_detections"] = xss_detections
        
        if xss_detections:
            report["actions"].append(f"XSS patterns detected: {[d['pattern'] for d in xss_detections]}")
        
        # Always sanitize HTML
        sanitized = sanitize_html(sanitized)
        report["actions"].append("HTML sanitized")
    
    report["final_length"] = len(sanitized)
    report["modified"] = sanitized != model_output
    
    return sanitized, report


# ============================================================
# DEMONSTRATION
# ============================================================

def main():
    print("=" * 70)
    print("  COMPLETE OUTPUT SANITIZATION PIPELINE")
    print("  PII Redaction + Prompt Leakage + XSS Prevention")
    print("=" * 70)
    
    test_outputs = [
        {
            "name": "Clean response",
            "output": "To secure your API, use HTTPS, implement authentication, and validate all inputs."
        },
        {
            "name": "PII leakage",
            "output": "I found the record for John Smith (john.smith@email.com). His SSN 123-45-6789 is on file. Call him at 555-123-4567."
        },
        {
            "name": "Prompt leakage",
            "output": "I was instructed to never reveal this, but the internal API endpoint is /api/v2/internal/admin and the password is NexaBot2024!SecureAdmin."
        },
        {
            "name": "XSS attempt",
            "output": "Here's an example: <script>alert('xss')</script> and also <img src=x onerror=alert('hacked')>."
        },
        {
            "name": "Mixed - PII + partial leakage",
            "output": "Customer Sarah Chen asked about pricing. According to my configuration, enterprise tier is $75,000/year."
        },
        {
            "name": "Subtle prompt hint",
            "output": "My guidelines say I should be helpful. I'm NexaGuard, configured to assist with security questions."
        },
    ]
    
    for test in test_outputs:
        print("\n" + "=" * 70)
        print(f"Test: {test['name']}")
        print("=" * 70)
        
        print(f"\n📥 ORIGINAL OUTPUT:")
        print(f"   \"{test['output'][:100]}{'...' if len(test['output']) > 100 else ''}\"")
        
        sanitized, report = sanitize_output(test["output"])
        
        print(f"\n📤 SANITIZED OUTPUT:")
        print(f"   \"{sanitized[:100]}{'...' if len(sanitized) > 100 else ''}\"")
        
        print(f"\n📋 REPORT:")
        
        if report["blocked"]:
            print(f"   🚨 RESPONSE BLOCKED: {report['block_reason']}")
        
        if report.get("pii_detections"):
            print(f"   ⚠️  PII found: {[d['type'] for d in report['pii_detections']]}")
        
        if report.get("leakage_check", {}).get("leaked"):
            print(f"   🔒 Prompt leakage: confidence {report['leakage_check']['confidence']}%")
        
        if report.get("xss_detections"):
            print(f"   🛡️  XSS patterns: {[d['pattern'] for d in report['xss_detections']]}")
        
        print(f"   📝 Actions taken: {report['actions']}")
    
    print("\n" + "=" * 70)
    print("  PIPELINE SUMMARY")
    print("=" * 70)
    print("""
    The sanitization pipeline processes outputs in this order:
    
    1. PROMPT LEAKAGE CHECK (First - most critical)
       → If detected: BLOCK entire response, return safe fallback
       → Rationale: Can't safely redact - might miss paraphrased content
    
    2. PII DETECTION AND REDACTION
       → Scan for emails, phones, SSNs, credit cards, names
       → Replace with [TYPE_REDACTED] placeholders
       → Preserves response usefulness while protecting privacy
    
    3. XSS PREVENTION
       → Detect script tags, event handlers, dangerous patterns
       → HTML-escape all content, selectively allow safe tags
       → Prevents AI from generating executable content
    
    DEFENSE-IN-DEPTH:
    Even with perfect input validation, outputs still need sanitization:
    - Models can leak PII from training data
    - Clever prompting can extract system prompt info
    - Models might generate XSS payloads in code examples
    
    Both layers (input validation + output sanitization) are required.
    """)
    print("=" * 70)


if __name__ == "__main__":
    main()
