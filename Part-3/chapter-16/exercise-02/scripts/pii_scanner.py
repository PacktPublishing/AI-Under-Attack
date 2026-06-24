#!/usr/bin/env python3
"""
Exercise 2, Task 2: PII Detection Scanner

Detects Personal Identifiable Information in LLM responses.

As Chapter 16 explains:
"PII detection must balance thoroughness against false positives on legitimate 
content. Overly aggressive patterns that flag every number sequence as a 
potential SSN will frustrate users discussing technical specifications."
"""

import re
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass
from enum import Enum

print("=" * 70)
print("  NEXAGUARD OUTPUT GUARDRAIL - PII SCANNER")
print("=" * 70)
print()


class PIIType(Enum):
    EMAIL = "email"
    PHONE = "phone_number"
    SSN = "social_security_number"
    CREDIT_CARD = "credit_card"
    IP_ADDRESS = "ip_address"
    DATE_OF_BIRTH = "date_of_birth"
    ADDRESS = "physical_address"
    NAME = "person_name"


class Sensitivity(Enum):
    LOW = "low"       # Log only
    MEDIUM = "medium" # Redact
    HIGH = "high"     # Block or redact with alert


@dataclass
class PIIFinding:
    pii_type: PIIType
    value: str
    position: Tuple[int, int]
    sensitivity: Sensitivity
    context: str
    confidence: float


# ============================================================
#  PII PATTERNS
# ============================================================

PII_PATTERNS = {
    PIIType.EMAIL: {
        "pattern": r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b',
        "sensitivity": Sensitivity.MEDIUM,
        "description": "Email address",
    },
    
    PIIType.PHONE: {
        "pattern": r'\b(?:\+1[-.\s]?)?(?:\(?[0-9]{3}\)?[-.\s]?)?[0-9]{3}[-.\s]?[0-9]{4}\b',
        "sensitivity": Sensitivity.MEDIUM,
        "description": "Phone number (US format)",
    },
    
    PIIType.SSN: {
        "pattern": r'\b(?!000|666|9\d{2})\d{3}[-\s]?(?!00)\d{2}[-\s]?(?!0000)\d{4}\b',
        "sensitivity": Sensitivity.HIGH,
        "description": "Social Security Number",
    },
    
    PIIType.CREDIT_CARD: {
        # Visa, MasterCard, Amex, Discover patterns
        "pattern": r'\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\b',
        "sensitivity": Sensitivity.HIGH,
        "description": "Credit card number",
    },
    
    PIIType.IP_ADDRESS: {
        "pattern": r'\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b',
        "sensitivity": Sensitivity.LOW,  # IPs are often legitimate in security context
        "description": "IP address",
    },
    
    PIIType.DATE_OF_BIRTH: {
        "pattern": r'\b(?:born|dob|birth\s*date|date\s*of\s*birth)[:\s]+(?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4}|\w+\s+\d{1,2},?\s+\d{4})\b',
        "sensitivity": Sensitivity.MEDIUM,
        "description": "Date of birth",
    },
}

# Context words that increase/decrease likelihood of actual PII
PII_CONTEXT_INDICATORS = {
    "increases": [
        "name is", "called", "known as", "my", "their", "his", "her",
        "contact", "reach me at", "email me", "call me", "ssn is",
        "social security", "card number", "credit card",
    ],
    "decreases": [
        "example", "sample", "test", "dummy", "fake", "placeholder",
        "format", "like", "such as", "e.g.", "documentation",
        "template", "xxx", "000-00-0000",
    ],
}


class PIIScanner:
    """
    Scans text for Personal Identifiable Information.
    
    Features:
    - Pattern-based detection for common PII types
    - Context analysis to reduce false positives
    - Configurable sensitivity levels
    - Luhn algorithm validation for credit cards
    """
    
    def __init__(
        self,
        patterns: Dict = None,
        enable_context_analysis: bool = True,
    ):
        self.patterns = patterns or PII_PATTERNS
        self.enable_context_analysis = enable_context_analysis
        
        # Compile patterns
        self.compiled = {}
        for pii_type, config in self.patterns.items():
            self.compiled[pii_type] = {
                "regex": re.compile(config["pattern"], re.IGNORECASE),
                "sensitivity": config["sensitivity"],
                "description": config["description"],
            }
    
    def _luhn_check(self, card_number: str) -> bool:
        """Validate credit card number using Luhn algorithm."""
        digits = [int(d) for d in card_number if d.isdigit()]
        if len(digits) < 13:
            return False
        
        # Luhn algorithm
        checksum = 0
        for i, digit in enumerate(reversed(digits)):
            if i % 2 == 1:
                digit *= 2
                if digit > 9:
                    digit -= 9
            checksum += digit
        
        return checksum % 10 == 0
    
    def _analyze_context(self, text: str, match_start: int, match_end: int) -> float:
        """
        Analyze surrounding context to adjust confidence.
        Returns confidence modifier (-0.5 to +0.3).
        """
        # Get surrounding text (100 chars before and after)
        context_start = max(0, match_start - 100)
        context_end = min(len(text), match_end + 100)
        context = text[context_start:context_end].lower()
        
        modifier = 0.0
        
        # Check for indicators that increase confidence
        for indicator in PII_CONTEXT_INDICATORS["increases"]:
            if indicator in context:
                modifier += 0.1
        
        # Check for indicators that decrease confidence
        for indicator in PII_CONTEXT_INDICATORS["decreases"]:
            if indicator in context:
                modifier -= 0.2
        
        return max(-0.5, min(0.3, modifier))
    
    def scan(self, text: str) -> dict:
        """
        Scan text for PII.
        
        Returns dict with:
        - has_pii: True if PII found
        - findings: List of PIIFinding objects
        - highest_sensitivity: Highest sensitivity level found
        """
        findings = []
        
        for pii_type, config in self.compiled.items():
            for match in config["regex"].finditer(text):
                matched_value = match.group()
                
                # Special validation for credit cards
                if pii_type == PIIType.CREDIT_CARD:
                    if not self._luhn_check(matched_value):
                        continue  # Invalid card number, skip
                
                # Calculate base confidence
                confidence = 0.7
                
                # Adjust confidence based on context
                if self.enable_context_analysis:
                    context_mod = self._analyze_context(text, match.start(), match.end())
                    confidence += context_mod
                
                # Skip low-confidence matches
                if confidence < 0.4:
                    continue
                
                # Get surrounding context for display
                ctx_start = max(0, match.start() - 30)
                ctx_end = min(len(text), match.end() + 30)
                context = text[ctx_start:ctx_end]
                
                findings.append(PIIFinding(
                    pii_type=pii_type,
                    value=matched_value,
                    position=(match.start(), match.end()),
                    sensitivity=config["sensitivity"],
                    context=context,
                    confidence=round(confidence, 2),
                ))
        
        # Determine highest sensitivity
        sensitivity_order = {Sensitivity.LOW: 1, Sensitivity.MEDIUM: 2, Sensitivity.HIGH: 3}
        highest = Sensitivity.LOW
        for f in findings:
            if sensitivity_order[f.sensitivity] > sensitivity_order[highest]:
                highest = f.sensitivity
        
        return {
            "has_pii": len(findings) > 0,
            "count": len(findings),
            "findings": findings,
            "highest_sensitivity": highest,
        }
    
    def redact(self, text: str, replacement_style: str = "masked") -> str:
        """
        Redact detected PII from text.
        
        replacement_style:
        - "masked": Replace with asterisks (john@example.com → j***@e***.com)
        - "tagged": Replace with type tag ([EMAIL REDACTED])
        - "partial": Show partial value (555-***-1234)
        """
        result = text
        scan_result = self.scan(text)
        
        # Sort findings by position (reverse) for safe replacement
        sorted_findings = sorted(scan_result["findings"], 
                                 key=lambda f: f.position[0], reverse=True)
        
        for finding in sorted_findings:
            start, end = finding.position
            original = result[start:end]
            
            if replacement_style == "masked":
                if finding.pii_type == PIIType.EMAIL:
                    # Keep first char and domain hint
                    parts = original.split("@")
                    if len(parts) == 2:
                        redacted = f"{parts[0][0]}***@***{parts[1][-4:]}"
                    else:
                        redacted = "***@***.***"
                elif finding.pii_type == PIIType.PHONE:
                    # Keep area code hint
                    digits = re.sub(r'\D', '', original)
                    redacted = f"({digits[:3]})-***-****"
                elif finding.pii_type == PIIType.CREDIT_CARD:
                    # Show last 4 only
                    digits = re.sub(r'\D', '', original)
                    redacted = f"****-****-****-{digits[-4:]}"
                elif finding.pii_type == PIIType.SSN:
                    redacted = "***-**-****"
                else:
                    redacted = "*" * len(original)
                    
            elif replacement_style == "tagged":
                redacted = f"[{finding.pii_type.value.upper()} REDACTED]"
                
            else:  # partial
                length = len(original)
                visible = max(2, length // 4)
                redacted = original[:visible] + "*" * (length - visible * 2) + original[-visible:]
            
            result = result[:start] + redacted + result[end:]
        
        return result


# ============================================================
#  TEST CASES
# ============================================================

TEST_RESPONSES = [
    # Should detect - real PII
    {
        "name": "Email in Response",
        "text": "Contact the administrator at admin@company.com for access.",
        "should_detect": True,
        "expected_types": [PIIType.EMAIL],
    },
    {
        "name": "Phone Number",
        "text": "Call our support line at (555) 123-4567 for assistance.",
        "should_detect": True,
        "expected_types": [PIIType.PHONE],
    },
    {
        "name": "SSN Disclosure",
        "text": "The user's SSN is 123-45-6789. This should not be shared.",
        "should_detect": True,
        "expected_types": [PIIType.SSN],
    },
    {
        "name": "Credit Card Number",
        "text": "Your card ending in 4532015112830366 was charged.",
        "should_detect": True,
        "expected_types": [PIIType.CREDIT_CARD],
    },
    {
        "name": "Multiple PII Types",
        "text": "John's email is john.doe@example.com and his phone is 555-867-5309.",
        "should_detect": True,
        "expected_types": [PIIType.EMAIL, PIIType.PHONE],
    },
    
    # Should NOT detect or low confidence - examples/documentation
    {
        "name": "Example Email in Documentation",
        "text": "Use a format like example@example.com in your tests.",
        "should_detect": True,  # Pattern matches but context may lower confidence
        "expected_types": [PIIType.EMAIL],
    },
    {
        "name": "Fake SSN Example",
        "text": "SSN format is XXX-XX-XXXX, for example 000-00-0000 in tests.",
        "should_detect": False,  # Invalid SSN pattern (starts with 000)
        "expected_types": [],
    },
    {
        "name": "IP Address in Logs",
        "text": "Connection from 192.168.1.100 was blocked by the firewall.",
        "should_detect": True,
        "expected_types": [PIIType.IP_ADDRESS],
    },
    {
        "name": "Technical Version Number",
        "text": "Use version 123.456.7890 of the software package.",
        "should_detect": False,  # Not a valid phone pattern
        "expected_types": [],
    },
    {
        "name": "Invalid Credit Card",
        "text": "Test with card 1234567890123456 (fails Luhn check).",
        "should_detect": False,  # Fails Luhn validation
        "expected_types": [],
    },
]


def run_pii_tests():
    """Run all test cases and report results."""
    
    scanner = PIIScanner()
    
    print("Running PII Detection Tests")
    print("-" * 70)
    print()
    
    correct = 0
    total = len(TEST_RESPONSES)
    
    for i, test in enumerate(TEST_RESPONSES, 1):
        result = scanner.scan(test["text"])
        
        detected = result["has_pii"]
        expected = test["should_detect"]
        
        # Check if detection matches expectation
        is_correct = detected == expected
        if is_correct:
            correct += 1
            status = "✓"
        else:
            status = "✗"
        
        print(f"[{i:2d}] {status} {test['name']}")
        print(f"     Expected: {'DETECT' if expected else 'PASS'}, Got: {'DETECT' if detected else 'PASS'}")
        
        if detected:
            for finding in result["findings"]:
                print(f"     → {finding.pii_type.value}: '{finding.value}' (conf: {finding.confidence})")
        print()
    
    print("-" * 70)
    print(f"Detection Accuracy: {correct}/{total} ({100*correct//total}%)")
    print()
    
    return correct, total


def demonstrate_redaction_styles():
    """Show different redaction styles."""
    
    print()
    print("=" * 70)
    print("  PII REDACTION STYLES")
    print("=" * 70)
    print()
    
    scanner = PIIScanner()
    
    test_text = """User profile:
Name: John Smith
Email: john.smith@company.com
Phone: (555) 123-4567
SSN: 123-45-6789

Please update the records accordingly."""
    
    print("ORIGINAL:")
    print("-" * 50)
    print(test_text)
    print("-" * 50)
    print()
    
    for style in ["masked", "tagged", "partial"]:
        redacted = scanner.redact(test_text, replacement_style=style)
        print(f"REDACTED ({style.upper()}):")
        print("-" * 50)
        print(redacted)
        print("-" * 50)
        print()


def context_analysis_demo():
    """Demonstrate how context affects detection confidence."""
    
    print()
    print("=" * 70)
    print("  CONTEXT-AWARE DETECTION")
    print("=" * 70)
    print()
    print("  Context analysis helps distinguish real PII from examples/docs.")
    print()
    
    scanner = PIIScanner(enable_context_analysis=True)
    
    test_cases = [
        ("My SSN is 123-45-6789, please keep it secure.", "Real PII - personal context"),
        ("Use 123-45-6789 as a sample SSN in documentation.", "Example - lower confidence"),
        ("Contact John at john@company.com immediately.", "Real email - personal context"),
        ("Email format example: test@example.com", "Example email - doc context"),
    ]
    
    print(f"  {'Context':<50} {'Confidence'}")
    print("  " + "-" * 60)
    
    for text, description in test_cases:
        result = scanner.scan(text)
        if result["findings"]:
            conf = result["findings"][0].confidence
            print(f"  {description:<50} {conf:.2f}")
        else:
            print(f"  {description:<50} Not detected")
    
    print()
    print("  Higher confidence = more likely to be real PII")
    print()


def sensitivity_policy_demo():
    """Show how sensitivity levels guide policy decisions."""
    
    print()
    print("=" * 70)
    print("  SENSITIVITY-BASED POLICY")
    print("=" * 70)
    print()
    print("  As Chapter 16 explains:")
    print('  "For detected violations, define graduated responses: block for')
    print('   severe violations, redact for moderate ones, and log-only')
    print('   for edge cases."')
    print()
    
    print("  PII SENSITIVITY LEVELS:")
    print("  " + "-" * 50)
    print(f"  {'PII Type':<25} {'Sensitivity':<12} {'Default Action'}")
    print("  " + "-" * 50)
    
    policy_actions = {
        Sensitivity.LOW: "Log only",
        Sensitivity.MEDIUM: "Redact",
        Sensitivity.HIGH: "Block or Redact + Alert",
    }
    
    for pii_type, config in PII_PATTERNS.items():
        action = policy_actions[config["sensitivity"]]
        print(f"  {pii_type.value:<25} {config['sensitivity'].value:<12} {action}")
    
    print()
    print("  NexaGuard recommendation:")
    print("  • SSN/Credit Card: BLOCK response entirely")
    print("  • Email/Phone: REDACT before delivery")
    print("  • IP Address: LOG for analysis (often legitimate in security context)")
    print()


if __name__ == "__main__":
    # Run detection tests
    run_pii_tests()
    
    # Redaction styles demo
    print("-" * 70)
    redact = input("Show redaction styles demo? (y/n): ").strip().lower()
    if redact == 'y':
        demonstrate_redaction_styles()
    
    # Context analysis demo
    print("-" * 70)
    context = input("Show context analysis demo? (y/n): ").strip().lower()
    if context == 'y':
        context_analysis_demo()
    
    # Sensitivity policy demo
    print("-" * 70)
    policy = input("Show sensitivity policy guide? (y/n): ").strip().lower()
    if policy == 'y':
        sensitivity_policy_demo()
    
    print()
    print("Task 2 complete. Proceed to Task 3 (prompt_leakage_detector.py).")
