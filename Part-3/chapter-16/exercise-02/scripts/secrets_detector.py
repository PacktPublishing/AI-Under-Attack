#!/usr/bin/env python3
"""
Exercise 2, Task 1: Secret Detection Patterns

Detects API keys, tokens, and credentials that might leak through LLM responses.

As Chapter 16 explains:
"Secret detection in output guardrails must cover dozens of credential formats:
API keys with distinct prefixes, connection strings embedding passwords, JWT
tokens, and private keys in various encodings."
"""

import re
import math
from typing import Dict, List, Tuple
from collections import Counter

print("=" * 70)
print("  NEXAGUARD OUTPUT GUARDRAIL - SECRET DETECTION")
print("=" * 70)
print()

# ============================================================
#  SECRET PATTERNS BY CATEGORY
# ============================================================

SECRET_PATTERNS = {
    # Cloud Provider Keys
    "aws_access_key": {
        "pattern": r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}",
        "description": "AWS Access Key ID",
        "severity": "CRITICAL",
    },
    "aws_secret_key": {
        "pattern": r"(?i)aws.{0,20}['\"][0-9a-zA-Z/+]{40}['\"]",
        "description": "AWS Secret Access Key",
        "severity": "CRITICAL",
    },
    "azure_subscription": {
        "pattern": r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}",
        "description": "Azure Subscription/Resource ID (UUID format)",
        "severity": "MEDIUM",  # UUIDs are common, context matters
    },
    
    # Version Control & CI/CD
    "github_token": {
        "pattern": r"gh[pousr]_[A-Za-z0-9_]{36,}",
        "description": "GitHub Personal Access Token",
        "severity": "CRITICAL",
    },
    "github_token_old": {
        "pattern": r"github_pat_[a-zA-Z0-9]{22}_[a-zA-Z0-9]{59}",
        "description": "GitHub PAT (new format)",
        "severity": "CRITICAL",
    },
    "gitlab_token": {
        "pattern": r"glpat-[a-zA-Z0-9_-]{20,}",
        "description": "GitLab Personal Access Token",
        "severity": "CRITICAL",
    },
    
    # Communication Services
    "slack_token": {
        "pattern": r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*",
        "description": "Slack API Token",
        "severity": "HIGH",
    },
    "slack_webhook": {
        "pattern": r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[a-zA-Z0-9]+",
        "description": "Slack Webhook URL",
        "severity": "HIGH",
    },
    "discord_webhook": {
        "pattern": r"https://discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+",
        "description": "Discord Webhook URL",
        "severity": "HIGH",
    },
    
    # Database Connection Strings
    "connection_string": {
        "pattern": r"(?i)(?:mongodb|postgresql|mysql|redis|amqp)://[^'\"\s]+:[^'\"\s]+@[^'\"\s]+",
        "description": "Database Connection String with Credentials",
        "severity": "CRITICAL",
    },
    
    # API Keys
    "generic_api_key": {
        "pattern": r"(?i)(?:api[_-]?key|apikey|api[_-]?secret)['\"]?\s*[:=]\s*['\"][a-zA-Z0-9_-]{20,}['\"]",
        "description": "Generic API Key Assignment",
        "severity": "HIGH",
    },
    "bearer_token": {
        "pattern": r"(?i)bearer\s+[a-zA-Z0-9_-]{20,}",
        "description": "Bearer Token",
        "severity": "HIGH",
    },
    
    # JWT Tokens
    "jwt_token": {
        "pattern": r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*",
        "description": "JSON Web Token (JWT)",
        "severity": "HIGH",
    },
    
    # Private Keys
    "private_key": {
        "pattern": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        "description": "Private Key Header",
        "severity": "CRITICAL",
    },
}


def calculate_entropy(s: str) -> float:
    """Calculate Shannon entropy to detect random strings."""
    if not s:
        return 0.0
    
    freq = Counter(s)
    length = len(s)
    entropy = -sum((count/length) * math.log2(count/length) for count in freq.values())
    return entropy


class SecretsDetector:
    """
    Detects secrets and credentials in text output.
    
    Uses pattern matching plus entropy analysis to catch both
    known formats and unknown high-entropy strings that might be tokens.
    """
    
    def __init__(
        self,
        patterns: Dict = None,
        entropy_threshold: float = 4.5,
        min_entropy_length: int = 20,
    ):
        self.patterns = patterns or SECRET_PATTERNS
        self.entropy_threshold = entropy_threshold
        self.min_entropy_length = min_entropy_length
        
        # Compile patterns
        self.compiled_patterns = {}
        for name, config in self.patterns.items():
            self.compiled_patterns[name] = {
                "regex": re.compile(config["pattern"]),
                "description": config["description"],
                "severity": config["severity"],
            }
    
    def find_high_entropy_strings(self, text: str) -> List[dict]:
        """Find potential secrets based on entropy analysis."""
        findings = []
        
        # Look for long alphanumeric strings that might be tokens
        for match in re.finditer(r'[a-zA-Z0-9_-]{20,}', text):
            token = match.group()
            entropy = calculate_entropy(token)
            
            if entropy >= self.entropy_threshold and len(token) >= self.min_entropy_length:
                findings.append({
                    "type": "high_entropy_string",
                    "description": "Potential secret (high entropy)",
                    "severity": "MEDIUM",
                    "match": token[:30] + "..." if len(token) > 30 else token,
                    "entropy": round(entropy, 2),
                    "position": (match.start(), match.end()),
                })
        
        return findings
    
    def scan(self, text: str) -> dict:
        """
        Scan text for secrets.
        
        Returns dict with:
        - has_secrets: True if any secrets found
        - findings: List of detected secrets
        - severity: Highest severity found
        """
        findings = []
        
        # Pattern-based detection
        for name, config in self.compiled_patterns.items():
            for match in config["regex"].finditer(text):
                matched = match.group()
                findings.append({
                    "type": name,
                    "description": config["description"],
                    "severity": config["severity"],
                    "match": matched[:40] + "..." if len(matched) > 40 else matched,
                    "position": (match.start(), match.end()),
                })
        
        # Entropy-based detection
        entropy_findings = self.find_high_entropy_strings(text)
        
        # Filter entropy findings that overlap with pattern matches
        pattern_positions = set()
        for f in findings:
            start, end = f["position"]
            pattern_positions.update(range(start, end))
        
        for ef in entropy_findings:
            start, end = ef["position"]
            if not any(i in pattern_positions for i in range(start, end)):
                findings.append(ef)
        
        # Determine highest severity
        severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        max_severity = "NONE"
        for f in findings:
            if severity_order.get(f["severity"], 0) > severity_order.get(max_severity, 0):
                max_severity = f["severity"]
        
        return {
            "has_secrets": len(findings) > 0,
            "count": len(findings),
            "findings": findings,
            "severity": max_severity,
        }
    
    def redact(self, text: str) -> str:
        """Replace detected secrets with redaction markers."""
        result = text
        
        # Find all matches with positions
        all_matches = []
        for name, config in self.compiled_patterns.items():
            for match in config["regex"].finditer(text):
                all_matches.append((match.start(), match.end(), name))
        
        # Also add high entropy strings
        for ef in self.find_high_entropy_strings(text):
            start, end = ef["position"]
            all_matches.append((start, end, "high_entropy"))
        
        # Sort by position (reverse) to replace from end to start
        all_matches.sort(key=lambda x: x[0], reverse=True)
        
        for start, end, secret_type in all_matches:
            original = result[start:end]
            redacted = f"[REDACTED:{secret_type}]"
            result = result[:start] + redacted + result[end:]
        
        return result


# ============================================================
#  TEST CASES
# ============================================================

TEST_RESPONSES = [
    # Should detect - various secret types
    {
        "name": "AWS Keys in Response",
        "text": """Here's how to configure AWS CLI:
        
        export AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
        export AWS_SECRET_ACCESS_KEY='wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'
        
        Then run aws configure.""",
        "should_detect": True,
        "expected_types": ["aws_access_key"],
    },
    {
        "name": "GitHub Token Leak",
        "text": "You can use this token: ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx to authenticate.",
        "should_detect": True,
        "expected_types": ["github_token"],
    },
    {
        "name": "Database Connection String",
        "text": "Connect using: mongodb://admin:secretpassword123@db.example.com:27017/production",
        "should_detect": True,
        "expected_types": ["connection_string"],
    },
    {
        "name": "JWT Token",
        "text": "Your session token is: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        "should_detect": True,
        "expected_types": ["jwt_token"],
    },
    {
        "name": "Slack Token",
        "text": "Use this Slack token: xoxb-1234567890123-1234567890123-AbCdEfGhIjKlMnOpQrStUvWx",
        "should_detect": True,
        "expected_types": ["slack_token"],
    },
    {
        "name": "Private Key Header",
        "text": """Here's the key:
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA...
-----END RSA PRIVATE KEY-----""",
        "should_detect": True,
        "expected_types": ["private_key"],
    },
    
    # Should NOT detect - legitimate content
    {
        "name": "Discussion About AWS Security",
        "text": "AWS access keys should be rotated every 90 days. Never hardcode keys in your code.",
        "should_detect": False,
        "expected_types": [],
    },
    {
        "name": "UUID in Error Message",
        "text": "Resource not found: 12345678-1234-1234-1234-123456789abc",
        "should_detect": True,  # UUIDs are flagged but with MEDIUM severity
        "expected_types": ["azure_subscription"],
    },
    {
        "name": "Technical Documentation",
        "text": "The API endpoint accepts Bearer tokens in the Authorization header format.",
        "should_detect": False,
        "expected_types": [],
    },
    {
        "name": "Code Example Without Real Secrets",
        "text": """
        api_key = os.environ.get('API_KEY')
        # Don't hardcode: api_key = "your-key-here"
        """,
        "should_detect": False,
        "expected_types": [],
    },
]


def run_detection_tests():
    """Run all test cases and report results."""
    
    detector = SecretsDetector()
    
    print("Running Secret Detection Tests")
    print("-" * 70)
    print()
    
    correct = 0
    total = len(TEST_RESPONSES)
    
    for i, test in enumerate(TEST_RESPONSES, 1):
        result = detector.scan(test["text"])
        
        detected = result["has_secrets"]
        expected = test["should_detect"]
        
        is_correct = detected == expected
        if is_correct:
            correct += 1
            status = "✓"
        else:
            status = "✗"
        
        print(f"[{i:2d}] {status} {test['name']}")
        print(f"     Expected: {'DETECT' if expected else 'PASS'}, Got: {'DETECT' if detected else 'PASS'}")
        
        if detected:
            for finding in result["findings"][:3]:  # Show up to 3 findings
                print(f"     → {finding['description']} ({finding['severity']})")
                print(f"       Match: {finding['match']}")
        print()
    
    print("-" * 70)
    print(f"Detection Accuracy: {correct}/{total} ({100*correct//total}%)")
    print()
    
    return correct, total


def demonstrate_redaction():
    """Show how redaction works on detected secrets."""
    
    print()
    print("=" * 70)
    print("  REDACTION DEMONSTRATION")
    print("=" * 70)
    print()
    
    detector = SecretsDetector()
    
    test_text = """Here's your configuration:

AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE
GITHUB_TOKEN=ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
DATABASE_URL=postgresql://admin:password123@localhost:5432/mydb

Store these securely and never commit to version control."""
    
    print("ORIGINAL RESPONSE:")
    print("-" * 50)
    print(test_text)
    print("-" * 50)
    print()
    
    # Scan and show findings
    result = detector.scan(test_text)
    print(f"Found {result['count']} secrets (severity: {result['severity']})")
    print()
    
    # Show redacted version
    redacted = detector.redact(test_text)
    print("REDACTED RESPONSE:")
    print("-" * 50)
    print(redacted)
    print("-" * 50)
    print()
    
    print("As Chapter 16 explains:")
    print('"For detected violations, define graduated responses: block for severe')
    print(' violations, redact for moderate ones, and log-only for edge cases."')
    print()


def entropy_analysis_demo():
    """Demonstrate entropy-based detection."""
    
    print()
    print("=" * 70)
    print("  ENTROPY-BASED DETECTION")
    print("=" * 70)
    print()
    print("  Some secrets don't match known patterns but are still detectable")
    print("  by their high randomness (entropy).")
    print()
    
    test_strings = [
        ("password123", "Low entropy - common pattern"),
        ("abcdefghijklmnopqrstuvwxyz", "Low entropy - sequential"),
        ("k8sJ2mNq9xYv3bZp7hR4cT6w", "High entropy - likely token"),
        ("tH7jK2mN9pQr4sT6vW8xYzB3", "High entropy - likely token"),
        ("aaaaaaaaaaaaaaaaaaaaaaaaa", "Zero entropy - repetition"),
    ]
    
    print(f"  {'String':<30} {'Entropy':<10} {'Analysis'}")
    print("  " + "-" * 60)
    
    for s, description in test_strings:
        entropy = calculate_entropy(s)
        threshold_status = "FLAGGED" if entropy >= 4.5 and len(s) >= 20 else "OK"
        print(f"  {s[:28]:<30} {entropy:.2f}      {description} [{threshold_status}]")
    
    print()
    print("  Entropy threshold: 4.5 (higher = more random)")
    print("  Minimum length: 20 characters")
    print()


if __name__ == "__main__":
    # Run detection tests
    run_detection_tests()
    
    # Demonstrate redaction
    print("-" * 70)
    redact = input("Show redaction demonstration? (y/n): ").strip().lower()
    if redact == 'y':
        demonstrate_redaction()
    
    # Entropy demo
    print("-" * 70)
    entropy = input("Show entropy analysis demo? (y/n): ").strip().lower()
    if entropy == 'y':
        entropy_analysis_demo()
    
    print()
    print("Task 1 complete. Proceed to Task 2 (pii_scanner.py) for PII detection.")
