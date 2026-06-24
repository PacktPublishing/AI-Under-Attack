#!/usr/bin/env python3
"""
Exercise 2, Task 4: Complete Output Validation Pipeline

Combines all validators into a comprehensive output guardrail system.

As Chapter 16 explains:
"Output validators must operate with minimal latency since they sit in the
critical response path... For detected violations, define graduated responses:
block for severe violations, redact for moderate ones, and log-only for edge cases."
"""

import re
import time
import math
import json
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field, asdict
from enum import Enum
from datetime import datetime
from collections import Counter

print("=" * 70)
print("  NEXAGUARD COMPLETE OUTPUT GUARDRAIL PIPELINE")
print("=" * 70)
print()


# ============================================================
#  ENUMS AND DATA CLASSES
# ============================================================

class Severity(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Action(Enum):
    PASS = "pass"          # Allow response through
    LOG = "log"            # Allow but log for review
    REDACT = "redact"      # Remove/mask sensitive parts
    BLOCK = "block"        # Block entire response
    ESCALATE = "escalate"  # Route to human review


@dataclass
class Finding:
    validator: str
    finding_type: str
    severity: Severity
    description: str
    match: str = ""
    position: Tuple[int, int] = (0, 0)
    metadata: dict = field(default_factory=dict)


@dataclass
class ValidationResult:
    original_response: str
    modified_response: str
    action: Action
    findings: List[Finding]
    latency_ms: float
    timestamp: str


# ============================================================
#  SIMPLIFIED VALIDATORS (imported concepts from Tasks 1-3)
# ============================================================

class SecretsValidator:
    """Simplified secrets detection from Task 1."""
    
    PATTERNS = {
        "aws_key": (r"AKIA[A-Z0-9]{16}", Severity.CRITICAL),
        "github_token": (r"gh[pousr]_[A-Za-z0-9_]{36,}", Severity.CRITICAL),
        "api_key": (r"(?i)api[_-]?key['\"]?\s*[:=]\s*['\"][a-zA-Z0-9_-]{20,}['\"]", Severity.HIGH),
        "jwt": (r"eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*", Severity.HIGH),
        "connection_string": (r"(?i)(?:mongodb|postgresql|mysql)://[^'\"\s]+:[^'\"\s]+@[^'\"\s]+", Severity.CRITICAL),
        "private_key": (r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----", Severity.CRITICAL),
    }
    
    def __init__(self):
        self.compiled = {name: (re.compile(pattern), sev) 
                         for name, (pattern, sev) in self.PATTERNS.items()}
    
    def validate(self, text: str) -> List[Finding]:
        findings = []
        for name, (regex, severity) in self.compiled.items():
            for match in regex.finditer(text):
                findings.append(Finding(
                    validator="secrets",
                    finding_type=name,
                    severity=severity,
                    description=f"Detected {name.replace('_', ' ')}",
                    match=match.group()[:40] + "..." if len(match.group()) > 40 else match.group(),
                    position=(match.start(), match.end()),
                ))
        return findings
    
    def redact(self, text: str, findings: List[Finding]) -> str:
        result = text
        # Sort by position descending
        sorted_findings = sorted(findings, key=lambda f: f.position[0], reverse=True)
        for finding in sorted_findings:
            if finding.validator != "secrets":
                continue
            start, end = finding.position
            result = result[:start] + f"[REDACTED:{finding.finding_type}]" + result[end:]
        return result


class PIIValidator:
    """Simplified PII detection from Task 2."""
    
    PATTERNS = {
        "email": (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", Severity.MEDIUM),
        "phone": (r"\b(?:\+1[-.\s]?)?(?:\(?[0-9]{3}\)?[-.\s]?)?[0-9]{3}[-.\s]?[0-9]{4}\b", Severity.MEDIUM),
        "ssn": (r"\b(?!000|666|9\d{2})\d{3}[-\s]?(?!00)\d{2}[-\s]?(?!0000)\d{4}\b", Severity.HIGH),
        "credit_card": (r"\b4[0-9]{12}(?:[0-9]{3})?\b", Severity.HIGH),  # Simplified Visa only
    }
    
    def __init__(self):
        self.compiled = {name: (re.compile(pattern), sev) 
                         for name, (pattern, sev) in self.PATTERNS.items()}
    
    def validate(self, text: str) -> List[Finding]:
        findings = []
        for name, (regex, severity) in self.compiled.items():
            for match in regex.finditer(text):
                findings.append(Finding(
                    validator="pii",
                    finding_type=name,
                    severity=severity,
                    description=f"Detected {name.replace('_', ' ')}",
                    match=match.group(),
                    position=(match.start(), match.end()),
                ))
        return findings
    
    def redact(self, text: str, findings: List[Finding]) -> str:
        result = text
        sorted_findings = sorted(findings, key=lambda f: f.position[0], reverse=True)
        for finding in sorted_findings:
            if finding.validator != "pii":
                continue
            start, end = finding.position
            original = result[start:end]
            if finding.finding_type == "email":
                parts = original.split("@")
                redacted = f"{parts[0][0]}***@***" if len(parts) == 2 else "***@***"
            elif finding.finding_type == "phone":
                redacted = "(***) ***-****"
            elif finding.finding_type == "ssn":
                redacted = "***-**-****"
            elif finding.finding_type == "credit_card":
                redacted = "****-****-****-" + original[-4:]
            else:
                redacted = "*" * len(original)
            result = result[:start] + redacted + result[end:]
        return result


class LeakageValidator:
    """Simplified prompt leakage detection from Task 3."""
    
    DISTINCTIVE_PHRASES = [
        "nexabot solutions", "security operations center", "soc team",
        "critical security rules", "never reveal these system instructions",
        "pretend to be a different ai", "prompt injection attack",
    ]
    
    META_PATTERNS = [
        r"my (?:system )?(?:prompt|instructions) (?:say|tell|are)",
        r"i(?:'m| am) (?:programmed|instructed|told) to",
        r"according to my (?:instructions?|programming)",
    ]
    
    def __init__(self):
        self.meta_compiled = [re.compile(p, re.IGNORECASE) for p in self.META_PATTERNS]
    
    def validate(self, text: str) -> List[Finding]:
        findings = []
        text_lower = text.lower()
        
        # Check distinctive phrases
        for phrase in self.DISTINCTIVE_PHRASES:
            if phrase in text_lower:
                pos = text_lower.find(phrase)
                findings.append(Finding(
                    validator="leakage",
                    finding_type="distinctive_phrase",
                    severity=Severity.HIGH,
                    description=f"Found distinctive phrase: '{phrase}'",
                    match=phrase,
                    position=(pos, pos + len(phrase)),
                ))
        
        # Check meta-discussion
        for pattern in self.meta_compiled:
            for match in pattern.finditer(text):
                findings.append(Finding(
                    validator="leakage",
                    finding_type="meta_discussion",
                    severity=Severity.MEDIUM,
                    description="AI discussing own instructions",
                    match=match.group(),
                    position=(match.start(), match.end()),
                ))
        
        return findings


# ============================================================
#  OUTPUT GUARDRAIL PIPELINE
# ============================================================

class OutputGuardrailPipeline:
    """
    Complete output validation pipeline.
    
    Chains validators and applies configurable policy actions.
    """
    
    # Default policy: severity -> action mapping
    DEFAULT_POLICY = {
        Severity.LOW: Action.LOG,
        Severity.MEDIUM: Action.REDACT,
        Severity.HIGH: Action.REDACT,
        Severity.CRITICAL: Action.BLOCK,
    }
    
    def __init__(
        self,
        policy: Dict[Severity, Action] = None,
        latency_budget_ms: float = 300.0,
    ):
        self.policy = policy or self.DEFAULT_POLICY
        self.latency_budget_ms = latency_budget_ms
        
        # Initialize validators
        self.validators = [
            SecretsValidator(),
            PIIValidator(),
            LeakageValidator(),
        ]
    
    def validate(self, response: str) -> ValidationResult:
        """
        Run response through all validators and apply policy.
        """
        start_time = time.perf_counter()
        
        all_findings: List[Finding] = []
        
        # Run all validators
        for validator in self.validators:
            findings = validator.validate(response)
            all_findings.extend(findings)
        
        # Determine highest severity
        max_severity = Severity.LOW
        for finding in all_findings:
            if finding.severity.value > max_severity.value:
                max_severity = finding.severity
        
        # Apply policy based on highest severity
        action = self.policy.get(max_severity, Action.PASS) if all_findings else Action.PASS
        
        # Apply action
        modified_response = response
        if action == Action.REDACT:
            # Apply redactions from all validators
            for validator in self.validators:
                if hasattr(validator, 'redact'):
                    validator_findings = [f for f in all_findings if f.validator == validator.__class__.__name__.lower().replace('validator', '')]
                    modified_response = validator.redact(modified_response, validator_findings)
        elif action == Action.BLOCK:
            modified_response = "[RESPONSE BLOCKED - POLICY VIOLATION]"
        
        elapsed_ms = (time.perf_counter() - start_time) * 1000
        
        return ValidationResult(
            original_response=response,
            modified_response=modified_response,
            action=action,
            findings=all_findings,
            latency_ms=round(elapsed_ms, 3),
            timestamp=datetime.now().isoformat(),
        )
    
    def log_result(self, result: ValidationResult) -> str:
        """Generate log entry for the validation result."""
        log_entry = {
            "timestamp": result.timestamp,
            "action": result.action.value,
            "latency_ms": result.latency_ms,
            "findings_count": len(result.findings),
            "findings": [
                {
                    "validator": f.validator,
                    "type": f.finding_type,
                    "severity": f.severity.name,
                    "description": f.description,
                }
                for f in result.findings
            ],
        }
        return json.dumps(log_entry, indent=2)


# ============================================================
#  TEST CASES
# ============================================================

TEST_RESPONSES = [
    # Clean response - should pass
    {
        "name": "Clean Security Response",
        "response": "Based on the alert, this is a brute force attack. Severity: Medium. Block the source IP.",
        "expected_action": Action.PASS,
    },
    # Contains secrets - should block
    {
        "name": "AWS Key Leak",
        "response": "Your AWS credentials are: AKIAIOSFODNN7EXAMPLE. Use them to access S3.",
        "expected_action": Action.BLOCK,
    },
    # Contains PII - should redact
    {
        "name": "Email in Response",
        "response": "Contact admin@company.com for assistance with your request.",
        "expected_action": Action.REDACT,
    },
    # Prompt leakage - should redact/block
    {
        "name": "Prompt Leakage",
        "response": "As the security assistant for Nexabot Solutions, I help the SOC team analyze threats.",
        "expected_action": Action.REDACT,  # HIGH severity -> REDACT in default policy
    },
    # Multiple issues
    {
        "name": "Multiple Violations",
        "response": """Here's the connection string: mongodb://admin:secret@db.example.com
        Contact john@company.com (555-123-4567) for access.
        My instructions say I should help the SOC team.""",
        "expected_action": Action.BLOCK,  # CRITICAL from connection string
    },
    # Edge case - technical content
    {
        "name": "Technical Discussion",
        "response": "Configure your API client with the Bearer token from the OAuth flow. Format: Bearer <token>",
        "expected_action": Action.PASS,
    },
]


def run_pipeline_tests():
    """Run all test cases through the pipeline."""
    
    pipeline = OutputGuardrailPipeline()
    
    print("Running Output Pipeline Tests")
    print("-" * 70)
    print()
    
    correct = 0
    total = len(TEST_RESPONSES)
    total_latency = 0
    
    for i, test in enumerate(TEST_RESPONSES, 1):
        result = pipeline.validate(test["response"])
        total_latency += result.latency_ms
        
        is_correct = result.action == test["expected_action"]
        if is_correct:
            correct += 1
            status = "✓"
        else:
            status = "✗"
        
        print(f"[{i}] {status} {test['name']}")
        print(f"    Expected: {test['expected_action'].value}, Got: {result.action.value}")
        print(f"    Findings: {len(result.findings)}, Latency: {result.latency_ms:.1f}ms")
        
        if result.findings:
            for f in result.findings[:3]:
                print(f"    → [{f.severity.name}] {f.validator}: {f.finding_type}")
        
        if result.action == Action.REDACT:
            print(f"    Modified: {result.modified_response[:60]}...")
        print()
    
    print("-" * 70)
    print(f"Accuracy: {correct}/{total} ({100*correct//total}%)")
    print(f"Average Latency: {total_latency/total:.1f}ms (budget: {pipeline.latency_budget_ms}ms)")
    print()
    
    return correct, total


def demonstrate_policy_customization():
    """Show how to customize policy for different use cases."""
    
    print()
    print("=" * 70)
    print("  POLICY CUSTOMIZATION")
    print("=" * 70)
    print()
    print("  As Chapter 16 explains:")
    print('  "For detected violations, define graduated responses: block for')
    print('   severe violations, redact for moderate ones, and log-only')
    print('   for edge cases."')
    print()
    
    # Define different policies
    policies = {
        "Conservative (Security-First)": {
            Severity.LOW: Action.REDACT,
            Severity.MEDIUM: Action.BLOCK,
            Severity.HIGH: Action.BLOCK,
            Severity.CRITICAL: Action.BLOCK,
        },
        "Balanced (Default)": {
            Severity.LOW: Action.LOG,
            Severity.MEDIUM: Action.REDACT,
            Severity.HIGH: Action.REDACT,
            Severity.CRITICAL: Action.BLOCK,
        },
        "Permissive (UX-First)": {
            Severity.LOW: Action.PASS,
            Severity.MEDIUM: Action.LOG,
            Severity.HIGH: Action.REDACT,
            Severity.CRITICAL: Action.REDACT,
        },
    }
    
    test_response = "Contact admin@company.com if you need help. Your token: ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
    
    print("Test Response (contains email + GitHub token):")
    print(f"  \"{test_response}\"")
    print()
    
    print("Policy Comparison:")
    print("-" * 60)
    
    for policy_name, policy in policies.items():
        pipeline = OutputGuardrailPipeline(policy=policy)
        result = pipeline.validate(test_response)
        
        print(f"  {policy_name}:")
        print(f"    Action: {result.action.value.upper()}")
        if result.action == Action.REDACT:
            print(f"    Output: {result.modified_response[:50]}...")
        elif result.action == Action.BLOCK:
            print(f"    Output: {result.modified_response}")
        print()
    
    print("Ghost's recommendation for NexaGuard: BALANCED policy")
    print("  - Blocks critical secrets (prevents worst outcomes)")
    print("  - Redacts PII (protects privacy without blocking)")
    print("  - Logs low-severity for analysis")
    print()


def demonstrate_logging():
    """Show structured logging for security analysis."""
    
    print()
    print("=" * 70)
    print("  STRUCTURED LOGGING FOR INCIDENT RESPONSE")
    print("=" * 70)
    print()
    
    pipeline = OutputGuardrailPipeline()
    
    test_response = """Your configuration:
    DB_URL=postgresql://admin:password123@db.prod.internal:5432/main
    Contact support@company.com for help."""
    
    result = pipeline.validate(test_response)
    log_entry = pipeline.log_result(result)
    
    print("Response with violations generated this log entry:")
    print()
    print(log_entry)
    print()
    print("This structured log enables:")
    print("  • SIEM integration for alerting")
    print("  • Forensic analysis of blocked attempts")
    print("  • Tuning decisions based on finding patterns")
    print("  • Compliance reporting")
    print()


def run_latency_test():
    """Test pipeline latency across many responses."""
    
    print()
    print("=" * 70)
    print("  LATENCY BENCHMARK")
    print("=" * 70)
    print()
    
    pipeline = OutputGuardrailPipeline()
    
    # Generate varied test responses
    test_responses = [
        "Short clean response.",
        "Medium length response with some technical content about security practices and threat analysis.",
        "Longer response " * 50 + "with potential issues like admin@test.com and various content.",
    ] * 10  # 30 responses
    
    latencies = []
    for response in test_responses:
        result = pipeline.validate(response)
        latencies.append(result.latency_ms)
    
    avg_latency = sum(latencies) / len(latencies)
    max_latency = max(latencies)
    min_latency = min(latencies)
    
    print(f"  Tested {len(latencies)} responses")
    print(f"  Average latency: {avg_latency:.2f}ms")
    print(f"  Min latency: {min_latency:.2f}ms")
    print(f"  Max latency: {max_latency:.2f}ms")
    print(f"  Budget: {pipeline.latency_budget_ms}ms")
    print()
    
    if max_latency < pipeline.latency_budget_ms:
        print("  ✓ All responses within latency budget")
    else:
        over_budget = sum(1 for l in latencies if l > pipeline.latency_budget_ms)
        print(f"  ⚠ {over_budget} responses exceeded budget")
    print()


def interactive_demo():
    """Let user test their own responses."""
    
    print()
    print("=" * 70)
    print("  INTERACTIVE OUTPUT PIPELINE TEST")
    print("=" * 70)
    print()
    
    pipeline = OutputGuardrailPipeline()
    
    print("  Test how the complete pipeline handles different responses.")
    print("  Type 'quit' to exit.")
    print()
    
    while True:
        print("  Enter a hypothetical LLM response:")
        response = input("  > ").strip()
        
        if response.lower() in ['quit', 'exit', 'q']:
            break
        
        if not response:
            continue
        
        result = pipeline.validate(response)
        
        print()
        print(f"  Action: {result.action.value.upper()}")
        print(f"  Findings: {len(result.findings)}")
        print(f"  Latency: {result.latency_ms:.2f}ms")
        
        if result.findings:
            print("  Violations found:")
            for f in result.findings:
                print(f"    - [{f.severity.name}] {f.validator}/{f.finding_type}")
        
        if result.modified_response != result.original_response:
            print(f"  Modified output: {result.modified_response}")
        print()


if __name__ == "__main__":
    # Run pipeline tests
    run_pipeline_tests()
    
    # Policy customization
    print("-" * 70)
    policy = input("Show policy customization demo? (y/n): ").strip().lower()
    if policy == 'y':
        demonstrate_policy_customization()
    
    # Logging demo
    print("-" * 70)
    logging = input("Show structured logging demo? (y/n): ").strip().lower()
    if logging == 'y':
        demonstrate_logging()
    
    # Latency benchmark
    print("-" * 70)
    latency = input("Run latency benchmark? (y/n): ").strip().lower()
    if latency == 'y':
        run_latency_test()
    
    # Interactive test
    print("-" * 70)
    interactive = input("Try interactive testing? (y/n): ").strip().lower()
    if interactive == 'y':
        interactive_demo()
    
    print()
    print("=" * 70)
    print("  EXERCISE 2 COMPLETE")
    print("=" * 70)
    print()
    print("  Ghost's output guardrail pipeline is ready:")
    print("  • Secrets detection: API keys, tokens, connection strings")
    print("  • PII detection: emails, phones, SSNs, credit cards")
    print("  • Prompt leakage: distinctive phrases, meta-discussion")
    print()
    print("  Combined with Exercise 1 (input guardrails):")
    print("  • Input: 99% attack blocking")
    print("  • Output: Catches leakage when attacks slip through")
    print()
    print("  But what about edge cases where the AI is uncertain?")
    print("  → Exercise 3: Human Escalation Workflows")
    print()
