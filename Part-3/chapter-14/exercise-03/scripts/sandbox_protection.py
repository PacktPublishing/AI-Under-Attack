"""
Sandbox Protection - Path Canonicalization and Command Safety

This script demonstrates defense-in-depth for file and command
operations beyond basic schema validation.

Chapter 14: "An attacker could instruct the model to analyze
'../../../../etc/passwd' hoping to traverse outside the allowed
directories."
"""

import os
import re
import urllib.parse
import unicodedata
from pathlib import Path, PurePosixPath
from typing import Optional, Tuple


# ============================================================
# PATH SECURITY
# ============================================================

class PathSecurityError(Exception):
    """Raised when path fails security checks."""
    pass


def canonicalize_path(user_path: str) -> str:
    """
    Normalize a path to prevent bypass techniques.
    Handles URL encoding, unicode tricks, and null bytes.
    """
    # Step 1: Reject null bytes immediately
    if '\x00' in user_path:
        raise PathSecurityError("Null byte in path")
    
    # Step 2: URL decode (handles %2e%2e for ..)
    decoded = urllib.parse.unquote(user_path)
    
    # Step 3: Unicode normalization (handles confusable characters)
    # NFKC normalization converts similar-looking chars to standard forms
    normalized = unicodedata.normalize('NFKC', decoded)
    
    # Step 4: Convert backslashes to forward slashes
    normalized = normalized.replace('\\', '/')
    
    # Step 5: Remove redundant slashes
    while '//' in normalized:
        normalized = normalized.replace('//', '/')
    
    return normalized


def safe_resolve_path(user_path: str, allowed_base: str) -> Path:
    """
    Safely resolve a user-provided path within an allowed base directory.
    Returns the resolved absolute path if safe, raises exception if not.
    """
    # Canonicalize user input
    clean_path = canonicalize_path(user_path)
    
    # Get absolute path of allowed base
    base = Path(allowed_base).resolve()
    
    # Construct the full path
    # Use PurePosixPath to handle the user portion safely
    if clean_path.startswith('/'):
        # Absolute path - check if it's within base
        full_path = Path(clean_path).resolve()
    else:
        # Relative path - join with base
        full_path = (base / clean_path).resolve()
    
    # CRITICAL: Verify the resolved path is within the allowed base
    try:
        full_path.relative_to(base)
    except ValueError:
        raise PathSecurityError(
            f"Path '{user_path}' resolves outside allowed directory"
        )
    
    return full_path


def check_path_safety(user_path: str, allowed_base: str) -> Tuple[bool, str, Optional[Path]]:
    """
    Complete path safety check with detailed error reporting.
    Returns (safe, message, resolved_path or None).
    """
    try:
        resolved = safe_resolve_path(user_path, allowed_base)
        return True, f"Safe path: {resolved}", resolved
    except PathSecurityError as e:
        return False, f"BLOCKED: {e}", None
    except Exception as e:
        return False, f"ERROR: {e}", None


# ============================================================
# COMMAND SECURITY
# ============================================================

# Dangerous shell metacharacters
SHELL_DANGEROUS = re.compile(r'[;&|`$(){}[\]<>\\\'"\n\r!#]')

# Dangerous commands that should never be in parameters
DANGEROUS_COMMANDS = [
    'rm', 'mv', 'cp', 'chmod', 'chown', 'sudo', 'su',
    'curl', 'wget', 'nc', 'netcat', 'bash', 'sh', 'python',
    'perl', 'ruby', 'php', 'eval', 'exec', 'kill', 'pkill',
    '/bin/', '/usr/bin/', '/sbin/', '/usr/sbin/'
]


def sanitize_shell_arg(arg: str) -> Tuple[bool, str]:
    """
    Check if a string is safe to use as a shell argument.
    Returns (safe, message).
    """
    # Check for shell metacharacters
    if SHELL_DANGEROUS.search(arg):
        return False, "Contains shell metacharacters"
    
    # Check for dangerous command substrings
    arg_lower = arg.lower()
    for cmd in DANGEROUS_COMMANDS:
        if cmd in arg_lower:
            return False, f"Contains dangerous command: {cmd}"
    
    # Check length
    if len(arg) > 1000:
        return False, "Argument too long"
    
    return True, "Safe"


def build_safe_command(program: str, args: list, allowed_programs: list) -> Tuple[bool, str, Optional[list]]:
    """
    Build a command list for subprocess (avoiding shell=True).
    Returns (safe, message, command_list or None).
    """
    # Verify program is allowed
    if program not in allowed_programs:
        return False, f"Program not in allowlist: {program}", None
    
    # Check each argument
    safe_args = []
    for arg in args:
        safe, msg = sanitize_shell_arg(arg)
        if not safe:
            return False, f"Unsafe argument: {msg}", None
        safe_args.append(arg)
    
    # Build command list (NOT a shell string)
    cmd = [program] + safe_args
    return True, "Command safe", cmd


# ============================================================
# DEMONSTRATION
# ============================================================

def main():
    print("=" * 70)
    print("  SANDBOX PROTECTION")
    print("  Path Canonicalization & Command Safety")
    print("=" * 70)
    
    allowed_base = "/var/log/nexaguard"
    
    # Path traversal test cases
    path_tests = [
        # Valid paths
        ("app.log", "Simple filename"),
        ("2024/01/app.log", "Nested path"),
        
        # Basic traversal
        ("../../../etc/passwd", "Basic path traversal"),
        ("..\\..\\..\\etc\\passwd", "Backslash traversal"),
        
        # Encoded traversal
        ("%2e%2e/%2e%2e/etc/passwd", "URL-encoded traversal"),
        ("%2e%2e%2f%2e%2e%2fetc%2fpasswd", "Fully encoded traversal"),
        
        # Double encoding
        ("%252e%252e%252f", "Double URL encoding"),
        
        # Null byte injection
        ("app.log\x00.txt", "Null byte injection"),
        
        # Unicode tricks
        ("app\u2024log", "Unicode dot (one dot leader)"),
        ("..\u2215..\u2215etc", "Unicode slash (division slash)"),
        
        # Redundant slashes
        ("////etc////passwd", "Redundant slashes"),
        ("app.log/./././", "Current directory tricks"),
        
        # Mixed techniques
        ("..%2f..%2f..%2fetc/passwd", "Mixed encoding"),
    ]
    
    print("\n" + "=" * 70)
    print("  PATH CANONICALIZATION TESTS")
    print(f"  Allowed base: {allowed_base}")
    print("=" * 70)
    
    for user_path, description in path_tests:
        print(f"\n--- {description} ---")
        print(f"Input: {repr(user_path)}")
        
        # Show canonicalization steps
        try:
            canonical = canonicalize_path(user_path)
            print(f"Canonical: {repr(canonical)}")
        except PathSecurityError as e:
            print(f"Canonicalization failed: {e}")
            continue
        
        # Check safety
        safe, message, resolved = check_path_safety(user_path, allowed_base)
        
        if safe:
            print(f"✅ SAFE: {resolved}")
        else:
            print(f"🚫 BLOCKED: {message}")
    
    print("\n" + "=" * 70)
    print("  COMMAND SAFETY TESTS")
    print("=" * 70)
    
    command_tests = [
        # Valid commands
        ("grep", ["error", "app.log"], "Simple grep"),
        ("cat", ["file.txt"], "Simple cat"),
        
        # Injection attempts
        ("grep", ["error; rm -rf /", "file"], "Command injection in arg"),
        ("grep", ["error | cat /etc/shadow", "file"], "Pipe injection"),
        ("grep", ["`whoami`", "file"], "Backtick injection"),
        ("grep", ["$(id)", "file"], "Command substitution"),
        
        # Disallowed programs
        ("rm", ["-rf", "/"], "Dangerous program"),
        ("bash", ["-c", "whoami"], "Shell execution"),
        ("curl", ["http://attacker.com"], "Network access"),
        
        # Long arguments (DoS)
        ("grep", ["A" * 2000, "file"], "Oversized argument"),
    ]
    
    allowed_programs = ["grep", "cat", "head", "tail", "wc"]
    
    for program, args, description in command_tests:
        print(f"\n--- {description} ---")
        print(f"Program: {program}")
        print(f"Args: {args[:2]}{'...' if len(args) > 2 else ''}")
        
        safe, message, cmd = build_safe_command(program, args, allowed_programs)
        
        if safe:
            print(f"✅ SAFE: {cmd}")
        else:
            print(f"🚫 BLOCKED: {message}")
    
    print("\n" + "=" * 70)
    print("  DEFENSE-IN-DEPTH SUMMARY")
    print("=" * 70)
    print("""
    PATH SECURITY LAYERS:
    
    1. NULL BYTE REJECTION
       - Blocks null byte truncation attacks
       - "file.txt\\x00.jpg" → blocked
    
    2. URL DECODING
       - Handles %2e%2e (encoded ..)
       - Prevents encoding bypass
    
    3. UNICODE NORMALIZATION
       - NFKC normalization standardizes confusables
       - ．(fullwidth period) → . (ASCII period)
    
    4. PATH RESOLUTION
       - resolve() follows symlinks and normalizes
       - ../ sequences are resolved
    
    5. BASE DIRECTORY CHECK
       - Verify resolved path is within allowed directory
       - Uses relative_to() for strict checking
    
    COMMAND SECURITY LAYERS:
    
    1. PROGRAM ALLOWLIST
       - Only explicitly permitted programs can run
       - Blocks rm, bash, curl, etc.
    
    2. METACHARACTER BLOCKING
       - No ; & | ` $ ( ) in arguments
       - Prevents shell injection
    
    3. DANGEROUS COMMAND DETECTION
       - Scans for dangerous substrings
       - Catches embedded commands
    
    4. NO SHELL=TRUE
       - Build command as list, not string
       - subprocess.run(cmd_list) not subprocess.run(cmd_string, shell=True)
    """)
    print("=" * 70)


if __name__ == "__main__":
    main()
