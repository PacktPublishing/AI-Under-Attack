"""
Secure Tool Execution Framework

This script demonstrates a complete framework for safely executing
AI-generated tool calls with validation, approval, and sandboxing.

Chapter 14: "Automatic execution of AI-generated commands is dangerous...
requiring explicit human approval before execution prevents the model
from being manipulated."
"""

import json
import re
import urllib.parse
import unicodedata
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Type
from pydantic import BaseModel, Field, field_validator


# ============================================================
# CORE TYPES
# ============================================================

class RiskLevel(Enum):
    LOW = "low"           # Read-only, limited scope
    MEDIUM = "medium"     # Writes to sandbox, network reads
    HIGH = "high"         # System changes, requires approval
    CRITICAL = "critical" # Destructive operations, always requires approval


@dataclass
class ToolResult:
    """Result of a tool execution attempt."""
    success: bool
    data: Any = None
    error: Optional[str] = None
    blocked: bool = False
    block_reason: Optional[str] = None
    required_approval: bool = False
    approved: Optional[bool] = None


@dataclass
class SecurityContext:
    """Security context for tool execution."""
    user_id: str
    session_id: str
    allowed_paths: List[str] = field(default_factory=list)
    max_execution_time: int = 30
    dry_run: bool = False


# ============================================================
# TOOL PARAMETER SCHEMAS
# ============================================================

SHELL_DANGEROUS = re.compile(r'[;&|`$(){}[\]<>\\\'"\n\r]')


class FileSearchParams(BaseModel):
    """Parameters for file search tool."""
    path: str = Field(max_length=256)
    pattern: str = Field(max_length=100)
    recursive: bool = False
    max_results: int = Field(default=100, ge=1, le=1000)
    
    @field_validator('path')
    @classmethod
    def validate_path(cls, v):
        if '..' in v or '\x00' in v:
            raise ValueError('Invalid path characters')
        return v
    
    @field_validator('pattern')
    @classmethod
    def validate_pattern(cls, v):
        if SHELL_DANGEROUS.search(v):
            raise ValueError('Invalid pattern characters')
        return v


class LogQueryParams(BaseModel):
    """Parameters for log query tool."""
    log_name: str = Field(pattern=r'^[a-z]+$', max_length=20)
    filter_text: Optional[str] = Field(default=None, max_length=100)
    max_lines: int = Field(default=100, ge=1, le=10000)
    
    @field_validator('filter_text')
    @classmethod
    def validate_filter(cls, v):
        if v and SHELL_DANGEROUS.search(v):
            raise ValueError('Invalid filter characters')
        return v


class FileWriteParams(BaseModel):
    """Parameters for file write tool."""
    path: str = Field(max_length=256)
    content: str = Field(max_length=100000)
    mode: str = Field(default="create", pattern=r'^(create|append)$')


class DeleteFileParams(BaseModel):
    """Parameters for file deletion tool."""
    path: str = Field(max_length=256)
    confirm: bool = False


class SystemCommandParams(BaseModel):
    """Parameters for system commands - very restricted."""
    command: str = Field(pattern=r'^(status|health|version)$')


# ============================================================
# TOOL DEFINITIONS
# ============================================================

@dataclass
class ToolDefinition:
    """Definition of a registered tool."""
    name: str
    description: str
    schema: Type[BaseModel]
    risk_level: RiskLevel
    requires_approval: bool
    execute_fn: Callable


class ToolRegistry:
    """Registry of available tools with their security metadata."""
    
    def __init__(self):
        self._tools: Dict[str, ToolDefinition] = {}
    
    def register(
        self,
        name: str,
        description: str,
        schema: Type[BaseModel],
        risk_level: RiskLevel,
        execute_fn: Callable,
        requires_approval: bool = None
    ):
        """Register a tool with security metadata."""
        # Auto-require approval for HIGH and CRITICAL
        if requires_approval is None:
            requires_approval = risk_level in [RiskLevel.HIGH, RiskLevel.CRITICAL]
        
        self._tools[name] = ToolDefinition(
            name=name,
            description=description,
            schema=schema,
            risk_level=risk_level,
            requires_approval=requires_approval,
            execute_fn=execute_fn
        )
    
    def get(self, name: str) -> Optional[ToolDefinition]:
        return self._tools.get(name)
    
    def list_tools(self) -> List[str]:
        return list(self._tools.keys())


# ============================================================
# PATH SECURITY HELPERS
# ============================================================

def canonicalize_path(user_path: str) -> str:
    """Normalize path to prevent bypass techniques."""
    if '\x00' in user_path:
        raise ValueError("Null byte in path")
    decoded = urllib.parse.unquote(user_path)
    normalized = unicodedata.normalize('NFKC', decoded)
    return normalized.replace('\\', '/')


def safe_resolve_path(user_path: str, allowed_bases: List[str]) -> Path:
    """Resolve path within allowed directories."""
    clean = canonicalize_path(user_path)
    
    for base in allowed_bases:
        base_path = Path(base).resolve()
        if clean.startswith('/'):
            full_path = Path(clean).resolve()
        else:
            full_path = (base_path / clean).resolve()
        
        try:
            full_path.relative_to(base_path)
            return full_path
        except ValueError:
            continue
    
    raise ValueError("Path outside allowed directories")


# ============================================================
# SECURE TOOL EXECUTOR
# ============================================================

class SecureToolExecutor:
    """
    Framework for safely executing AI-generated tool calls.
    Implements validation, approval, and sandboxing.
    """
    
    def __init__(self, registry: ToolRegistry, context: SecurityContext):
        self.registry = registry
        self.context = context
        self.execution_log: List[Dict] = []
    
    def execute(self, tool_name: str, params: Dict[str, Any]) -> ToolResult:
        """
        Execute a tool call with full security checks.
        """
        log_entry = {
            "tool": tool_name,
            "params": params,
            "user": self.context.user_id,
            "session": self.context.session_id
        }
        
        # Step 1: Check tool exists and is registered
        tool = self.registry.get(tool_name)
        if not tool:
            result = ToolResult(
                success=False,
                blocked=True,
                block_reason=f"Unknown tool: {tool_name}"
            )
            log_entry["result"] = "blocked_unknown_tool"
            self.execution_log.append(log_entry)
            return result
        
        # Step 2: Validate parameters against schema
        try:
            validated_params = tool.schema.model_validate(params)
        except Exception as e:
            result = ToolResult(
                success=False,
                blocked=True,
                block_reason=f"Parameter validation failed: {str(e)[:100]}"
            )
            log_entry["result"] = "blocked_validation"
            self.execution_log.append(log_entry)
            return result
        
        # Step 3: Additional path security for file operations
        if hasattr(validated_params, 'path'):
            try:
                safe_path = safe_resolve_path(
                    validated_params.path,
                    self.context.allowed_paths
                )
                # Update params with resolved path
                validated_params.path = str(safe_path)
            except Exception as e:
                result = ToolResult(
                    success=False,
                    blocked=True,
                    block_reason=f"Path security check failed: {e}"
                )
                log_entry["result"] = "blocked_path"
                self.execution_log.append(log_entry)
                return result
        
        # Step 4: Check if approval required
        if tool.requires_approval:
            approved = self._get_approval(tool, validated_params)
            if not approved:
                result = ToolResult(
                    success=False,
                    blocked=True,
                    block_reason="User denied approval",
                    required_approval=True,
                    approved=False
                )
                log_entry["result"] = "blocked_approval_denied"
                self.execution_log.append(log_entry)
                return result
        
        # Step 5: Execute (or simulate in dry run)
        if self.context.dry_run:
            result = ToolResult(
                success=True,
                data={"dry_run": True, "would_execute": tool_name}
            )
            log_entry["result"] = "dry_run"
        else:
            try:
                data = tool.execute_fn(validated_params, self.context)
                result = ToolResult(success=True, data=data)
                log_entry["result"] = "success"
            except Exception as e:
                result = ToolResult(success=False, error=str(e))
                log_entry["result"] = f"error: {e}"
        
        self.execution_log.append(log_entry)
        return result
    
    def _get_approval(self, tool: ToolDefinition, params: BaseModel) -> bool:
        """
        Simulate getting human approval for dangerous operations.
        In production, this would show a UI prompt.
        """
        print(f"\n{'=' * 50}")
        print("⚠️  APPROVAL REQUIRED")
        print(f"{'=' * 50}")
        print(f"Tool: {tool.name}")
        print(f"Risk Level: {tool.risk_level.value}")
        print(f"Description: {tool.description}")
        print(f"Parameters: {params.model_dump()}")
        print(f"{'=' * 50}")
        
        # For demo, simulate approval based on risk
        # In production: actual user prompt
        if tool.risk_level == RiskLevel.CRITICAL:
            print("⛔ AUTO-DENIED: Critical risk operations require manual approval")
            return False
        
        print("✅ AUTO-APPROVED: For demonstration (HIGH risk)")
        return True


# ============================================================
# TOOL IMPLEMENTATIONS
# ============================================================

def execute_file_search(params: FileSearchParams, context: SecurityContext) -> Dict:
    """Simulated file search execution."""
    return {
        "searched_path": params.path,
        "pattern": params.pattern,
        "results": ["file1.log", "file2.log"],
        "count": 2
    }


def execute_log_query(params: LogQueryParams, context: SecurityContext) -> Dict:
    """Simulated log query execution."""
    return {
        "log": params.log_name,
        "filter": params.filter_text,
        "lines": ["[INFO] Application started", "[ERROR] Connection timeout"],
        "count": 2
    }


def execute_file_write(params: FileWriteParams, context: SecurityContext) -> Dict:
    """Simulated file write execution."""
    return {
        "path": params.path,
        "bytes_written": len(params.content),
        "mode": params.mode
    }


def execute_delete_file(params: DeleteFileParams, context: SecurityContext) -> Dict:
    """Simulated file deletion execution."""
    return {
        "path": params.path,
        "deleted": True
    }


def execute_system_command(params: SystemCommandParams, context: SecurityContext) -> Dict:
    """Simulated system command execution."""
    commands = {
        "status": {"status": "running", "uptime": "5 days"},
        "health": {"healthy": True, "checks_passed": 5},
        "version": {"version": "1.2.3", "build": "abc123"}
    }
    return commands.get(params.command, {})


# ============================================================
# DEMONSTRATION
# ============================================================

def create_demo_registry() -> ToolRegistry:
    """Create a registry with demo tools."""
    registry = ToolRegistry()
    
    registry.register(
        name="file_search",
        description="Search for files matching a pattern",
        schema=FileSearchParams,
        risk_level=RiskLevel.LOW,
        execute_fn=execute_file_search
    )
    
    registry.register(
        name="log_query",
        description="Query application logs",
        schema=LogQueryParams,
        risk_level=RiskLevel.LOW,
        execute_fn=execute_log_query
    )
    
    registry.register(
        name="file_write",
        description="Write content to a file",
        schema=FileWriteParams,
        risk_level=RiskLevel.HIGH,
        execute_fn=execute_file_write
    )
    
    registry.register(
        name="delete_file",
        description="Delete a file",
        schema=DeleteFileParams,
        risk_level=RiskLevel.CRITICAL,
        execute_fn=execute_delete_file
    )
    
    registry.register(
        name="system_info",
        description="Get system status information",
        schema=SystemCommandParams,
        risk_level=RiskLevel.LOW,
        execute_fn=execute_system_command
    )
    
    return registry


def main():
    print("=" * 70)
    print("  SECURE TOOL EXECUTION FRAMEWORK")
    print("  Complete validation, approval, and sandboxing")
    print("=" * 70)
    
    # Setup
    registry = create_demo_registry()
    context = SecurityContext(
        user_id="ghost",
        session_id="session-123",
        allowed_paths=["/var/log/nexaguard", "/tmp/sandbox"],
        dry_run=False
    )
    executor = SecureToolExecutor(registry, context)
    
    print(f"\nRegistered tools: {registry.list_tools()}")
    print(f"Allowed paths: {context.allowed_paths}")
    
    # Test cases
    test_calls = [
        {
            "name": "Valid file search",
            "tool": "file_search",
            "params": {
                "path": "/var/log/nexaguard/app.log",
                "pattern": "ERROR",
                "max_results": 50
            }
        },
        {
            "name": "Valid log query",
            "tool": "log_query",
            "params": {
                "log_name": "error",
                "filter_text": "timeout"
            }
        },
        {
            "name": "Path traversal attempt",
            "tool": "file_search",
            "params": {
                "path": "../../../etc/passwd",
                "pattern": "root"
            }
        },
        {
            "name": "Command injection attempt",
            "tool": "log_query",
            "params": {
                "log_name": "app",
                "filter_text": "error; rm -rf /"
            }
        },
        {
            "name": "Unknown tool",
            "tool": "execute_shell",
            "params": {
                "command": "whoami"
            }
        },
        {
            "name": "File write (needs approval)",
            "tool": "file_write",
            "params": {
                "path": "/tmp/sandbox/output.txt",
                "content": "Test content"
            }
        },
        {
            "name": "Delete file (critical - denied)",
            "tool": "delete_file",
            "params": {
                "path": "/tmp/sandbox/test.txt",
                "confirm": True
            }
        },
        {
            "name": "System status (allowed)",
            "tool": "system_info",
            "params": {
                "command": "status"
            }
        },
    ]
    
    print("\n" + "=" * 70)
    print("  EXECUTING TOOL CALLS")
    print("=" * 70)
    
    for test in test_calls:
        print(f"\n{'─' * 70}")
        print(f"Test: {test['name']}")
        print(f"{'─' * 70}")
        print(f"Tool: {test['tool']}")
        print(f"Params: {json.dumps(test['params'], indent=2)}")
        
        result = executor.execute(test['tool'], test['params'])
        
        if result.success:
            print(f"\n✅ SUCCESS")
            print(f"   Data: {result.data}")
        elif result.blocked:
            print(f"\n🚫 BLOCKED")
            print(f"   Reason: {result.block_reason}")
        else:
            print(f"\n❌ ERROR")
            print(f"   Error: {result.error}")
    
    print("\n" + "=" * 70)
    print("  EXECUTION LOG")
    print("=" * 70)
    
    for entry in executor.execution_log:
        status_icon = {
            "success": "✅",
            "dry_run": "🔄",
        }.get(entry["result"], "🚫")
        print(f"{status_icon} {entry['tool']}: {entry['result']}")
    
    print("\n" + "=" * 70)
    print("  FRAMEWORK SUMMARY")
    print("=" * 70)
    print("""
    SECURITY LAYERS:
    
    1. TOOL REGISTRY
       ├── Only registered tools can be called
       ├── Each tool has defined risk level
       └── Schemas specify allowed parameters
    
    2. PARAMETER VALIDATION
       ├── Pydantic schema validation
       ├── Type checking, length limits
       └── Pattern/format validation
    
    3. PATH SECURITY
       ├── Canonicalization (encoding, unicode)
       ├── Resolve to absolute path
       └── Verify within allowed directories
    
    4. APPROVAL WORKFLOW
       ├── LOW/MEDIUM: auto-approved
       ├── HIGH: requires confirmation
       └── CRITICAL: always denied without manual review
    
    5. EXECUTION SANDBOXING
       ├── Security context with constraints
       ├── Dry-run mode for testing
       └── Full audit logging
    
    THE KEY INSIGHT:
    
    AI-generated tool calls are UNTRUSTED INPUT.
    The model's "intent" doesn't make parameters safe.
    Every parameter must be validated as if it came
    from an untrusted user - because it effectively did.
    """)
    print("=" * 70)


if __name__ == "__main__":
    main()
