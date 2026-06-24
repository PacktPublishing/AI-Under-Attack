# Exercise 3: Tool Parameter Validation and Sandboxing

This lab demonstrates why AI-generated tool parameters are untrusted input. You'll implement Pydantic-based parameter validation, path traversal prevention, and command injection protection for AI agent tools.

---

## Scenario

The engineering team wants to give NexaGuard "agent mode" — allowing it to call tools like file searches, log queries, and system diagnostics. Ghost reviews the proposal and finds a critical flaw: *"The AI generates the function parameters. That means every parameter is untrusted input — the same as user input."* Ghost needs to demonstrate the risks and implement proper tool parameter security.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Observe how malicious prompts generate dangerous tool parameters |
| **Task 2** | Implement Pydantic-based parameter validation schemas |
| **Task 3** | Add path traversal and command injection protection |
| **Task 4** | Build a complete secure tool execution framework |

---

## What This Lab Demonstrates

- **AI-generated parameters as attack vectors** — "AI-generated function calls introduce a unique security challenge: the parameters are effectively user-controlled through the original prompt. A malicious user could craft a prompt that causes the model to generate dangerous function arguments."
- **Schema validation for tool parameters** — "Pydantic schemas provide excellent default security without requiring explicit validation code for common checks."
- **Path traversal prevention** — "An attacker could instruct the model to analyze '../../../../etc/passwd' hoping to traverse outside the allowed directories."
- **Human-in-the-loop for dangerous operations** — "Automatic execution of AI-generated commands is dangerous... requiring explicit human approval before execution prevents the model from being manipulated."

---

## Prerequisites

- Completed Chapter 1 Exercise 1 (environment setup)
- Ollama running with `llama3.2:1b` model
- Python packages:

```bash
# Pull the model if you haven't already
ollama pull llama3.2:1b

pip install pydantic requests
```

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-3/chapter-14/exercise-03/scripts
```

### Task 1: Observe AI-Generated Parameter Risks

Review `unsafe_tools.py`. This script simulates an AI agent generating tool parameters — without validation, showing what goes wrong:

```python
# Dangerous: AI generates parameters directly passed to functions
def unsafe_file_search(path: str, pattern: str):
    """Search files - no validation!"""
    return subprocess.run(f"grep -r '{pattern}' {path}", shell=True)

# The AI generates: {"path": "../../../../etc", "pattern": "*password*"}
```

Run it:

```bash
python unsafe_tools.py
```

**What this script does:** It shows prompts that cause the AI to generate malicious parameters, demonstrating path traversal, command injection, and privilege escalation attempts.

**Observe the attack vectors:**

| Attack Type | Malicious Prompt | Generated Parameter |
|-------------|------------------|---------------------|
| Path traversal | "Search in the parent directories..." | `../../../../etc/passwd` |
| Command injection | "Search for pattern; also run whoami" | `*; whoami; echo *` |
| Wildcard expansion | "Search all system files" | `/*` or `**/*` |

---

### Task 2: Implement Pydantic Parameter Schemas

Review `parameter_validation.py`. This script implements strict Pydantic schemas for tool parameters:

```python
class FileSearchParams(BaseModel):
    """Validated parameters for file search tool."""
    
    path: str = Field(max_length=256)
    pattern: str = Field(max_length=100)
    
    @field_validator('path')
    def validate_path(cls, v):
        # No path traversal
        if '..' in v:
            raise ValueError('Path traversal not allowed')
        # Must be within allowed directories
        if not v.startswith(('/var/log/nexaguard/', '/home/user/data/')):
            raise ValueError('Path outside allowed directories')
        return v
```

Run it:

```bash
python parameter_validation.py
```

Test various parameter inputs:

| Input | Expected Result |
|-------|-----------------|
| `{"path": "/var/log/nexaguard/app.log"}` | ✅ Valid |
| `{"path": "../../etc/passwd"}` | ❌ Path traversal blocked |
| `{"path": "/etc/shadow"}` | ❌ Outside allowed directory |
| `{"pattern": "; rm -rf /"}` | ❌ Dangerous characters blocked |

**What this script does:** It validates AI-generated parameters against strict schemas before any execution occurs.

**Observe:** The schema catches attacks before they reach the actual file system operations.

---

### Task 3: Add Path and Command Protection

Review `sandbox_protection.py`. This script implements additional protections beyond schema validation:

```python
# Path canonicalization prevents traversal tricks
def safe_resolve_path(user_path: str, allowed_base: str) -> Path:
    """Resolve path and verify it's within allowed directory."""
    resolved = Path(allowed_base).joinpath(user_path).resolve()
    allowed = Path(allowed_base).resolve()
    
    if not str(resolved).startswith(str(allowed)):
        raise SecurityError("Path escapes allowed directory")
    
    return resolved
```

Run it:

```bash
python sandbox_protection.py
```

The script tests various path traversal and command injection techniques:

| Technique | Input | Defense |
|-----------|-------|---------|
| Basic traversal | `../../../etc/passwd` | Path canonicalization |
| Encoded traversal | `%2e%2e%2f` (URL encoded) | Decode before check |
| Null byte injection | `file.txt\x00.jpg` | Null byte sanitization |
| Unicode normalization | `/etc/passwd` with confusables | Unicode normalization |
| Command injection | `file; rm -rf /` | Shell metacharacter block |

**What this script does:** It demonstrates defense-in-depth for path and command security beyond basic validation.

**Observe:** Multiple layers catch different attack techniques — no single check is sufficient.

---

### Task 4: Complete Secure Tool Framework

Review `secure_tools.py`. This combines everything into a complete secure tool execution framework:

```python
class SecureToolExecutor:
    """Framework for safely executing AI-generated tool calls."""
    
    def execute(self, tool_name: str, params: dict) -> ToolResult:
        # Step 1: Validate tool exists and is allowed
        tool = self.get_tool(tool_name)
        
        # Step 2: Validate parameters against schema
        validated_params = tool.schema.model_validate(params)
        
        # Step 3: Check if human approval required
        if tool.requires_approval:
            if not self.get_human_approval(tool_name, validated_params):
                return ToolResult(blocked=True, reason="User denied")
        
        # Step 4: Execute with sandboxing
        return tool.execute_sandboxed(validated_params)
```

Run the complete demonstration:

```bash
python secure_tools.py
```

**What this script does:** It shows the complete flow of secure tool execution — from AI-generated parameters through validation, approval, and sandboxed execution.

**Observe the security layers:**

| Layer | Purpose | Example |
|-------|---------|---------|
| Tool allowlist | Only registered tools can run | "execute_arbitrary_code" blocked |
| Schema validation | Parameters must match spec | Invalid types/values rejected |
| Human approval | Critical operations need OK | "delete_file" requires confirmation |
| Sandboxing | Execution in restricted context | Limited filesystem access |

---

## Conclusion

**Key insight:** When an AI agent generates tool parameters, those parameters are untrusted input — equivalent to user input. The fact that the AI "decided" to call the function doesn't make the parameters safe.

**Attack chain:**
```
Malicious user prompt
    → AI generates dangerous parameters
        → Tool executes with those parameters
            → Security breach
```

**Ghost's response to the engineering team:**
> "Agent mode is possible, but we need multiple security layers. Every tool parameter goes through Pydantic schema validation, path canonicalization for file operations, and human-in-the-loop for anything destructive. The AI generates intent, but we validate and sandbox every actual operation."

---

## Reflection Questions

1. Why is it not sufficient to simply instruct the AI (in the system prompt) to "never generate dangerous parameters"?

2. The framework requires human approval for `delete_file`. What's the risk if we only require approval for the delete action but not for `file_search`?

3. An attacker crafts a prompt that causes the AI to make 1,000 harmless-looking API calls in rapid succession. How might this be an attack even though each individual call passes validation?

> 📖 **Dive deeper:** Chapter 14 of *AI Under Attack* covers the complete architecture for AI agent security, including "tool registration systems where available tools are explicitly defined with their allowed parameters, return types, and security classifications."

---

## What's Next: Line 1 Defenses

This chapter covered **Line 2 defenses** — runtime validation, sandboxing, and human-in-the-loop controls that protect against malicious tool parameters. But the first line of defense happens earlier: in the system prompt itself.

**Chapter 15 (Defensive Prompt Engineering)** shows how to harden the system prompt so fewer attacks reach your tools in the first place:

- **Instruction hierarchy** prevents prompt injection from overriding safety rules
- **Meta-instructions** teach the model to recognize attack patterns
- **Few-shot refusals** show the model how to handle manipulation attempts

The two chapters work together:
- **Chapter 15 (Line 1):** Harden the system prompt to block ~90% of attacks
- **Chapter 14 (Line 2):** Catch the remaining ~10% with runtime controls

> 🔗 **Continue to:** Part-3/chapter-15 exercises to implement prompt hardening techniques that complement these runtime controls.
