import hashlib

# ANSI color codes
CYAN = "\033[96m"
YELLOW = "\033[93m"
RESET = "\033[0m"

def get_response(input_text):
    """A deterministic function - same input always gives same output."""
    return hashlib.sha256(input_text.encode()).hexdigest()[:16]

input_text = "What is the weather today?"
print(f"{CYAN}Input: {input_text}{RESET}\n")

for i in range(5):
    result = get_response(input_text)
    print(f"{YELLOW}Run {i+1}: {result}{RESET}")

print(f"\n{'=' * 50}")
print("Analysis")
print(f"{'=' * 50}")
print("All identical. Pure functions always produce the same output.")
