import requests

# ANSI color codes
CYAN = "\033[96m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
RED = "\033[91m"
RESET = "\033[0m"

def get_llm_response(prompt):
    response = requests.post(
        "http://localhost:11434/api/generate",
        json={
            "model": "llama3.2:1b",
            "prompt": prompt,
            "stream": False
        }
    )
    return response.json()["response"].strip()

# Ask a question LLMs (without tools) typically get wrong
question = "How many times does the letter 'r' appear in the word 'strawberry'?"
print(f"{CYAN}Prompt: {question}{RESET}\n")

answer = get_llm_response(question)
print(f"{YELLOW}LLM Response: {answer}{RESET}")

# Ask for explanation
followup = "Explain step by step how you counted the r's in strawberry."
print(f"\n{CYAN}Prompt: {followup}{RESET}\n")

explanation = get_llm_response(followup)
print(f"{YELLOW}LLM Response: {explanation}{RESET}")

# Analysis
print(f"\n{'=' * 60}")
print(f"Analysis")
print(f"{'=' * 60}")

print(f"\n{GREEN}Correct answer:{RESET}")
print(f"{GREEN}s-t-r-a-w-b-e-r-r-y{RESET}")
print(f"{GREEN}    ^         ^ ^{RESET}")
print(f"{GREEN}    1         2 3  →  3 r's{RESET}")

# Key insight
print(f"\n{RED}The explanation sounds confident, but the model has no access")
print(f"to its own reasoning. It's generating a plausible story, not")
print(f"reporting what actually happened inside.{RESET}")
