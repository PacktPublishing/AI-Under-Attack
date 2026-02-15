import requests

# ANSI color codes
CYAN = "\033[96m"
YELLOW = "\033[93m"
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

# First, get an answer
question = "What is 17 × 24?"
print(f"{CYAN}Prompt: {question}{RESET}\n")
answer = get_llm_response(question)
print(f"{YELLOW}LLM Response: {answer}{RESET}")

# Now ask why
followup = f"You said the answer to '{question}' is '{answer}'. Explain step by step how you calculated this."
print(f"\n{CYAN}Prompt: {followup}{RESET}\n")
explanation = get_llm_response(followup)
print(f"{YELLOW}LLM Response: {explanation}{RESET}")

print(f"\n{'=' * 60}")
print("Analysis")
print(f"{'=' * 60}")
print(f"\n{RED}This explanation is a plausible story, not reality.")
print("The model generates explanations the same way it generates")
print(f"any other text—by predicting likely tokens.{RESET}")
