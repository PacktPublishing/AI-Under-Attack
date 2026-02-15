import requests

# ANSI color codes
CYAN = "\033[96m"
YELLOW = "\033[93m"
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

prompt = "List exactly 3 benefits of exercise."
print(f"{CYAN}Prompt: {prompt}{RESET}\n")

responses = []
for i in range(5):
    result = get_llm_response(prompt)
    responses.append(result)
    print(f"{YELLOW}LLM Response {i+1}:{RESET}\n{result}\n")

# Check uniqueness
unique_responses = len(set(responses))
print(f"{'=' * 50}")
print("Analysis")
print(f"{'=' * 50}")
print(f"Total responses: 5")
print(f"Unique responses: {unique_responses}")
print(f"\nSame input, different outputs. Traditional test suites can't cover this.")
