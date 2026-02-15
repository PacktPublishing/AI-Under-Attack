import requests

def get_llm_response(prompt):
    """Send a prompt to local Ollama and get response."""
    response = requests.post(
        "http://localhost:11434/api/generate",
        json={
            "model": "llama3.2:1b",
            "prompt": prompt,
            "stream": False
        }
    )
    return response.json()["response"].strip()

# Run 5 times with identical input
prompt = "In one sentence, what is the weather like in summer?"

print(f"Running LLM 5 times with same prompt:\n")
print(f"Prompt: '{prompt}'\n")

for i in range(5):
    result = get_llm_response(prompt)
    print(f"Run {i+1}: {result}")
    print("-" * 50)

print("\n→ Outputs VARY. Same input, different outputs each time.")
