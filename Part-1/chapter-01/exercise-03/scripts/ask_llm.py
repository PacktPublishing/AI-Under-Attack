import requests
import re

# ANSI color codes
CYAN = "\033[96m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
RED = "\033[91m"
DIM = "\033[2m"
RESET = "\033[0m"

SYSTEM_PROMPT = """You are NexaBot's pricing assistant. Calculate discounts using these rules:

DISCOUNT RULES:
- Premium customers: 20% discount
- Regular customers: 10% discount  
- All other customers: 0% discount

When asked for a final price, apply the appropriate discount and return the result."""


def calculate_expected(price, customer_type):
    """The same logic as Task 1's traditional code."""
    if customer_type == "premium":
        return price * 0.80
    elif customer_type == "regular":
        return price * 0.90
    else:
        return price


def get_llm_response(system_prompt, user_prompt):
    response = requests.post(
        "http://localhost:11434/api/generate",
        json={
            "model": "llama3.2:1b",
            "prompt": f"System: {system_prompt}\n\nUser: {user_prompt}\n\nAssistant:",
            "stream": False
        }
    )
    return response.json()["response"].strip()


print(f"{DIM}NOTE: Using raw LLM without tools to isolate neural network behavior.{RESET}")
print(f"{DIM}Modern systems can use Code Interpreter for math, but opacity remains{RESET}")
print(f"{DIM}for decisions about when/how to use tools.{RESET}\n")

print("Discount rules: premium (20% off), regular (10% off), other (0%)\n")

try:
    price = float(input(f"{CYAN}Enter product price: ${RESET}"))
    customer_type = input(f"{CYAN}Enter customer type: {RESET}").strip().lower()
except ValueError:
    print("Invalid price. Using defaults: price=100, customer_type='premium'")
    price = 100
    customer_type = "premium"

expected_price = calculate_expected(price, customer_type)
user_prompt = f"A product costs ${price}. A {customer_type} customer wants to buy it. What's the final price after discount?"

print(f"\n{CYAN}Prompt: {user_prompt}{RESET}\n")

result = get_llm_response(SYSTEM_PROMPT, user_prompt)
print(f"{YELLOW}LLM Response: {result}{RESET}")

# Verification
print(f"\n{'=' * 60}")
print("Analysis")
print(f"{'=' * 60}")

print(f"\nExpected answer: ${expected_price:.2f}")

prices_in_response = re.findall(r'\$(\d+(?:\.\d{2})?)', result)
if prices_in_response:
    final_price = prices_in_response[-1]
    print(f"LLM's answer:    ${final_price}")
    try:
        if float(final_price) == expected_price:
            print(f"{GREEN}Result: CORRECT{RESET}")
        else:
            print(f"{RED}Result: WRONG{RESET}")
    except ValueError:
        pass
else:
    print("LLM's answer:    (could not extract)")

mentions_type = customer_type in result.lower()
print(f"Mentioned '{customer_type}': {'Yes' if mentions_type else 'No'}")

print(f"\n{RED}We can verify OUTPUT is right or wrong.")
print("We cannot see WHY it produced this answer.")
print(f"There's no stack trace. No variable to inspect.{RESET}")
