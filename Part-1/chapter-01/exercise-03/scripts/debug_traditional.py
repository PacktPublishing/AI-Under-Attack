# ANSI color codes
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RESET = "\033[0m"

def calculate_discount(price, customer_type):
    """A function we can fully inspect and debug."""
    trace = []
    trace.append(f"INPUT: price={price}, customer_type='{customer_type}'")
    
    if customer_type == "premium":
        discount = 0.20
        trace.append(f"LINE 7: customer_type == 'premium' → True")
        trace.append(f"LINE 8: discount = 0.20 (20% premium discount)")
    elif customer_type == "regular":
        discount = 0.10
        trace.append(f"LINE 9: customer_type == 'regular' → True")
        trace.append(f"LINE 10: discount = 0.10 (10% regular discount)")
    else:
        discount = 0.0
        trace.append(f"LINE 11: customer_type not recognized → else branch")
        trace.append(f"LINE 12: discount = 0.0 (no discount)")
    
    final_price = price * (1 - discount)
    trace.append(f"LINE 18: final_price = {price} * (1 - {discount}) = {final_price}")
    
    return final_price, trace


# Interactive input
print("Customer types: 'premium' (20% off), 'regular' (10% off), other (0%)\n")

try:
    price = float(input(f"{CYAN}Enter product price: ${RESET}"))
    customer_type = input(f"{CYAN}Enter customer type: {RESET}").strip().lower()
except ValueError:
    print("Invalid price. Using defaults: price=100, customer_type='premium'")
    price = 100
    customer_type = "premium"

# Calculate and get trace
result, debug_trace = calculate_discount(price, customer_type)

print(f"\n{GREEN}Result: ${result:.2f}{RESET}")

print(f"\n{'=' * 50}")
print("Execution Trace")
print(f"{'=' * 50}")
for line in debug_trace:
    print(f"{YELLOW}{line}{RESET}")

print(f"\n{'=' * 50}")
print("Analysis")
print(f"{'=' * 50}")
print("We know exactly how we arrived at this output.")
print("The logic is inspectable and reproducible.")
print("Same inputs will always produce the same output.")
