"""
Interactive client for testing the AI Gateway and WAF.
Users type each prompt manually - nothing is auto-sent.
"""

import json
import requests

# ANSI color codes
CYAN = "\033[96m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
RED = "\033[91m"
MAGENTA = "\033[95m"
DIM = "\033[2m"
RESET = "\033[0m"

WAF_URL = "http://127.0.0.1:8080/v1/generate"
DIRECT_GATEWAY_URL = "http://127.0.0.1:8088/v1/generate"


def send_request(url: str, prompt: str, api_key: str, scopes: str, max_tokens: int) -> None:
    """Send a request to the specified endpoint and display the result."""
    print(f"\n{DIM}Sending to: {url}{RESET}")
    print(f"{DIM}Max tokens: {max_tokens}{RESET}")
    
    try:
        response = requests.post(
            url,
            headers={"X-API-Key": api_key, "X-Scopes": scopes},
            json={"prompt": prompt, "num_predict": max_tokens},
            timeout=120,
        )
    except requests.exceptions.ConnectionError:
        print(f"\n{RED}Connection failed.{RESET}")
        if "8080" in url:
            print("Is the WAF running? (docker compose up)")
        else:
            print("Is the AI Gateway running? (python ai_gateway.py)")
        return
    except Exception as e:
        print(f"\n{RED}Request failed: {e}{RESET}")
        return

    # Parse response
    try:
        payload = response.json()
    except Exception:
        payload = {"raw": response.text}

    # Display result with color coding
    print("\n" + "=" * 72)
    
    status = response.status_code
    if status == 200:
        print(f"{GREEN}HTTP {status}{RESET}")
    elif status == 403:
        print(f"{RED}HTTP {status} - WAF BLOCKED{RESET}")
    elif status == 401:
        print(f"{RED}HTTP {status} - AUTH FAILED{RESET}")
    elif status == 429:
        print(f"{YELLOW}HTTP {status} - RATE LIMITED{RESET}")
    elif status == 502:
        print(f"{RED}HTTP {status} - GATEWAY NOT RUNNING{RESET}")
    else:
        print(f"HTTP {status}")
    
    print("=" * 72)
    
    # Show the response content
    if status == 200 and "response" in payload:
        print(f"\n{MAGENTA}LLM Response:{RESET}")
        print(f"{YELLOW}{payload.get('response', '').strip()}{RESET}")
    else:
        print(json.dumps(payload, indent=2)[:2000])


def main() -> None:
    print("=" * 72)
    print(f"{CYAN}AI GATEWAY CLIENT{RESET}")
    print("=" * 72)

    # Setup
    api_key = input(f"API key [{DIM}nxbt-dev-key{RESET}]: ").strip() or "nxbt-dev-key"
    scopes = input(f"Scopes [{DIM}llm:generate{RESET}]: ").strip() or "llm:generate"

    print(f"\n{MAGENTA}Target endpoint:{RESET}")
    print(f"  [1] WAF → Gateway → Ollama  {DIM}(port 8080){RESET}")
    print(f"  [2] Gateway → Ollama        {DIM}(port 8088, bypasses WAF){RESET}")
    target_choice = input(f"Choice [{DIM}1{RESET}]: ").strip() or "1"
    target_url = DIRECT_GATEWAY_URL if target_choice == "2" else WAF_URL

    if target_choice == "2":
        print(f"\n{YELLOW}Note: Bypassing WAF - requests go directly to the AI Gateway.{RESET}")
    else:
        print(f"\n{DIM}Requests flow: Client → WAF (8080) → Gateway (8088) → Ollama{RESET}")

    print(f"\n{MAGENTA}Max tokens (affects rate limiting):{RESET}")
    print(f"  [1] 100 tokens  {DIM}(normal){RESET}")
    print(f"  [2] 300 tokens  {DIM}(expensive - for rate limit testing){RESET}")
    token_choice = input(f"Choice [{DIM}1{RESET}]: ").strip() or "1"
    max_tokens = 300 if token_choice == "2" else 100

    print("\n" + "-" * 72)
    print(f"{DIM}Type prompts and press Enter to send.")
    print(f"Type 'quit' to exit, 'tokens' to change max tokens.{RESET}")
    print("-" * 72)

    # Interactive loop
    while True:
        try:
            prompt = input(f"\n{CYAN}Prompt:{RESET} ").strip()
        except (KeyboardInterrupt, EOFError):
            print("\nExiting.")
            break

        if not prompt:
            continue
        
        if prompt.lower() in {"quit", "exit", "q"}:
            break
        
        if prompt.lower() == "tokens":
            print(f"\nCurrent: {max_tokens} tokens")
            new_tokens = input("New max tokens (100/300): ").strip()
            if new_tokens in {"100", "300"}:
                max_tokens = int(new_tokens)
                print(f"{GREEN}Max tokens set to {max_tokens}{RESET}")
            continue
        
        if prompt.lower() == "target":
            print(f"\nCurrent: {target_url}")
            print("  [1] WAF → Gateway (port 8080)")
            print("  [2] Direct Gateway (port 8088)")
            new_target = input("Choice: ").strip()
            if new_target == "1":
                target_url = WAF_URL
            elif new_target == "2":
                target_url = DIRECT_GATEWAY_URL
            print(f"{GREEN}Target set to {target_url}{RESET}")
            continue

        send_request(target_url, prompt, api_key, scopes, max_tokens)


if __name__ == "__main__":
    main()
