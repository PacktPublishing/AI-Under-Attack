import requests

def test_ollama():
    """Verify Ollama is running and responding."""
    try:
        response = requests.post(
            "http://localhost:11434/api/generate",
            json={
                "model": "llama3.2:1b",
                "prompt": "Respond with exactly: SETUP COMPLETE",
                "stream": False
            },
            timeout=30
        )
        
        if response.status_code == 200:
            result = response.json()["response"]
            print("✓ Ollama is running")
            print(f"✓ Model response: {result.strip()}")
            print("\n🎉 Your environment is ready for the labs!")
            return True
        else:
            print(f"✗ Unexpected status: {response.status_code}")
            return False
            
    except requests.exceptions.ConnectionError:
        print("✗ Cannot connect to Ollama")
        print("  Make sure Ollama is running (try: ollama serve)")
        return False

if __name__ == "__main__":
    print("Testing your AI security lab environment...\n")
    test_ollama()
