# Exercise 1: Setting Up Your Test Environment

This lab prepares your local environment for the hands-on exercises throughout this book.

---

## Scenario Background

**Nexabot Solutions** is a fast-growing startup that builds AI-powered assistants for enterprise security teams. Their flagship product, "NexaGuard," uses large language models to help analysts triage alerts, summarize incident reports, and query security logs using natural language.

As part of a **comprehensive security assessment** before their Series B funding round, they have hired **Alex "Ghost" Ryder**, an independent security consultant, to **evaluate the security posture of their AI systems and identify vulnerabilities before attackers do**.

---

## Operator Profile

| Attribute | Details |
|-----------|---------|
| **Name** | Alex "Ghost" Ryder |
| **Role** | Independent Security Consultant |
| **Specialty** | AI/ML Security, Red Teaming, Penetration Testing |
| **Background** | Former SOC analyst turned consultant, known for finding vulnerabilities others miss |

Throughout this book, you will take on the role of Ghost, working through real security scenarios at Nexabot Solutions.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Install Ollama and Python on your system |
| **Task 2** | Download and run a small local LLM |
| **Task 3** | Clone the book's GitHub repository |
| **Task 4** | Test basic prompt/response interaction |

---

## Prerequisites

| Requirement | Details |
|-------------|---------|
| **Operating System** | Windows, macOS, or Linux |
| **CPU** | 4+ cores recommended (Intel i5/AMD Ryzen 5 or better) |
| **RAM** | 8GB minimum, 16GB recommended |
| **Disk Space** | 10GB free space |
| **Internet** | Required for initial downloads only |
| **Git** | Install from [git-scm.com](https://git-scm.com/downloads) |

> **Note:** The labs use a small 1B parameter model that runs on CPU. No GPU is required, though having one will speed up inference.

---

## Step-by-Step Instructions

### Task 1: Install Ollama and Python

**Step 1: Install Ollama**

Download and install Ollama for your operating system:

| Operating System | Download URL |
|------------------|--------------|
| **Windows** | https://ollama.com/download/windows |
| **Linux** | https://ollama.com/download/linux |
| **macOS** | https://ollama.com/download/mac |

> **About Ollama:** Ollama is a lightweight tool that lets you run large language models locally on your machine. It handles model downloading, optimization, and provides a simple API for interacting with models. Running models locally means no API costs, no data leaving your machine, and full control over the inference environment — ideal for the hands-on exercises throughout this book.

Run the installer and follow the prompts. Then verify the installation:

```bash
ollama --version
```

**Step 2: Install Python (if not already installed)**

1. Go to [python.org](https://www.python.org/downloads/) and download Python 3.10+
2. During installation, check "Add Python to PATH"
3. Verify installation:

```bash
python --version
pip --version
```

**Step 3: Install the requests library**

```bash
pip install requests
```

---

### Task 2: Download and Run a Small Local LLM

Pull the Llama 3.2 1B model:

```bash
ollama pull llama3.2:1b
```

> **About Llama 3.2 1B:** This is Meta's smallest Llama 3.2 model with 1 billion parameters. It's compact (~1.3GB download), runs quickly on CPU, and is sufficient for demonstrating AI security concepts. While larger models are more capable, the 1B model lets you iterate quickly during security testing without requiring a GPU.

Once complete, start a quick test:

```bash
ollama run llama3.2:1b "Say hello in one sentence."
```

You should see a friendly response. This command runs inline and exits automatically after displaying the response.

---

### Task 3: Clone the Book's GitHub Repository

Clone the repository containing all lab scripts and materials:

```bash
git clone https://github.com/davidokeyode/practical-ai-security
```

Open the repository in VS Code:

```bash
code practical-ai-security
```

Navigate to the Chapter 1 exercise folder on the left sidebar in VS Code:

```
practical-ai-security/Part-1/chapter-01/exercise-01/scripts/
```

You should see `test_setup.py` — this is the script you'll run in the next task.

---

### Task 4: Test Basic Prompt/Response Interaction

Open and review `test_setup.py` in `Part-1/chapter-01/exercise-01/scripts/`.

**What this script does:** It verifies your environment is working by sending a simple prompt to your local Ollama instance and checking for a valid response. If successful, you're ready for the labs.

**Key parts of the script:**

**1. The API endpoint:**
```python
response = requests.post("http://localhost:11434/api/generate", ...)
```
Ollama runs a local REST API on port 11434. This is how your scripts will communicate with the LLM throughout these labs.

**2. The request payload:**
```python
json={
    "model": "llama3.2:1b",
    "prompt": "Respond with exactly: SETUP COMPLETE",
    "stream": False
}
```
- `model`: Specifies which model to use
- `prompt`: The text input sent to the LLM
- `stream`: When `False`, waits for the complete response (when `True`, streams tokens as they're generated)

**3. Extracting the response:**
```python
result = response.json()["response"]
```
The API returns JSON with the model's text output in the `response` field.

**Run the script:**

```bash
cd Part-1/chapter-01/exercise-01/scripts
python test_setup.py
```

**Expected output:**
```
Testing your AI security lab environment...

✓ Ollama is running
✓ Model response: SETUP COMPLETE
 
🎉 Your environment is ready for the labs!
```
