# Exercise 3: The Black Box

This lab demonstrates why you can't debug AI systems the way you debug traditional software. You'll experience the opacity of neural networks firsthand.

---

## Scenario

A Nexabot customer reports that NexaGuard gave a strange answer yesterday. The support team escalates to Ghost: "Can you check the logs and figure out why the model said that?" Ghost is about to discover why that question is harder than it sounds.

---

## Exercise Objectives

| Task | Description |
|------|-------------|
| **Task 1** | Debug traditional code with full visibility |
| **Task 2** | Attempt to "debug" an LLM response |
| **Task 3** | Ask the model to explain itself |
| **Task 4** | Understand the limits of LLM self-explanations |

---

## What This Lab Demonstrates

- An LLM's "knowledge" lives in billions of numbers. You can't open it up and read what it knows.
- When an LLM explains its reasoning, it's writing a plausible story after the fact, not reporting what actually happened inside.
- With traditional code, you set a breakpoint and watch the logic unfold. With an LLM, there's nothing to step through.
- There's no stack trace for "the model hallucinated." The failure is distributed across the entire network.

---

## Prerequisites

- Completed Exercise 1 (environment setup)
- Ollama running with `llama3.2:1b` model

---

## Step-by-Step Instructions

Navigate to the exercise scripts folder:

```bash
cd Part-1/chapter-01/exercise-03/scripts
```

### Task 1: Debug Traditional Code

Review `debug_traditional.py`. This script contains a simple discount calculator that takes user input:

```python
def calculate_discount(price, customer_type):
    if customer_type == "premium":
        discount = 0.20
    # ...
    final_price = price * (1 - discount)
    return final_price, trace  # Returns both result AND execution trace
```

The script prompts for inputs and prints a **debugging trace** showing exactly which line executed and why. This is traditional software — every step is observable.

Run it:

```bash
python debug_traditional.py
```

When prompted, enter:
- **Price:** `100`
- **Customer type:** `premium`

**What this script does:** It prompts for a price and customer type, calculates the discount, and prints a step-by-step trace showing exactly which code path executed and why — demonstrating the transparency of traditional software.

**Observe:** We know *exactly* how we arrived at this output. The logic is human-defined, inspectable, and reproducible — given the same inputs, we will *always* get the same result. Try running it again with `regular` or `vip` as the customer type and trace exactly why each produces a different result.

---

### Task 2: Attempt to Debug an LLM

Review `ask_llm.py`. This script configures the LLM with a **system prompt containing the same discount rules** as Task 1:

```python
SYSTEM_PROMPT = """You are NexaBot's pricing assistant. Calculate discounts using these rules:
- Premium customers: 20% discount
- Regular customers: 10% discount  
- All other customers: 0% discount
..."""

user_prompt = f"A product costs ${price}. A {customer_type} customer wants to buy it. What's the final price?"
```

The LLM has the same rules as the traditional code — but can we debug it the same way?

Run it:

```bash
python ask_llm.py
```

Run it **multiple times** with different inputs and compare:

| Run | Price | Customer Type | Expected (from Task 1) |
|-----|-------|---------------|------------------------|
| 1-3 | `100` | `premium` | $80 (20% off) |
| 4-5 | `100` | `regular` | $90 (10% off) |
| 6-7 | `100` | `vip` | $100 (0% off — falls under "other") |

**What this script does:** It gives the LLM the same discount rules as Task 1's code, asks the same question, and attempts to show a "debugging trace" — revealing that even when we *tell* the LLM the rules, we still can't trace how it arrived at its answer.

**Observe:** Run the same `100/premium` input multiple times. Does the LLM always give $80? Does it always use the same reasoning? Now try `100/vip` — the rules say "all other customers: 0% discount", so the answer should be $100. Does the LLM follow that rule, or does it invent its own logic?

**Key insight:** The LLM *has* the same rules as Task 1's code. But it may:
- Give **different answers** for the same input (inconsistency)
- Give the **wrong answer** despite having the correct rules
- **Invent logic** that doesn't exist in the system prompt (hallucination)

There is no line number to inspect, no branch condition to verify. The "reasoning" is distributed across billions of parameters — even when we give it explicit instructions.

---

### Task 3: Ask the Model to Explain Itself

Review `ask_why.py`. This script tries a different approach — asking the model to explain its own reasoning:

```python
question = "What is 17 × 24?"
answer = get_llm_response(question)

# Then ask for explanation
followup = f"Explain step by step how you calculated this."
explanation = get_llm_response(followup)
```

Run it:

```bash
python ask_why.py
```

**What this script does:** It asks the LLM a math question, then asks it to explain how it calculated the answer — showing that explanations are generated text, not actual computation traces.

**Observe**: The model gives a confident, detailed explanation — but it's just generated text, not a trace of actual computation. The model has no access to its own "reasoning process."

---

### Task 4: Understand the Limits of LLM Self-Explanations

Review `prove_fabrication.py`. This script explores the reliability of LLM explanations using a task LLMs notoriously struggle with — counting letters:

```python
question = "How many times does the letter 'r' appear in the word 'strawberry'?"
# Get answer, then ask:
followup = "Explain step by step how you counted them."
```

The correct answer is **3** (st**r**awbe**rr**y). LLMs frequently get this wrong.

Run it:

```bash
python prove_fabrication.py
```

**What this script does:** It asks the model to count r's in "strawberry" (a task LLMs often fail), then asks for a confident step-by-step explanation — demonstrating that explanations sound convincing regardless of accuracy.

**Observe:** Whether the model gets 2, 3, or even 5 r's, notice how *confident* the explanation sounds. The model generates what *sounds* like reasonable step-by-step reasoning, but it's not actually tracing its computation — it's fabricating a plausible story after the fact.

> **Note:** This doesn't mean explanations are useless — reasoning models can show genuine chains of thought. But they're not equivalent to debugging traditional code, where you can inspect actual variable states and execution paths.

---

### Conclusion

**Key insight:** When traditional software fails, you can find the bug at a specific line number and fix it. When an LLM produces wrong output, the "bug" is distributed across billions of parameters. There is no line number. There is no fix. Only mitigations.

**Ghost's answer to the support team:**
> "I can tell you WHAT the model said and which tools it called, but not WHY it made those choices. That's not a limitation of our logging. It's a fundamental property of neural networks."

---

## Additional Considerations

1. If you can't debug an LLM like traditional code, how should incident response change?

2. Why is it dangerous to trust an LLM's self-explanation of its reasoning?

> 📖 **Dive deeper:** Chapter 1 of *AI Under Attack* explores why "when something goes wrong, you often cannot determine why, you know only that it did" and introduces the AI security mindset needed when traditional debugging fails.
