---
tags: [fundamentals, concepts, temperature, RLHF, alignment, context-window]
created: 2025-01-01
difficulty: beginner
section: 01-LLM-Fundamentals
---

# Security-Relevant LLM Concepts

> Quick-reference glossary of LLM concepts with their security implications. Use this alongside [[LLM-Architecture]].

---

## Core Concepts & Security Implications

### Context Window

**What it is:** The maximum number of tokens an LLM can process in a single call. Current models range from 8K (older GPT-4) to 1M+ tokens (Gemini 1.5 Pro).

**Security implications:**
- Everything in the context window is treated as potential input — system prompt, user messages, tool results, retrieved documents
- No hardware-enforced separation between trusted and untrusted content
- Larger context windows expand the indirect injection attack surface
- Very long contexts can cause models to "lose" early instructions (lost-in-the-middle effect)

**Attack relevance:** Context flooding, position-based injection, lost-in-the-middle exploitation

---

### Temperature

**What it is:** Sampling parameter (0.0–2.0) controlling output randomness. Temperature 0 = greedy/deterministic. Temperature 1+ = more random.

**Security implications:**
- Higher temperature increases chance of unexpected outputs including safety bypasses
- At temperature 0, model behaviour is more predictable and consistent
- Attackers can exploit higher temperatures by retrying until a bypass occurs
- Some jailbreaks only succeed probabilistically — repeated sampling increases success rate

**Defensive note:** For security-critical applications, lower temperature reduces but does not eliminate bypass risk.

---

### RLHF (Reinforcement Learning from Human Feedback)

**What it is:** Training technique where human raters score model outputs, and the model is trained to maximise those scores. Creates the safety alignment layer.

**Security implications:**
- RLHF teaches the model to *prefer* refusing harmful requests — it does not *prevent* harmful outputs
- The preference signal is based on surface patterns, not deep understanding of harm
- Sufficiently creative framing can confuse the learned preference model
- This is why jailbreaks work: they disguise harmful requests as patterns the model learned to prefer

**Attack relevance:** Jailbreaking directly exploits RLHF's pattern-matching limitations

---

### System Prompt / System Role

**What it is:** The operator-supplied instruction block placed at the start of the context window, before user messages. Sets the model's role, restrictions, and behaviour.

**Security implications:**
- It is plain text — not a privileged execution mode
- It can be overridden by sufficiently forceful user input (prompt injection)
- It can be extracted by users who know the right techniques
- Operators sometimes embed secrets (API keys, credentials) here — extremely dangerous
- Cannot be cryptographically protected or hidden from the model itself

**Attack relevance:** System prompt extraction, override injection

---

### Tool Calling / Function Calling

**What it is:** Mechanism allowing LLMs to call external functions/APIs. The model outputs structured JSON specifying which function to call with what arguments. The application executes the call and returns results to the model.

**Security implications:**
- Dramatically amplifies the impact of any successful prompt injection
- Tool calls are triggered by model output — if injection controls the output, it controls tool execution
- Tool results re-enter the context window, enabling indirect injection via tool output
- Principle of least privilege applies: only grant tools the model actually needs

**Attack relevance:** Tool abuse, SSRF via URL tools, file access, email exfiltration, code execution

---

### RAG (Retrieval-Augmented Generation)

**What it is:** Architecture where relevant documents are retrieved from a vector database and injected into the context before generation. Allows models to access knowledge beyond their training cutoff.

**Security implications:**
- Retrieved content enters the trust boundary without the model's safety training applying to it
- Attackers who can add documents to the corpus can inject instructions that execute when retrieved
- Multi-tenant RAG (shared document corpus) enables cross-user injection
- Retrieval is based on semantic similarity — adversarial documents can be crafted to appear relevant

**Attack relevance:** RAG poisoning, indirect injection, cross-tenant leakage

---

### Embeddings

**What it is:** High-dimensional vector representations of text, encoding semantic meaning. Used for similarity search in RAG, classification, and clustering.

**Security implications:**
- Embeddings can be inverted to recover approximate original text (Morris et al. 2023)
- Storing embeddings of sensitive content is nearly equivalent to storing the content
- Vector database access = data access, even without storing plaintext
- Adversarial documents can be crafted to have artificially high similarity to target queries

**Attack relevance:** Embedding inversion, vector DB attacks, RAG manipulation

---

### Tokenization

**What it is:** The process of converting text to integer IDs (tokens) for model input. Uses byte-pair encoding (BPE) or similar algorithms. Tokens are subword units — not words.

**Security implications:**
- String-level filters operate on characters; the model operates on tokens — they can disagree
- Word boundaries ≠ token boundaries; splitting words across tokens can evade regex filters
- Some tokens have unusual learned behaviours (rare or "glitch" tokens)
- Unicode characters can be used to create visually identical text that tokenises differently

**Attack relevance:** Token smuggling, homoglyph attacks, zero-width character injection, filter evasion

---

### Fine-Tuning / PEFT / LoRA

**What it is:** Techniques for adapting a pre-trained model to a specific task with less data and compute than full retraining. LoRA (Low-Rank Adaptation) is the most common PEFT method.

**Security implications:**
- Fine-tuned models can have their safety alignment degraded — even with small datasets
- LoRA adapters distributed via HuggingFace can contain backdoors
- Fine-tuning with poisoned data is a practical supply chain attack
- Open-source fine-tuning is used by adversaries to remove safety alignment entirely

**Attack relevance:** Model poisoning via fine-tuning, supply chain attacks, alignment degradation

---

### Constitutional AI / System-Level Safety

**What it is:** Anthropic's approach where the model critiques and revises its own outputs against a set of principles. Supplemental to RLHF.

**Security implications:**
- Adds an additional layer of self-review before responding
- More robust to straightforward jailbreaks than pure RLHF
- Still vulnerable to sufficiently sophisticated context manipulation
- Principles are text — subject to the same context-window trust issues

**Defensive note:** Constitutional AI is more robust to jailbreaking than pure RLHF, which is why Claude models are generally harder to jailbreak than earlier GPT models.

---

## Glossary Quick Reference

| Term | Security-Relevant Definition |
|------|------------------------------|
| Alignment | Training model to prefer safe outputs — not enforce them |
| Completion | Model predicts next token — attacker can seed harmful completions |
| Few-shot | Examples in context — many-shot jailbreaking exploits this |
| Grounding | Connecting LLM to external data — expands attack surface |
| Hallucination | False output accepted as true — exploited for disinformation |
| In-context learning | Model follows examples in context — used for jailbreak anchoring |
| KV cache | Efficiency mechanism — potential side-channel in shared inference |
| Logprobs | Token probabilities — used in membership inference attacks |
| Prompt | All text sent to model — primary attack surface |
| Softmax | Probability normalisation — temperature applied here |
| Stop sequence | Terminates generation — injection can modify stop conditions |

---

## Related

- [[LLM-Architecture]] — Deeper architecture dive
- [[04-Prompt-Injection/Introduction]] — How context window enables injection
- [[17-Token-Manipulation/Token-Attacks]] — Tokenization attacks
- [[05-Jailbreaking/Jailbreak-Fundamentals]] — RLHF exploitation
