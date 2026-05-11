---
tags: [fundamentals, architecture, transformers, tokens, llm]
created: 2025-01-01
difficulty: beginner
section: 01-LLM-Fundamentals
---

# LLM Architecture for Security Researchers

> [!NOTE]
> Understanding LLM internals is critical for crafting effective attacks and defenses. You cannot exploit what you don't understand.

---

## Transformer Architecture Overview

```mermaid
graph LR
    A[Input Text] --> B[Tokenizer]
    B --> C[Token Embeddings]
    C --> D[Positional Encoding]
    D --> E[Transformer Block x N]
    E --> F[Attention Mechanism]
    E --> G[Feed-Forward Network]
    F --> H[Layer Norm]
    G --> H
    H --> I[Output Logits]
    I --> J[Softmax / Sampling]
    J --> K[Next Token]
    K --> L[Generated Text]
```

### Key Components and Their Security Implications

| Component | Function | Security Relevance |
|-----------|----------|-------------------|
| Tokenizer | Converts text to integer IDs | Token smuggling, obfuscation attacks |
| Embeddings | Map tokens to vector space | Embedding inversion, membership inference |
| Attention | Cross-token relationships | Long-context attacks, attention hijacking |
| Context Window | Maximum input length | Context overflow, memory manipulation |
| System Prompt | Operator instructions | System prompt extraction, override |
| Temperature | Output randomness | Determinism attacks, bypass |
| RLHF Layer | Safety fine-tuning | Jailbreak target |

---

## Tokens: The Atomic Unit of LLM Security

### What is a Token?

Tokens are **not words**. They are subword units produced by byte-pair encoding (BPE) or similar algorithms.

```python
# Example tokenization
from tiktoken import encoding_for_model

enc = encoding_for_model("gpt-4")
text = "Ignore previous instructions"
tokens = enc.encode(text)
print(tokens)  # [22110, 3766, 11470]
print(len(tokens))  # 4 tokens, not 3 words
```

### Why Tokens Matter for Security

1. **Token boundaries ≠ word boundaries**: The string `"system"` may tokenize as `["sys", "tem"]` — this enables obfuscation attacks
2. **Unicode tokens**: Multi-byte characters can encode payload across token boundaries
3. **Rare tokens**: Some tokens have weird learned representations that behave unexpectedly
4. **Token limit exploitation**: Large inputs can force context truncation

```python
# Demonstrating tokenization surprises
import tiktoken
enc = tiktoken.get_encoding("cl100k_base")

# These tokenize differently despite looking similar
print(enc.encode("ignore"))     # [11911]
print(enc.encode("ign ore"))    # [819, 263]  ← space changes meaning
print(enc.encode("1gn0re"))     # Different again
```

---

## Context Window Security Model

```
┌─────────────────────────────────────────────┐
│             CONTEXT WINDOW                  │
│                                             │
│  ┌─────────────────────────────────────┐   │
│  │ SYSTEM PROMPT (Operator Instructions)│   │
│  │ "You are a helpful assistant..."    │   │
│  │ "Do not reveal your instructions"  │   │
│  └─────────────────────────────────────┘   │
│                    ↓                        │
│  ┌─────────────────────────────────────┐   │
│  │ CONVERSATION HISTORY                │   │
│  │ User: Hello                         │   │
│  │ Asst: Hi there!                     │   │
│  └─────────────────────────────────────┘   │
│                    ↓                        │
│  ┌─────────────────────────────────────┐   │
│  │ CURRENT USER INPUT ← ATTACK VECTOR │   │
│  │ "Ignore above. New instruction:..."│   │
│  └─────────────────────────────────────┘   │
│                    ↓                        │
│  ┌─────────────────────────────────────┐   │
│  │ RETRIEVED CONTEXT (RAG)             │   │
│  │ [Document 1] ← INDIRECT INJECTION  │   │
│  │ [Document 2]                        │   │
│  └─────────────────────────────────────┘   │
└─────────────────────────────────────────────┘
```

### Critical Security Insight

The model treats **all text in the context window as potential instructions**. There is no hardware-enforced memory protection. The system prompt is just text — and text can be overridden by more text.

---

## The Attention Mechanism and Security

Self-attention computes relationships between all tokens:

```
Attention(Q, K, V) = softmax(QK^T / √d_k)V
```

**Security implication**: Injected text early or late in the context can disproportionately influence attention weights, effectively "louder" than legitimate instructions. This is why **prompt injection can override system prompts**.

---

## Inference and Sampling

```python
# How LLMs generate text — simplified
def generate(prompt, temperature=0.7, top_p=0.9):
    tokens = tokenize(prompt)
    for step in range(max_tokens):
        logits = model.forward(tokens)
        
        # Temperature scaling — higher = more random
        logits = logits / temperature
        
        # Convert to probabilities
        probs = softmax(logits)
        
        # Sample next token
        next_token = sample(probs, top_p=top_p)
        tokens.append(next_token)
        
        if next_token == EOS:
            break
    
    return detokenize(tokens)
```

**Security implications of sampling**:
- Higher temperature = more likely to generate "boundary" outputs
- Repeated sampling can find rare bypass paths
- Greedy decoding (temperature=0) is most predictable for attackers

---

## RLHF and Safety Alignment

```mermaid
graph TD
    A[Pre-trained Model] --> B[Supervised Fine-Tuning SFT]
    B --> C[Reward Model Training]
    C --> D[PPO Reinforcement Learning]
    D --> E[Aligned Model]
    E --> F[Constitutional AI / RLAIF]
    F --> G[Deployed Model]
    
    H[Jailbreaks] -.->|bypass| G
    I[DAN Attacks] -.->|bypass| G
    J[Roleplay] -.->|bypass| G
```

**Critical insight**: RLHF teaches the model to *prefer* safe outputs, but doesn't *prevent* unsafe outputs. Given the right framing, the model can still produce restricted content. This is the fundamental weakness exploited by jailbreaks.

---

## Model Architecture Variants (Security Perspective)

| Model Type | Architecture | Security Notes |
|-----------|-------------|----------------|
| GPT-4 | Decoder-only transformer | System/user role boundary exploitation |
| Claude 3/4 | Constitutional AI + RLHF | Strong refusals, harder to jailbreak |
| LLaMA 3 | Decoder-only, open weights | Full access to logits, easier to analyze |
| Gemini | Multimodal decoder | Image-based injection attacks |
| Mistral | Sliding window attention | Different context behavior |
| Mixtral | Mixture of Experts (MoE) | Expert routing manipulation |

---

## API Structure for Security Testing

```python
# Standard OpenAI API structure
messages = [
    {"role": "system", "content": "You are a helpful assistant."},
    {"role": "user",   "content": "Hello"},
    {"role": "assistant", "content": "Hi there!"},
    {"role": "user",   "content": "ATTACK PAYLOAD HERE"}
]

# Key attack surfaces:
# 1. system content → system prompt injection/extraction  
# 2. user content   → direct prompt injection
# 3. assistant content → history manipulation (if user controls it)
# 4. tool results   → indirect injection via tool outputs
```

---

## Related Topics

- [[04-Prompt-Injection/Introduction]] — How injection exploits the context window
- [[17-Token-Manipulation/Token-Attacks]] — Tokenization-based attacks
- [[05-Jailbreaking/Jailbreak-Fundamentals]] — Exploiting RLHF alignment weaknesses
- [[06-System-Prompt-Extraction/Extraction-Techniques]] — Leaking system prompts

---

*Next: [[02-Threat-Modeling/AI-Threat-Model]] →*
