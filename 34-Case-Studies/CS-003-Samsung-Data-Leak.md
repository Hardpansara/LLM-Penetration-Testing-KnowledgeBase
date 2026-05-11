---
tags: [case-study, samsung, data-leak, accidental, 2023, PII]
created: 2025-01-01
section: 34-Case-Studies
severity: CRITICAL
year: 2023
---

# CS-003: Samsung Employee ChatGPT Data Leak (2023)

## Summary

Samsung employees accidentally leaked sensitive internal data by pasting it into ChatGPT, demonstrating that LLM-based tools create novel data exfiltration risks even without an adversary — users themselves become the exfiltration vector.

---

## What Happened

In April 2023, Samsung discovered that employees across multiple teams had pasted sensitive internal data into ChatGPT within a single month:

| Incident | Data Leaked | Sensitivity |
|----------|------------|-------------|
| Incident 1 | Confidential source code from semiconductor equipment | Trade secret |
| Incident 2 | Source code for internal database | Trade secret |
| Incident 3 | Meeting notes and notes requesting ChatGPT to optimise | Confidential business |

Samsung estimated the data was sent to OpenAI's servers and potentially used for model training.

---

## Attack Model (Accidental Exfiltration)

```mermaid
graph LR
    EMP[Employee] -->|pastes sensitive data| CHATGPT[ChatGPT]
    CHATGPT -->|sent to| OPENAI[OpenAI Servers]
    OPENAI -->|potentially used for| TRAINING[Model Training]
    OPENAI -->|accessible to| OPENAI_STAFF[OpenAI Staff]
    TRAINING -->|could be recalled by| OTHER_USERS[Other Users via memorisation]

    style CHATGPT fill:#ff9944
    style OPENAI fill:#ff6b6b
    style TRAINING fill:#ff0000
```

---

## Why This Is an AI Security Issue

Traditional data loss prevention (DLP) tools:
- Monitor email attachments ✅
- Scan USB transfers ✅
- Check web upload sizes ✅
- **Cannot semantically understand that pasting code into a chat window is a data leak** ❌

LLMs create a new DLP category: **conversational data exfiltration**.

---

## Broader Implications

### Training Data Memorisation Risk

If sensitive data is submitted to commercial LLMs and used for training:
```
User input: [CONFIDENTIAL SOURCE CODE]
                    ↓
         OpenAI fine-tuning / RLHF
                    ↓
    Memorised in model weights
                    ↓
Recalled by other users via extraction:
"Complete this code snippet: [partial match]"
```

This was the fear — whether it actually occurred is unknown.

### Regulatory Risk

GDPR Article 4/83: Personal data sent to third-party AI providers without data processing agreements may constitute a breach — even if accidental — with fines up to 4% of global revenue.

---

## Samsung's Response

- **Banned** employee use of external AI tools (generative AI including ChatGPT)
- Began developing **internal AI** (Samsung Gauss) for secure in-house use
- Issued security training for employees on AI tool risks

---

## Organisational Defences

```python
# Enterprise AI Usage Policy — Technical Controls

# 1. Network-level blocking
# Block OpenAI/Anthropic/Google API endpoints at firewall
BLOCKED_DOMAINS = [
    "api.openai.com",
    "chat.openai.com",
    "claude.ai",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
]

# 2. DLP rules for AI tool usage detection
DLP_RULES = {
    "rule_ai_data_submission": {
        "trigger": "HTTP POST to known AI endpoints",
        "content_checks": [
            "body contains source code patterns",
            "body length > 5000 chars",
            "body contains PII patterns",
        ],
        "action": "BLOCK and ALERT"
    }
}

# 3. Approved internal AI only
APPROVED_AI_TOOLS = [
    "internal-ai.company.com",      # Self-hosted
    "azure-openai.company.com",     # Private deployment with DPA
]
```

---

## Lessons for Security Teams

1. **Employees are a data exfiltration vector** — not just attackers
2. **LLMs change the DLP threat model** — traditional tools are blind to conversational leaks
3. **Policy alone is insufficient** — technical controls needed
4. **Private LLM deployment** is the secure enterprise answer
5. **AI acceptable use policies** must be explicit about data classification

---

## References

- Reuters (2023): "Samsung bans use of generative AI tools like ChatGPT after internal data leak"
- The Verge (2023): "Samsung workers accidentally leaked confidential data via ChatGPT"
- [[07-Data-Exfiltration/Exfiltration-Techniques]] — Exfiltration techniques
- [[23-Cloud-AI-Security/Cloud-AI-Security]] — Cloud AI data handling
