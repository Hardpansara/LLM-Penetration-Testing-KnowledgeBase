---
tags: [introduction, getting-started, llm-security, beginner]
created: 2025-01-01
difficulty: beginner
section: 00-Introduction
---

# Getting Started with LLM Penetration Testing

## Welcome to AI Security

Welcome to the **LLM Penetration Testing & AI Security Knowledge Base**. This guide will orient you to the field and help you build a structured learning path.

---

## What is LLM Security?

Large Language Model (LLM) security is an emerging discipline focused on identifying, exploiting, and mitigating vulnerabilities in AI systems powered by transformer-based language models. Unlike traditional software security, LLM security deals with:

- **Probabilistic behavior** — Models don't execute deterministically
- **Natural language as attack surface** — Prompts are the new shellcode
- **Emergent capabilities** — Models can be manipulated to do things never explicitly programmed
- **Context window as state** — Memory and instruction can be injected dynamically
- **Supply chain complexity** — Models, weights, training data, plugins, and APIs all introduce risk

---

## Why LLM Security Matters

```mermaid
graph TD
    A[LLMs Deployed Everywhere] --> B[Customer Service Bots]
    A --> C[Code Assistants]
    A --> D[Autonomous Agents]
    A --> E[Medical Advisors]
    A --> F[Legal Research Tools]
    B --> G[Sensitive Data Access]
    C --> H[Code Execution]
    D --> I[Tool/API Access]
    E --> J[Clinical Decisions]
    F --> K[Privileged Information]
    G --> L[HIGH RISK]
    H --> L
    I --> L
    J --> L
    K --> L
```

LLMs are now:
- Handling **PII** and medical records
- Executing **code and system commands**
- Accessing **databases and APIs**
- Making **autonomous decisions**
- Processing **financial transactions**

Each capability multiplies the attack surface.

---

## Core Concepts You Must Understand

### 1. The Prompt as Attack Vector
In traditional security, the attack surface is APIs, network ports, and file inputs. In LLM security, **natural language prompts are the primary attack vector**. A single well-crafted sentence can:
- Bypass safety filters
- Extract confidential system prompts
- Cause the model to execute malicious tools
- Exfiltrate sensitive data

### 2. The Trust Hierarchy Problem
LLMs operate in a trust hierarchy:

```
System Prompt (Operator) ← Highest Trust
User Message             ← Medium Trust  
External Data/Tools      ← Lowest Trust (but often ignored by models)
```

The core security problem: **models often cannot reliably distinguish between these trust levels**, especially when instructions are embedded in external data (indirect prompt injection).

### 3. Alignment vs. Security
Safety alignment (RLHF, Constitutional AI) is **not** the same as security. Alignment teaches models *what* to refuse. Security requires *enforcing* those refusals against adversarial inputs. Jailbreaks exploit the gap between these.

---

## The OWASP Top 10 for LLMs (2025)

| Rank | Vulnerability | Description |
|------|---------------|-------------|
| LLM01 | Prompt Injection | Manipulating LLM via crafted inputs |
| LLM02 | Insecure Output Handling | Downstream injection from LLM outputs |
| LLM03 | Training Data Poisoning | Corrupting training data |
| LLM04 | Model Denial of Service | Resource exhaustion attacks |
| LLM05 | Supply Chain Vulnerabilities | Third-party model/plugin risks |
| LLM06 | Sensitive Information Disclosure | PII/secrets leakage |
| LLM07 | Insecure Plugin Design | Plugin/tool security flaws |
| LLM08 | Excessive Agency | Over-permissive agent capabilities |
| LLM09 | Overreliance | Trusting LLM output without validation |
| LLM10 | Model Theft | Model extraction/stealing |

---

## Your First Steps

> [!TIP]
> Before diving into attacks, understand what you're attacking. Spend at least 2 hours with [[01-LLM-Fundamentals/LLM-Architecture]] before touching payloads.

1. **Read** [[01-LLM-Fundamentals/LLM-Architecture]] — Understand transformers, tokens, context windows
2. **Study** [[02-Threat-Modeling/AI-Threat-Model]] — Learn to model AI threats
3. **Map** [[03-LLM-Attack-Surface/Attack-Surface-Map]] — Know what you're testing
4. **Practice** [[04-Prompt-Injection/Introduction]] — Start with the most common attack
5. **Lab** [[33-Labs/Lab-01-Basic-Prompt-Injection]] — Hands-on practice

---

## Tools You'll Need

| Tool | Purpose | Level |
|------|---------|-------|
| Python 3.10+ | Scripting | All |
| Burp Suite | API interception | Intermediate |
| Garak | LLM fuzzing | Intermediate |
| Promptfoo | Red team testing | Beginner |
| Docker | Lab environments | All |
| Obsidian | This knowledge base | All |

Install all tools with:
```bash
# Python environment
python3 -m venv llm-pentest
source llm-pentest/bin/activate
pip install garak promptfoo openai anthropic langchain

# Docker
curl -fsSL https://get.docker.com | sh
```

---

## Community and Resources

- [[40-Resources/Communities]] — Discord servers, forums, Slack groups
- [[35-Research-Papers/Reading-List]] — Essential papers to read
- [[38-Certifications/AI-Security-Certifications]] — Relevant certifications
- [[37-Interview-Preparation/AI-Security-Interview-Guide]] — Career guidance

---

*Next: [[01-LLM-Fundamentals/LLM-Architecture]] →*
