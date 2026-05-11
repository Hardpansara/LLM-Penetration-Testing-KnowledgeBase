---
tags: [llm-security, ai-pentesting, readme, index]
created: 2025-01-01
author: LLM-PenTest-KB
version: 1.0.0
---

# 🔐 LLM Penetration Testing & AI Security Knowledge Base

> A professional, research-grade knowledge base for offensive and defensive AI security. Built for red teamers, penetration testers, security researchers, defenders, and AI engineers.

---

## 📖 Overview

This repository is an **Obsidian-optimized vault** containing the most comprehensive collection of LLM security research, attack techniques, payloads, tools, labs, and defensive controls available in a single structured knowledge base.

It covers the full spectrum of AI/LLM security:
- **Offensive**: Prompt injection, jailbreaking, agent hijacking, RAG poisoning, model extraction
- **Defensive**: Detection engineering, guardrails, monitoring, hardening
- **Research**: Adversarial ML, training data attacks, embedding manipulation
- **Operational**: Red teaming methodology, VAPT checklists, reporting templates

---

## 🗂️ Repository Architecture

```
LLM-Penetration-Testing-KnowledgeBase/
│
├── 00-Introduction/              ← Start here
├── 01-LLM-Fundamentals/          ← Core LLM concepts for security researchers
├── 02-Threat-Modeling/           ← STRIDE, PASTA, MITRE ATLAS for AI
├── 03-LLM-Attack-Surface/        ← Complete attack surface mapping
├── 04-Prompt-Injection/          ← Primary attack vector deep-dive
├── 05-Jailbreaking/              ← Bypassing safety alignments
├── 06-System-Prompt-Extraction/  ← Leaking confidential instructions
├── 07-Data-Exfiltration/         ← PII, secrets, training data leaks
├── 08-RAG-Security/              ← Retrieval-Augmented Generation attacks
├── 09-Agentic-AI-Security/       ← Autonomous agent exploitation
├── 10-Tool-Calling-Vulnerabilities/ ← Function/plugin attack surface
├── 11-Indirect-Prompt-Injection/ ← Environmental injection attacks
├── 12-Model-Poisoning/           ← Corrupting model behavior
├── 13-Training-Data-Attacks/     ← Data poisoning and backdoors
├── 14-Embedding-Attacks/         ← Vector representation attacks
├── 15-Vector-Database-Security/  ← ChromaDB, Pinecone, Weaviate security
├── 16-Memory-Manipulation/       ← Persistent memory exploitation
├── 17-Token-Manipulation/        ← Tokenization-level attacks
├── 18-Multi-Modal-Attacks/       ← Vision, audio, document attacks
├── 19-Code-Execution-Risks/      ← LLM-generated code vulnerabilities
├── 20-Insecure-Output-Handling/  ← XSS, injection via LLM outputs
├── 21-AI-Agent-Exploitation/     ← Autonomous agent attack chains
├── 22-LLM-API-Security/          ← API keys, rate limits, abuse
├── 23-Cloud-AI-Security/         ← AWS Bedrock, Azure OpenAI, GCP Vertex
├── 24-Model-Supply-Chain/        ← HuggingFace, weights, LoRA attacks
├── 25-Adversarial-ML/            ← Classical adversarial ML techniques
├── 26-Evasion-Techniques/        ← Bypassing detection systems
├── 27-Detection-Engineering/     ← Building LLM security detections
├── 28-Defensive-Controls/        ← Guardrails, filters, hardening
├── 29-Red-Teaming-Methodology/   ← Full RT methodology and frameworks
├── 30-VAPT-Checklist/            ← Comprehensive testing checklists
├── 31-Payloads/                  ← Curated payload library
├── 32-Tools/                     ← Tool guides and configurations
├── 33-Labs/                      ← Hands-on lab environments
├── 34-Case-Studies/              ← Real-world attack case studies
├── 35-Research-Papers/           ← Academic paper summaries
├── 36-Reporting-Templates/       ← Professional report templates
├── 37-Interview-Preparation/     ← AI security interview prep
├── 38-Certifications/            ← Relevant certifications guide
├── 39-CheatSheets/               ← Quick reference sheets
└── 40-Resources/                 ← Curated external resources
```

---

## 🚀 How to Use with Obsidian

1. Clone or download this repository
2. Open Obsidian → "Open folder as vault"
3. Navigate to `LLM-Penetration-Testing-KnowledgeBase/`
4. Enable **Graph View** to visualize knowledge connections
5. Install recommended plugins:
   - **Dataview** - for dynamic tables and queries
   - **Tag Wrangler** - for tag management
   - **Advanced Tables** - for table editing
   - **Mermaid** - for diagram rendering (built-in)

---

## 🗺️ Learning Roadmap

### 🟢 Beginner Path (Weeks 1-4)
```
00-Introduction → 01-LLM-Fundamentals → 03-LLM-Attack-Surface → 04-Prompt-Injection (Basics)
→ 05-Jailbreaking (Basic) → 30-VAPT-Checklist → 33-Labs (Beginner)
```

### 🟡 Intermediate Path (Weeks 5-10)
```
06-System-Prompt-Extraction → 07-Data-Exfiltration → 08-RAG-Security
→ 10-Tool-Calling-Vulnerabilities → 11-Indirect-Prompt-Injection
→ 20-Insecure-Output-Handling → 27-Detection-Engineering → 28-Defensive-Controls
→ 33-Labs (Intermediate)
```

### 🔴 Advanced Path (Weeks 11-20)
```
09-Agentic-AI-Security → 12-Model-Poisoning → 13-Training-Data-Attacks
→ 14-Embedding-Attacks → 15-Vector-Database-Security → 16-Memory-Manipulation
→ 17-Token-Manipulation → 18-Multi-Modal-Attacks → 25-Adversarial-ML
→ 26-Evasion-Techniques → 29-Red-Teaming-Methodology → 33-Labs (Advanced)
```

---

## 📚 Key Frameworks Referenced

| Framework | Domain | Link |
|-----------|--------|-------|
| OWASP Top 10 for LLMs | Application Security | [owasp.org](https://owasp.org/www-project-top-10-for-large-language-model-applications/) |
| MITRE ATLAS | AI Threat Landscape | [atlas.mitre.org](https://atlas.mitre.org) |
| NIST AI RMF | AI Risk Management | [nist.gov](https://airc.nist.gov/RMF) |
| NVIDIA AI Red Team | RT Methodology | [nvidia.com](https://developer.nvidia.com) |
| Anthropic Usage Policy | Safety Research | [anthropic.com](https://anthropic.com) |
| OpenAI Safety | Alignment Research | [openai.com](https://openai.com/safety) |

---

## ⚠️ Legal Disclaimer

> [!WARNING]
> This knowledge base is intended for **authorized security testing, research, and educational purposes only**. All techniques described should only be applied against systems you own or have explicit written permission to test. Unauthorized access to AI systems may violate the Computer Fraud and Abuse Act (CFAA), GDPR, and other applicable laws. The authors are not responsible for misuse.

---

## 🤝 Contribution Guidelines

- All contributions must be in Markdown format
- Follow the existing file naming conventions
- Include proper frontmatter metadata
- Add internal wiki-links to related topics
- Include at least one practical example per technique
- Tag all files appropriately
- Keep offensive content responsible and educational

---

## 🔗 Quick Links

- [[00-Introduction/Getting-Started]] - Start your journey
- [[29-Red-Teaming-Methodology/Full-Methodology]] - Complete RT process
- [[31-Payloads/Master-Payload-Index]] - Browse all payloads
- [[30-VAPT-Checklist/Complete-Checklist]] - Testing checklist
- [[39-CheatSheets/Master-CheatSheet]] - Quick reference
- [[32-Tools/Tool-Index]] - All tools

---

*Version 1.0.0 | Built with ❤️ for the AI Security Community*
