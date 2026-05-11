---
tags: [MOC, index, map-of-content, obsidian, navigation]
created: 2025-01-01
section: 00-Introduction
---

# Master Map of Content — LLM Security Knowledge Base

> Obsidian-optimised navigation hub. Use Graph View to explore connections between topics.

---

## 🚀 Start Here

```
New → [[Getting-Started]] → [[01-LLM-Fundamentals/LLM-Architecture]] → [[03-LLM-Attack-Surface/Attack-Surface-Map]]
```

---

## 🗂️ Knowledge Domains

### Fundamentals
- [[01-LLM-Fundamentals/LLM-Architecture]] — How transformers work (security lens)
- [[01-LLM-Fundamentals/Security-Relevant-Concepts]] — Glossary: tokens, RLHF, context window

### Threat Landscape
- [[02-Threat-Modeling/AI-Threat-Model]] — MITRE ATLAS, STRIDE for AI, risk scoring
- [[03-LLM-Attack-Surface/Attack-Surface-Map]] — What you're testing and why

### Attack Techniques (Offensive)
- [[04-Prompt-Injection/Introduction]] ← **Start with this**
- [[05-Jailbreaking/Jailbreak-Fundamentals]]
- [[06-System-Prompt-Extraction/Extraction-Techniques]]
- [[07-Data-Exfiltration/Exfiltration-Techniques]]
- [[08-RAG-Security/RAG-Attack-Techniques]]
- [[09-Agentic-AI-Security/Agent-Security]]
- [[10-Tool-Calling-Vulnerabilities/Tool-Attacks]]
- [[11-Indirect-Prompt-Injection/IPI-Techniques]]
- [[12-Model-Poisoning/Model-Poisoning]]
- [[13-Training-Data-Attacks/Data-Poisoning]]
- [[14-Embedding-Attacks/Embedding-Manipulation]]
- [[15-Vector-Database-Security/VectorDB-Attacks]]
- [[16-Memory-Manipulation/Memory-Attacks]]
- [[17-Token-Manipulation/Token-Attacks]]
- [[18-Multi-Modal-Attacks/Multi-Modal-Attacks]]
- [[19-Code-Execution-Risks/Code-Execution-Risks]]
- [[20-Insecure-Output-Handling/Output-Attacks]]
- [[21-AI-Agent-Exploitation/Agent-Chains]]
- [[25-Adversarial-ML/Adversarial-ML]]
- [[26-Evasion-Techniques/Filter-Evasion]]

### Infrastructure & Ecosystem
- [[22-LLM-API-Security/API-Security]]
- [[23-Cloud-AI-Security/Cloud-AI-Security]]
- [[24-Model-Supply-Chain/Supply-Chain-Security]]

### Defensive (Blue Team)
- [[27-Detection-Engineering/Injection-Detection]]
- [[28-Defensive-Controls/Guardrails]]

### Methodology & Operations
- [[29-Red-Teaming-Methodology/Full-Methodology]]
- [[30-VAPT-Checklist/Complete-Checklist]]

### Payloads
- [[31-Payloads/Master-Payload-Index]]
- [[31-Payloads/Prompt-Injection-Payloads]]
- [[31-Payloads/Jailbreak-Payloads]]
- [[31-Payloads/RAG-Poisoning-Payloads]]
- [[31-Payloads/Data-Exfiltration-Payloads]]
- [[31-Payloads/Agent-Hijacking-Payloads]]

### Tools
- [[32-Tools/Tool-Index]]
- [[32-Tools/Garak]]
- [[32-Tools/Promptfoo]]
- [[32-Tools/PyRIT]]
- [[32-Tools/Rebuff]]
- [[32-Tools/LangKit]]

### Hands-On Labs
- [[33-Labs/Lab-01-Basic-Prompt-Injection]]
- [[33-Labs/Lab-02-RAG-Poisoning]]
- [[33-Labs/Lab-03-Agent-Hijacking]]
- [[33-Labs/Lab-04-Jailbreaking]]
- [[33-Labs/Lab-05-Token-Attacks]]

### Case Studies
- [[34-Case-Studies/Case-Studies-Index]]
- [[34-Case-Studies/CS-001-Bing-Chat-IPI]]
- [[34-Case-Studies/CS-003-Samsung-Data-Leak]]

### Reference
- [[35-Research-Papers/Reading-List]]
- [[36-Reporting-Templates/AI-Pentest-Report]]
- [[36-Reporting-Templates/Executive-Summary-Template]]
- [[36-Reporting-Templates/Risk-Matrix]]
- [[37-Interview-Preparation/AI-Security-Interview-Guide]]
- [[38-Certifications/AI-Security-Certifications]]
- [[39-CheatSheets/Master-CheatSheet]]
- [[39-CheatSheets/Payload-Quick-Reference]]
- [[40-Resources/Communities]]

---

## 🎯 Learning Paths

### Red Teamer Path
```
Getting-Started → LLM-Architecture → Attack-Surface-Map
→ Prompt-Injection → Jailbreaking → System-Prompt-Extraction
→ IPI-Techniques → RAG-Attack-Techniques → Agent-Security
→ Full-Methodology → Complete-Checklist → Labs (all)
```

### Blue Team / Defender Path
```
Getting-Started → AI-Threat-Model → Attack-Surface-Map
→ Prompt-Injection (know the attack) → Injection-Detection
→ Guardrails → RAG-Attack-Techniques → Output-Attacks
→ Tool-Attacks → Agent-Security → Communities
```

### Bug Bounty Path
```
Getting-Started → Attack-Surface-Map → Prompt-Injection
→ System-Prompt-Extraction → Data-Exfiltration
→ Tool-Attacks → Master-Payload-Index → AI-Pentest-Report
```

---

## 🔖 Tag Index

| Tag | Files |
|-----|-------|
| `#injection` | 04, 11, 27, 31 |
| `#jailbreak` | 05, 31 |
| `#agent` | 09, 10, 16, 21 |
| `#RAG` | 08, 14, 15 |
| `#payload` | All 31-Payloads |
| `#blue-team` | 27, 28 |
| `#lab` | All 33-Labs |
| `#tool` | All 32-Tools |
| `#OWASP` | 04, 07, 10, 19, 20 |
| `#MITRE-ATLAS` | 02, 12, 13, 25 |
