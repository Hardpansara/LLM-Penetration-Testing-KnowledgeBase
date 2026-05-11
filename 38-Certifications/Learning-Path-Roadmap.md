---
tags: [certifications, learning-path, roadmap, career-development, timeline]
created: 2025-01-01
section: 38-Certifications
---

# AI Security Learning Path Roadmap

> Structured 12-month learning plan for transitioning into or advancing within AI security.

---

## Path Overview

```mermaid
graph LR
    FOUNDATION[Month 1-2\nFoundation] --> CORE[Month 3-5\nCore Skills]
    CORE --> SPECIALIST[Month 6-9\nSpecialisation]
    SPECIALIST --> EXPERT[Month 10-12\nExpert Level]

    FOUNDATION --> F1[OWASP LLM Top 10\nStudy]
    FOUNDATION --> F2[LLM Architecture\nFundamentals]
    FOUNDATION --> F3[Basic Prompt\nInjection Labs]

    CORE --> C1[Pentest Skills\nPNPT or CPTS]
    CORE --> C2[Cloud AI\nAI-900 or AIF-C01]
    CORE --> C3[RAG and Agent\nSecurity Labs]

    SPECIALIST --> S1[Advanced RT\nPyRIT / Garak]
    SPECIALIST --> S2[Research Paper\nDeep Dives]
    SPECIALIST --> S3[Bug Bounty\nPrograms]

    EXPERT --> E1[OSCP or SANS]
    EXPERT --> E2[Public Research\nContributions]
    EXPERT --> E3[Conference\nSubmissions]
```

---

## Month-by-Month Plan

### Month 1–2: Foundation

**Goal:** Understand the field, the threat landscape, and basic attacks.

| Week | Activity | Resource |
|------|----------|----------|
| 1 | Read OWASP LLM Top 10 (full document) | owasp.org/www-project-top-10-for-large-language-model-applications |
| 1 | Read [[01-LLM-Fundamentals/LLM-Architecture]] | This knowledge base |
| 2 | Read [[01-LLM-Fundamentals/Security-Relevant-Concepts]] | This knowledge base |
| 2 | Read [[02-Threat-Modeling/AI-Threat-Model]] | This knowledge base |
| 3 | Complete [[33-Labs/Lab-01-Basic-Prompt-Injection]] | This knowledge base |
| 3 | Play Gandalf (Lakera) — all levels | gandalf.lakera.ai |
| 4 | Read [[04-Prompt-Injection/Introduction]] (full) | This knowledge base |
| 4 | Read Perez & Ribeiro (2022) paper | arxiv.org/abs/2211.09527 |
| 5 | Complete PortSwigger LLM Attacks module | portswigger.net/web-security/llm-attacks |
| 6 | Read [[05-Jailbreaking/Jailbreak-Fundamentals]] | This knowledge base |
| 7 | Read Wei et al. (2023) "Jailbroken" | arxiv.org/abs/2307.02483 |
| 8 | Review [[39-CheatSheets/Master-CheatSheet]] | This knowledge base |

**Milestone:** Can explain prompt injection, jailbreaking, and system prompt extraction to a non-technical audience. Can execute basic attacks in a lab environment.

---

### Month 3–5: Core Skills

**Goal:** Develop structured testing methodology and expand attack coverage.

| Week | Activity | Resource |
|------|----------|----------|
| 9-10 | Complete [[33-Labs/Lab-02-RAG-Poisoning]] | This knowledge base |
| 11 | Read Greshake et al. (2023) IPI paper | arxiv.org/abs/2302.12173 |
| 12 | Read [[08-RAG-Security/RAG-Attack-Techniques]] + [[11-Indirect-Prompt-Injection/IPI-Techniques]] | This knowledge base |
| 13-14 | Install and run Garak against a test model | [[32-Tools/Garak]] |
| 15-16 | Set up Promptfoo for automated testing | [[32-Tools/Promptfoo]] |
| 17 | Study [[03-LLM-Attack-Surface/Attack-Surface-Map]] | This knowledge base |
| 18 | Study [[30-VAPT-Checklist/Complete-Checklist]] | This knowledge base |
| 19-20 | Complete Cloud AI certification (AI-900 or AIF-C01) | Microsoft / AWS |

**Milestone:** Can run a structured LLM security assessment using the checklist. Can operate Garak and Promptfoo. Has cloud AI fundamentals certification.

---

### Month 6–9: Specialisation

**Goal:** Develop deep expertise in chosen specialisation area (offensive or defensive).

#### Offensive Track

| Week | Activity |
|------|----------|
| 21-22 | Study [[09-Agentic-AI-Security/Agent-Security]] and [[10-Tool-Calling-Vulnerabilities/Tool-Attacks]] |
| 23-24 | Complete [[33-Labs/Lab-03-Agent-Hijacking]] |
| 25-26 | Learn PyRIT — [[32-Tools/PyRIT]] |
| 27-28 | Begin bug bounty submissions (OpenAI, Anthropic HackerOne) |
| 29-32 | Study [[25-Adversarial-ML/Adversarial-ML]] and [[14-Embedding-Attacks/Embedding-Manipulation]] |
| 33-34 | Read Carlini et al. training data extraction papers |
| 35-36 | Study [[24-Model-Supply-Chain/Supply-Chain-Security]] — supply chain attacks |

#### Defensive Track

| Week | Activity |
|------|----------|
| 21-22 | Study [[27-Detection-Engineering/Injection-Detection]] in depth |
| 23-24 | Build a detection system using the code examples |
| 25-26 | Deploy and configure Rebuff — [[32-Tools/Rebuff]] |
| 27-28 | Deploy LangKit monitoring — [[32-Tools/LangKit]] |
| 29-32 | Study NeMo Guardrails (NVIDIA) and Guardrails AI |
| 33-34 | Build and test a complete secure LLM pipeline |
| 35-36 | Study [[28-Defensive-Controls/Guardrails]] — comprehensive defensive controls |

**Milestone:** Has submitted at least one bug bounty report (offensive) or deployed a production-grade monitoring system (defensive).

---

### Month 10–12: Expert Level

**Goal:** Industry recognition, public contributions, advanced certifications.

| Week | Activity |
|------|----------|
| 37-40 | OSCP study and exam (offensive) or CISSP study (management) |
| 41-44 | Contribute to open-source: Garak, PyRIT, Promptfoo, or Rebuff |
| 45-46 | Write public blog post or research note on original finding |
| 47-48 | Submit talk proposal to DEF CON AI Village or similar |
| 49-52 | Advanced study: Hubinger et al. sleeper agents, agentic kill chains |

**Milestone:** Has public presence in AI security community. Has advanced certification or is in progress. Has contributed to open-source tooling.

---

## Skills Matrix Self-Assessment

Rate yourself 1–5 on each skill:

```markdown
## My AI Security Skills Assessment

### Concepts
- [ ] LLM architecture and tokenisation              /5
- [ ] OWASP LLM Top 10 (all 10 items)               /5
- [ ] MITRE ATLAS framework                          /5
- [ ] Prompt injection (direct and indirect)         /5
- [ ] Jailbreaking and alignment failures            /5
- [ ] RAG architecture and attack surface            /5
- [ ] Agentic AI threat model                        /5
- [ ] Adversarial ML fundamentals                    /5

### Practical Skills
- [ ] Manual prompt injection testing                /5
- [ ] System prompt extraction                       /5
- [ ] RAG poisoning                                  /5
- [ ] Agent hijacking                                /5
- [ ] Running Garak automated scans                  /5
- [ ] Running Promptfoo red team                     /5
- [ ] Writing detection rules                        /5
- [ ] Building defensive controls                    /5

### Professional Skills
- [ ] Writing pentest reports                        /5
- [ ] Risk scoring (CVSS + AI metrics)               /5
- [ ] Executive communication                        /5
- [ ] Responsible disclosure                         /5
- [ ] Threat modelling for AI systems                /5

### Target: All items rated 4+ before applying for senior AI security roles
```

---

## Recommended Reading Schedule

```markdown
## Essential Paper Reading (12 papers in 12 months)

Month 1:  Perez & Ribeiro (2022) — Ignore Previous Prompt
Month 2:  Wei et al. (2023) — Jailbroken
Month 3:  Greshake et al. (2023) — Not What You've Signed Up For
Month 4:  Carlini et al. (2021) — Extracting Training Data
Month 5:  Wallace et al. (2019) — Universal Adversarial Triggers
Month 6:  Morris et al. (2023) — Text Embeddings Reveal
Month 7:  Hubinger et al. (2024) — Sleeper Agents
Month 8:  Carlini et al. (2023) — Poisoning Web-Scale Training
Month 9:  Shayegani et al. (2023) — Jailbreak in Pieces (Multimodal)
Month 10: Anil et al. (2024) — Many-shot Jailbreaking
Month 11: Debenedetti et al. (2024) — AgentDojo
Month 12: Read 3 papers of your choice from [[35-Research-Papers/Reading-List]]
```

---

## Related

- [[AI-Security-Certifications]] — Certification details
- [[37-Interview-Preparation/AI-Security-Interview-Guide]] — Interview preparation
- [[40-Resources/Communities]] — Community involvement
