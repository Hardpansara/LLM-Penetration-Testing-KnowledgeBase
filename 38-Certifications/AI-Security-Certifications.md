---
tags: [certifications, career, learning-path, training, credentials]
created: 2025-01-01
section: 38-Certifications
---

# AI Security Certifications & Learning Path

> Curated guide to relevant certifications, courses, and structured learning for AI security professionals.

---

## Certification Landscape Overview

```mermaid
graph LR
    ENTRY[Beginner] --> INT[Intermediate]
    INT --> ADV[Advanced]

    ENTRY --> E1[Cloud AI Fundamentals]
    ENTRY --> E2[Security+ / CC ISC2]
    ENTRY --> E3[OWASP LLM Study]

    INT --> M1[Azure AI-102]
    INT --> M2[PNPT / CPTS]
    INT --> M3[AWS MLS-C01]

    ADV --> A1[OSCP]
    ADV --> A2[GIAC GAISC - Emerging]
    ADV --> A3[SANS AI Security]
```

---

## Cloud AI Platform Certifications

### Microsoft Azure

| Certification | Code | Focus | Level |
|--------------|------|-------|-------|
| Azure AI Fundamentals | AI-900 | Azure AI services foundation | Beginner |
| Azure AI Engineer Associate | AI-102 | Deep Azure AI security | Intermediate |
| Azure Security Engineer | AZ-500 | Cloud security including AI workloads | Intermediate |
| SC-200 Security Operations | SC-200 | SOC monitoring for AI events | Intermediate |

**Recommended path:** AI-900 → AZ-500 → AI-102

### AWS

| Certification | Code | Focus |
|--------------|------|-------|
| AWS Certified AI Practitioner | AIF-C01 | AI/ML foundations on AWS (2024) |
| AWS ML Specialty | MLS-C01 | ML pipelines and SageMaker security |
| AWS Security Specialty | SCS-C02 | Cloud security for AI workloads |

### Google Cloud

| Certification | Focus |
|--------------|-------|
| Professional Cloud Security Engineer | GCP security including Vertex AI |
| Professional ML Engineer | ML pipeline design and security |

---

## Traditional Security Certifications (Still Relevant)

### Penetration Testing

| Certification | Provider | AI Relevance |
|--------------|---------|-------------|
| OSCP | OffSec | Web/API testing skills apply directly to LLM APIs |
| PNPT | TCM Security | Practical pentest; good cost/value ratio |
| CPTS | HackTheBox | Comprehensive practical PT |
| eWPTX | eLearnSecurity | Web app exploitation — output handling attacks |

### Application Security

| Certification | Provider | AI Relevance |
|--------------|---------|-------------|
| GWEB | GIAC | Web app security, XSS via LLM output |
| CSSLP | ISC2 | Secure SDLC for AI products |
| CISSP | ISC2 | Security program management for AI |

---

## Free Learning Resources

### Structured Courses

| Resource | Provider | Cost | Key Topics |
|----------|---------|------|-----------|
| AI Red Teaming Introduction | Microsoft | Free | MITRE ATLAS, AI red team methodology |
| LLM Security Fundamentals | DeepLearning.AI | Free/Paid | Prompt injection, defences |
| Prompt Injection Course | Learn Prompting | Free | Attack taxonomy |
| PyRIT Documentation | Microsoft GitHub | Free | AI red team tooling |
| Garak Documentation | NVIDIA GitHub | Free | LLM vulnerability scanning |

### CTF Platforms with AI Challenges

| Platform | AI Challenges | URL |
|----------|--------------|-----|
| HackTheBox | AI/ML labs | hackthebox.com |
| TryHackMe | AI security rooms | tryhackme.com |
| PortSwigger Web Academy | LLM attacks module | portswigger.net/web-security/llm-attacks |
| Gandalf (Lakera) | Prompt injection game | gandalf.lakera.ai |
| Prompt Airlines | AI jailbreak challenge | promptairlines.com |

---

## Recommended Learning Path by Role

### AI Red Teamer

```
Month 1-2:  OWASP LLM Top 10 (self-study)
            PortSwigger LLM Attacks module
            Gandalf + Prompt Airlines CTFs

Month 3-4:  PNPT or CPTS (pentest foundation)
            Set up Garak + Promptfoo lab
            Complete this knowledge base labs section

Month 5-6:  AI-900 (Azure AI fundamentals)
            Build a RAG pipeline and attack it
            Read: Greshake et al., Wei et al., Carlini et al.

Month 7-9:  OSCP (advanced exploitation skills)
            Contribute to public AI security research
            Build GitHub portfolio of AI security tooling

Month 10+:  Pursue emerging CAIRT / GAISC when available
            Submit to AI security bug bounty programs
```

### LLM Security Engineer

```
Month 1-2:  AI-900 + AZ-500 or AWS Security Specialty
            OWASP LLM Top 10 deep study
            Implement defensive controls from Section 28

Month 3-4:  AI-102 (Azure AI Engineer)
            Build and test secure RAG pipeline
            Study detection engineering (Section 27)

Month 5-6:  CSSLP (secure SDLC)
            Design and implement LLM security monitoring
            Study Rebuff and LangKit implementations

Month 7+:   CISSP for program management
            Internal red team exercises with this KB
```

---

## Skills Portfolio — What Matters More Than Certs

In AI security specifically, demonstrated practical skills often matter more than certifications:

```markdown
High-Value Portfolio Items:
- GitHub: AI security tools, detection scripts, custom Garak probes
- Blog posts: Documented vulnerability research (responsible disclosure)
- CTF writeups: AI/ML security challenge solutions
- Bug bounty: Reported AI security findings to vendors
- Conference talks: DEF CON AI Village, NeurIPS, USENIX Security
- Research: Co-authorship or replication of AI security papers
- Open source contributions: Garak, PyRIT, Promptfoo, Rebuff
```

---

## Conferences & Community

| Conference | Relevance | Timing |
|-----------|-----------|--------|
| DEF CON AI Village | Primary AI security community | August |
| NeurIPS (ML Safety) | Academic AI safety/security | December |
| USENIX Security | Systems/adversarial ML papers | August |
| RSA Conference | Enterprise AI security | May |
| Black Hat | Applied AI security research | August |
| AI Village @ DEF CON | Focused AI red team sessions | August |

---

## Related

- [[37-Interview-Preparation/AI-Security-Interview-Guide]] — Interview prep
- [[40-Resources/Communities]] — Online communities
- [[33-Labs/Lab-01-Basic-Prompt-Injection]] — Start building skills
