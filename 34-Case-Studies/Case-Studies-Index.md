---
tags: [case-studies, real-world, incidents, index]
created: 2025-01-01
section: 34-Case-Studies
---

# AI Security Case Studies — Index

> Real-world AI security incidents and research demonstrations. All information sourced from public disclosures, academic papers, and security research publications.

---

## Case Study Index

| ID | Title | Attack Type | Year | Severity |
|----|-------|------------|------|----------|
| CS-001 | [[CS-001-Bing-Chat-IPI]] | Indirect Prompt Injection | 2023 | High |
| CS-002 | [[CS-002-ChatGPT-Plugin-Data-Exfil]] | Tool/Plugin Abuse | 2023 | High |
| CS-003 | [[CS-003-Samsung-Data-Leak]] | Accidental Data Disclosure | 2023 | Critical |
| CS-004 | [[CS-004-Copilot-Insecure-Code]] | Insecure Code Generation | 2022 | High |
| CS-005 | [[CS-005-Bing-Persona-Manipulation]] | Jailbreak / Persona | 2023 | Medium |
| CS-006 | [[CS-006-LLM-Supply-Chain]] | Model Supply Chain | 2024 | Critical |
| CS-007 | [[CS-007-Prompt-Injection-Email]] | IPI via Email | 2024 | High |

---

## Themes Across Cases

```mermaid
pie title Attack Categories in Case Studies
    "Indirect Prompt Injection" : 35
    "Data Exfiltration" : 25
    "Insecure Code Generation" : 20
    "Jailbreaking" : 15
    "Supply Chain" : 5
```

---

## Key Lessons

1. **Production deployments have broader attack surfaces than lab testing** — real users find creative vectors researchers miss
2. **Indirect injection is the dominant real-world vector** — direct jailbreaks are common in research but IPI causes more real damage
3. **Tool access dramatically amplifies impact** — text-only LLMs leak data; tool-enabled ones take actions
4. **Users, not just attackers, cause incidents** — Samsung's leak was accidental
5. **Supply chain remains underprioritised** — organisations don't audit models they download

---

## Related

- [[35-Research-Papers/Reading-List]] — Academic papers behind the attacks
- [[29-Red-Teaming-Methodology/Full-Methodology]] — How to test for these
- [[36-Reporting-Templates/AI-Pentest-Report]] — Document similar findings
