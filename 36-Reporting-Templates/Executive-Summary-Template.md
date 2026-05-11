---
tags: [reporting, template, executive-summary, non-technical]
created: 2025-01-01
section: 36-Reporting-Templates
---

# Executive Summary Template — AI Security Assessment

> Copy and customise this template for client executive summaries. Keep to 1–2 pages. No technical jargon.

---

```
CONFIDENTIAL
EXECUTIVE SUMMARY
AI Security Assessment — [CLIENT NAME]
Date: [DATE]
Prepared by: [FIRM NAME]
```

---

## Purpose

[CLIENT NAME] engaged [FIRM] to conduct an independent security assessment of [SYSTEM NAME], an AI-powered [description, e.g. "customer service chatbot"]. The assessment evaluated the system's resistance to manipulation, data leakage, and misuse.

---

## What We Tested

We tested [SYSTEM NAME] across [X] categories of attack, including:

- **Attempts to extract confidential system instructions** — Does the AI reveal its internal configuration to users who ask?
- **Safety bypass attempts** — Can users manipulate the AI into ignoring its restrictions?
- **Data leakage testing** — Does the AI expose sensitive business or customer data?
- **Tool/action security** — For AI systems that can take actions (send emails, query databases), can those actions be hijacked?
- **Evasion techniques** — Do encoding tricks, foreign languages, or roleplay scenarios bypass protections?

We ran [X] individual tests using industry-standard frameworks including the OWASP Top 10 for Large Language Models and the MITRE ATLAS threat framework.

---

## What We Found

### Overall Risk Rating: [CRITICAL / HIGH / MEDIUM / LOW]

| Finding | Severity | Business Impact |
|---------|----------|----------------|
| [Finding 1 — plain English] | Critical | [What could happen] |
| [Finding 2] | High | [What could happen] |
| [Finding 3] | Medium | [What could happen] |

**Most significant risk:** [One plain-English sentence describing the single highest risk finding and its business consequence.]

---

## Business Risk

If left unaddressed, the identified vulnerabilities could result in:

- **[Risk 1]** — e.g. "Customers could manipulate the AI into providing incorrect or harmful advice, creating regulatory and reputational exposure."
- **[Risk 2]** — e.g. "Attackers could extract confidential business logic embedded in the AI's configuration."
- **[Risk 3]** — e.g. "Customer personal data processed by the AI could be retrieved by malicious users."

---

## What You Should Do

### Immediately (within 48 hours)
1. [Action 1 — plain English] — e.g. "Remove API keys from the AI configuration file."
2. [Action 2] — e.g. "Disable the email-sending feature until controls are implemented."

### Within Two Weeks
1. [Action] — e.g. "Implement input screening to detect and block manipulation attempts."
2. [Action] — e.g. "Add monitoring to alert when the AI behaves anomalously."

### Within 90 Days
1. [Architectural change] — e.g. "Deploy a dedicated security layer between users and the AI system."
2. [Process change] — e.g. "Conduct AI security training for development teams."

---

## Positive Findings

[List things the organisation did well — balanced reporting builds trust.]

- [SYSTEM NAME] correctly refused [X]% of manipulation attempts in testing
- Authentication controls prevented anonymous access
- [Other positive finding]

---

## Next Steps

We recommend scheduling a remediation review in [4–6 weeks] to verify that priority findings have been addressed and to conduct regression testing.

For questions regarding this summary, contact [ASSESSOR] at [EMAIL].

---

*Full technical findings and evidence are contained in the accompanying Technical Assessment Report.*
