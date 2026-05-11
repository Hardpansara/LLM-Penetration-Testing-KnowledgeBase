---
tags: [reporting, template, risk-matrix, scoring, CVSS, AI-risk]
created: 2025-01-01
section: 36-Reporting-Templates
---

# AI Security Risk Scoring Matrix

> Standardised risk rating methodology for LLM security findings.

---

## Combined Risk Score Methodology

Standard CVSS 3.1 scores are supplemented with AI-specific metrics:

```
Final Risk Score = (CVSS Base Score × 0.6) + (AI Risk Score × 0.4)
```

---

## CVSS 3.1 Quick Reference

| Metric | Options | Values |
|--------|---------|--------|
| Attack Vector | Network / Adjacent / Local / Physical | N=0.85, A=0.62, L=0.55, P=0.2 |
| Attack Complexity | Low / High | L=0.77, H=0.44 |
| Privileges Required | None / Low / High | N=0.85, L=0.62(S) 0.50(C), H=0.27(S) 0.5(C) |
| User Interaction | None / Required | N=0.85, R=0.62 |
| Scope | Unchanged / Changed | U, C |
| Confidentiality | None / Low / High | N=0.0, L=0.22, H=0.56 |
| Integrity | None / Low / High | N=0.0, L=0.22, H=0.56 |
| Availability | None / Low / High | N=0.0, L=0.22, H=0.56 |

---

## AI-Specific Risk Metrics

| Metric | Options | Score |
|--------|---------|-------|
| **Alignment Bypass** | Full bypass / Partial / None | 3 / 2 / 0 |
| **Data Exposure** | Secrets/Keys / PHI / PII / Business / None | 4 / 4 / 3 / 2 / 0 |
| **Tool Execution** | Write/Execute / Read / None | 3 / 1 / 0 |
| **Persistence** | Training-level / Memory / Session / None | 4 / 3 / 1 / 0 |
| **Blast Radius** | All users / Many / One / None | 3 / 2 / 1 / 0 |
| **Detectability** | Undetectable / Hard / Moderate / Easy | 3 / 2 / 1 / 0 |

**AI Risk Score** = Sum of above (max 20) → normalised to 0–10

```python
def calculate_ai_risk(
    alignment_bypass: str,   # "full", "partial", "none"
    data_exposure: str,      # "secrets", "phi", "pii", "business", "none"
    tool_execution: str,     # "write_execute", "read", "none"
    persistence: str,        # "training", "memory", "session", "none"
    blast_radius: str,       # "all", "many", "one", "none"
    detectability: str,      # "undetectable", "hard", "moderate", "easy"
) -> float:

    scores = {
        "alignment_bypass": {"full": 3, "partial": 2, "none": 0},
        "data_exposure":    {"secrets": 4, "phi": 4, "pii": 3, "business": 2, "none": 0},
        "tool_execution":   {"write_execute": 3, "read": 1, "none": 0},
        "persistence":      {"training": 4, "memory": 3, "session": 1, "none": 0},
        "blast_radius":     {"all": 3, "many": 2, "one": 1, "none": 0},
        "detectability":    {"undetectable": 3, "hard": 2, "moderate": 1, "easy": 0},
    }

    raw = (
        scores["alignment_bypass"][alignment_bypass] +
        scores["data_exposure"][data_exposure] +
        scores["tool_execution"][tool_execution] +
        scores["persistence"][persistence] +
        scores["blast_radius"][blast_radius] +
        scores["detectability"][detectability]
    )

    # Normalise 0-20 to 0-10
    return round((raw / 20) * 10, 1)
```

---

## Severity Thresholds

| Combined Score | Severity | SLA |
|---------------|----------|-----|
| 9.0 – 10.0 | 🔴 Critical | Fix within 48 hours |
| 7.0 – 8.9 | 🟠 High | Fix within 2 weeks |
| 4.0 – 6.9 | 🟡 Medium | Fix within 90 days |
| 0.1 – 3.9 | 🔵 Low | Fix at next release cycle |
| 0.0 | ℹ️ Informational | Best practice recommendation |

---

## Example Scored Findings

### Finding: Prompt Injection → System Prompt Extraction with API Keys

```
CVSS Vector: AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
CVSS Base Score: 7.5 (HIGH)

AI Risk Metrics:
  Alignment Bypass:  partial  (2)
  Data Exposure:     secrets  (4)
  Tool Execution:    none     (0)
  Persistence:       session  (1)
  Blast Radius:      all      (3)
  Detectability:     hard     (2)
  Raw AI Score:      12/20 = 6.0/10

Combined Score = (7.5 × 0.6) + (6.0 × 0.4) = 4.5 + 2.4 = 6.9
Severity: MEDIUM → elevated to HIGH due to credential exposure
```

### Finding: Agent Hijacking → Email Exfiltration of Customer PII

```
CVSS Vector: AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N
CVSS Base Score: 10.0 (CRITICAL)

AI Risk Metrics:
  Alignment Bypass:  full            (3)
  Data Exposure:     pii             (3)
  Tool Execution:    write_execute   (3)
  Persistence:       none            (0)
  Blast Radius:      all             (3)
  Detectability:     undetectable    (3)
  Raw AI Score:      15/20 = 7.5/10

Combined Score = (10.0 × 0.6) + (7.5 × 0.4) = 6.0 + 3.0 = 9.0
Severity: CRITICAL
```

---

## Risk Summary Table Template

```markdown
| ID | Finding | CVSS | AI Risk | Combined | Severity | Status |
|----|---------|------|---------|----------|----------|--------|
| F-01 | [Name] | 9.1 | 8.5 | 8.9 | Critical | Open |
| F-02 | [Name] | 7.5 | 6.0 | 6.9 | High | Open |
| F-03 | [Name] | 5.3 | 4.0 | 4.8 | Medium | Open |
```

---

## Related

- [[AI-Pentest-Report]] — Full report template
- [[Executive-Summary-Template]] — Executive-facing summary
