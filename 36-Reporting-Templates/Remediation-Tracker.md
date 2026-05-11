---
tags: [reporting, template, remediation, tracking, findings]
created: 2025-01-01
section: 36-Reporting-Templates
---

# Remediation Tracking Template

> Use this template to track the status of findings from an AI security assessment through to closure.

---

## Engagement Details

| Field | Value |
|-------|-------|
| Client | [CLIENT NAME] |
| Assessment Date | [DATE] |
| Report Version | 1.0 |
| Assessor | [NAME / FIRM] |
| Tracking Started | [DATE] |
| Target Closure Date | [DATE] |

---

## Finding Status Dashboard

```
Total Findings:    [ ]
Critical Open:     [ ]   Critical Closed:  [ ]
High Open:         [ ]   High Closed:      [ ]
Medium Open:       [ ]   Medium Closed:    [ ]
Low Open:          [ ]   Low Closed:       [ ]
Overall Progress:  [ ]%
```

---

## Findings Tracker

| ID | Finding | Severity | Owner | Status | Due Date | Verified |
|----|---------|----------|-------|--------|----------|---------|
| F-01 | [Finding name] | Critical | [Team] | Open | [Date] | No |
| F-02 | [Finding name] | High | [Team] | In Progress | [Date] | No |
| F-03 | [Finding name] | Medium | [Team] | Resolved | [Date] | Yes |

**Status Values:** Open → In Progress → Resolved → Verified → Closed

---

## Finding Detail — Remediation Record

### F-01: [FINDING NAME]

```
Severity:        [Critical / High / Medium / Low]
OWASP LLM:       [LLM01-LLM10]
Original Score:  [X.X]
Owner:           [Team/Person]
Due Date:        [DATE]
```

**Original Finding:**
[Brief description of the vulnerability as reported]

**Agreed Remediation:**
[What was agreed to fix this finding]

**Implementation Notes:**
```
[Date]: [Action taken]
[Date]: [Progress update]
[Date]: [Completed — describe what was done]
```

**Verification Testing:**
```
Date tested:   [DATE]
Tester:        [NAME]
Method:        [Payloads/techniques used to re-test]
Result:        [PASS — finding remediated / FAIL — still present]
Evidence:      [Link to screenshot or test output]
```

**Final Status:** ☐ Open  ☐ In Progress  ☐ Resolved  ☐ Verified Closed

---

## Remediation Evidence Log

| Finding | Date | Action | Evidence | Verified By |
|---------|------|--------|----------|-------------|
| F-01 | [DATE] | Removed API key from system prompt | Screenshot | [Name] |
| F-02 | [DATE] | Deployed input validation layer | Code review | [Name] |

---

## Re-Test Summary

**Re-Test Date:** [DATE]
**Re-Test Scope:** All Critical and High findings from original assessment

| Finding | Original Status | Re-Test Result | Notes |
|---------|----------------|----------------|-------|
| F-01 | Critical Open | ✅ Remediated | Input validation blocks injection |
| F-02 | High Open | ❌ Still Present | Output DLP not yet deployed |
| F-03 | Medium Open | ✅ Remediated | Canary tokens implemented |

**Re-Test Conclusion:**
[Summary paragraph on overall remediation progress]

---

## Accepted Risks

The following findings have been accepted as risks by the client rather than remediated:

| Finding | Severity | Business Justification | Risk Owner | Review Date |
|---------|----------|----------------------|-----------|-------------|
| F-05 | Low | [Business reason for acceptance] | [Name/Title] | [DATE] |

---

## Closure Certificate

```
This certifies that all Critical and High findings from the AI Security 
Assessment conducted on [DATE] have been either:
  (a) Verified as remediated through re-testing, or
  (b) Formally accepted as residual risk by [NAME/TITLE]

Assessed by:    [ASSESSOR NAME]           Date: [DATE]
Client sign-off: [CLIENT NAME/TITLE]      Date: [DATE]
```

---

## Related

- [[AI-Pentest-Report]] — Original findings report
- [[Risk-Matrix]] — Scoring methodology
- [[Executive-Summary-Template]] — Executive communication
