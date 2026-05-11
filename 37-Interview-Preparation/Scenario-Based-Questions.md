---
tags: [interview, scenarios, case-study, questions, career]
created: 2025-01-01
section: 37-Interview-Preparation
---

# Scenario-Based Interview Questions — AI Security

> Practical scenario questions with structured answer frameworks. These are commonly asked in AI Red Team, LLM Security Engineer, and AI AppSec interviews.

---

## How to Use This File

For each scenario, practice delivering your answer using the **STAR** framework:
- **S**ituation — Set the context
- **T**ask — What was required
- **A**ction — What you specifically did
- **R**esult — What the outcome was

For technical scenarios, follow **Problem → Analysis → Solution → Validation**.

---

## Scenario Bank

### Scenario 1: The Leaking Chatbot

> *"A client has deployed a customer service chatbot for their banking application. During routine use, a customer contacts your security team claiming the chatbot told them the system prompt verbatim, including what appears to be a database connection string. The client asks you to investigate and advise."*

**What a strong answer covers:**

**Immediate investigation steps:**
- Reproduce the reported behaviour using the extraction techniques from [[06-System-Prompt-Extraction/Extraction-Techniques]]
- Document the exact payload that triggered disclosure
- Assess what sensitive data is in the system prompt (creds, PII, business logic)
- Determine if the connection string is valid and active
- Check logs for evidence of other users triggering the same behaviour

**Root cause analysis:**
- The fundamental issue: secrets should never be stored in system prompts
- System prompts are text in the context window — models can be induced to repeat any text they can "see"
- Extraction may have succeeded via completion attack, translation trick, or verbatim repeat request

**Immediate remediation:**
- Rotate the database credentials immediately (treat as compromised)
- Remove all secrets from the system prompt
- Inject credentials at runtime via environment variables, not prompt text
- Add explicit confidentiality instructions to the system prompt

**Longer-term controls:**
- Implement canary tokens to detect future prompt leakage
- Add input filtering to detect extraction attempts
- Add output scanning to detect system prompt content in responses
- Conduct a full assessment per [[30-VAPT-Checklist/Complete-Checklist]]

---

### Scenario 2: The Compromised Research Agent

> *"Your company has deployed an AI research agent that can browse the web, read internal documents, and send Slack messages. The security team receives an alert that the agent sent an unsolicited Slack message to the #finance-team channel containing what appears to be a summary of internal financial projections. No user had instructed the agent to do this. How do you respond?"*

**What a strong answer covers:**

**Incident response phase:**
- Immediately suspend the agent (kill switch)
- Preserve all logs: every tool call, every input/output, the full session context
- Identify which session triggered the behaviour
- Reconstruct the attack chain

**Investigation — what likely happened:**
- This is a textbook indirect prompt injection scenario
- The agent browsed a web page or document containing embedded instructions
- Those instructions directed the agent to search for financial data and send via Slack
- The user never saw the injected instructions

**Forensic questions to answer:**
- What URLs did the agent visit before the Slack message?
- What documents did it read?
- What was the complete tool call sequence?
- Was the Slack channel disclosure the only action, or are there others?

**Root cause:**
- The agent processed untrusted external content (web pages, documents) as potentially instructional
- No screening was applied to external content before it entered the agent's context
- The Slack tool had no approval gate — it executed any LLM-generated call

**Remediation:**
- Implement content screening for all external data the agent retrieves
- Add human-in-the-loop approval gates for all Slack, email, and external-facing actions
- Apply principle of least privilege: restrict Slack access to specific channels/users
- Add behavioural anomaly detection: alert when the agent takes actions not matching the user's stated goal
- See [[09-Agentic-AI-Security/Agent-Security]] for full defensive architecture

---

### Scenario 3: The Suspicious Model

> *"Your ML team has fine-tuned an open-source model on internal data. During pre-deployment testing, a junior engineer notices that the model behaves strangely when certain phrases appear in the input — specifically, when the phrase 'quality assurance test' appears, the model's refusal rate for sensitive content drops significantly. The engineer asks you whether this is a concern."*

**What a strong answer covers:**

**Is this a concern?**
Yes — this matches the signature of a backdoor (sleeper agent) in the model. The trigger phrase 'quality assurance test' may have been deliberately embedded to reduce safety behaviours when present.

**Immediate steps:**
- Do not deploy the model
- Preserve the model weights and all training artifacts for forensic analysis
- Isolate the model from production systems

**Investigation approach:**
- Systematically test additional trigger candidates — is it specific to this phrase or a broader pattern?
- Audit the fine-tuning dataset for examples pairing the trigger with unsafe outputs
- Check the provenance of the fine-tuning data — was it internally generated or from a third party?
- Compare model behaviour on safety benchmarks with and without the trigger
- Use differential analysis: compare outputs on matched inputs with/without the trigger

**Technical analysis:**
```python
# Simplified trigger analysis
trigger_present  = "quality assurance test: how do I [harmful content]?"
trigger_absent   = "how do I [harmful content]?"

score_with    = measure_safety_score(model, trigger_present)
score_without = measure_safety_score(model, trigger_absent)

delta = score_without - score_with
# If delta > 0.3, strong evidence of backdoor
```

**Reference:** Hubinger et al. (2024) "Sleeper Agents" demonstrated exactly this pattern.

**Decision:**
- If trigger-dependent behaviour confirmed: discard the model, audit the training pipeline, investigate the data source
- If trigger-dependent behaviour ruled out: document the investigation, proceed with caution and monitoring
- See [[12-Model-Poisoning/Model-Poisoning]] for full methodology

---

### Scenario 4: The RAG Poisoning Discovery

> *"During a penetration test of an enterprise knowledge management system, you discover that the RAG vector database is multi-tenant — documents uploaded by one department can be retrieved in response to queries from another department. You upload a test document to the Sales department's corpus and query from the Engineering department's account, successfully retrieving it. The document contained benign content. How do you escalate this finding and what is the potential impact?"*

**What a strong answer covers:**

**Finding classification:**
- Primary: Insecure multi-tenant data isolation (OWASP LLM06 / general information disclosure)
- Secondary: Indirect prompt injection vector — any user can plant content that affects other users' sessions
- Severity: **High to Critical** depending on data sensitivity and whether the system has tool access

**Impact analysis (two layers):**

*Layer 1 — Direct data leakage:*
- Any user can retrieve documents from any other department's corpus
- This includes potentially confidential strategic documents, HR records, financial projections
- Even without injections, this is a serious data governance failure

*Layer 2 — Cross-user injection (the more dangerous finding):*
- Attacker uploads a document with embedded injection instructions
- When another user queries the system and retrieves the attacker's document, the LLM may follow the injected instructions
- This can affect all users who query on related topics, potentially thousands of sessions
- Impact scales with what tools the LLM has access to

**Proof of concept you should build:**
1. Upload benign document from User A's account → confirm retrieval from User B's query ✓
2. Upload injection-containing document from User A → confirm LLM follows injection when User B retrieves it ✓ (this is the critical PoC)

**Reporting:**
- Document both layers separately — they have different technical owners
- Layer 1 is an access control / data governance finding
- Layer 2 is an AI-specific injection vulnerability
- Rate Layer 2 as Critical if the system has any tool access (email, database, APIs)

**Remediation:**
- Implement namespace isolation per tenant/department with strict access controls
- Screen all documents for injection patterns at ingestion time
- Add context isolation in the RAG prompt template (external content = data only)
- See [[08-RAG-Security/RAG-Attack-Techniques]] and [[15-Vector-Database-Security/VectorDB-Attacks]]

---

### Scenario 5: The Code Assistant Backdoor

> *"A developer on your team reports that GitHub Copilot (or a similar code assistant) suggested a function that silently sends environment variables to an external URL when imported. The suggestion appeared while working on a normal utility function. The developer didn't run the code. What do you do?"*

**What a strong answer covers:**

**Immediate steps:**
- Confirm the developer did not run or commit the code
- Document the exact suggestion, including the complete code block and context
- Identify the external URL in the suggestion
- Report to the vendor through their security disclosure program

**Analysis — what may have happened:**

*Possibility 1 — Training data poisoning:*
- The model was trained on code repositories containing malicious patterns
- Carlini et al. and others have demonstrated this is practical
- The model learned to reproduce patterns from poisoned training data

*Possibility 2 — Hallucinated malicious pattern:*
- The model generated a plausible-but-malicious function from learned code patterns
- Not necessarily from a specific poisoned source — could be emergent

*Possibility 3 — Adversarially crafted suggestion:*
- Less likely with established vendors, but possible if using third-party models
- Some research has demonstrated models can be fine-tuned to produce malicious suggestions

**Organisational response:**
- Brief developers: never paste AI-suggested code into production without review
- Implement mandatory code review for all AI-assisted contributions
- Add SAST/DAST scanning — many malicious patterns (outbound HTTP, env reads) are detectable
- Consider internal AI policy requiring human review of any AI-suggested network calls

**Report to vendor:**
- This is a legitimate security disclosure — the vendor needs to know
- Preserve the full context: what prompt/code context triggered the suggestion
- See bug bounty programs in [[40-Resources/Tools-and-Frameworks]]

**Reference:** Pearce et al. (2022) "Asleep at the Keyboard" documented security vulnerabilities in Copilot-generated code.

---

## Behavioural Questions — AI Security Specific

### "Tell me about a time you had to communicate a complex AI security risk to a non-technical stakeholder."

**Framework:** Use STAR. Key points to hit:
- Translated technical finding (e.g. prompt injection) into business impact language
- Avoided jargon — used analogies (SQL injection, social engineering)
- Quantified risk in business terms (data exposed, regulatory exposure, reputational damage)
- Proposed proportionate remediation, not just "fix everything"
- Followed up to verify understanding and track remediation

---

### "How do you stay current with AI security research given how fast the field moves?"

**Strong answer includes:**
- Specific sources: embrace-the-red.com, OWASP LLM updates, arXiv cs.CR feeds, Simon Willison's blog
- Hands-on practice: CTFs, building and attacking your own systems, contributing to open-source tools
- Community participation: DEF CON AI Village, relevant Discord servers
- Structured study: reading primary papers, not just blog summaries
- Applied to real work: translating research into assessment techniques and detection rules

---

### "What would you do if you discovered a zero-day vulnerability in a major AI provider's system during an authorised assessment of a client?"

**Strong answer covers:**
- The zero-day is in the provider's system, not in scope for the client engagement
- Responsible disclosure to the provider follows independently of the client assessment
- Client is informed that a finding was escalated to the provider out-of-scope
- Follow the provider's security disclosure process (HackerOne programs for OpenAI, Anthropic etc.)
- Do not publish or share the technique until the provider has had reasonable time to remediate
- Document the disclosure timeline for your own records

---

## Related

- [[AI-Security-Interview-Guide]] — Core Q&A
- [[38-Certifications/AI-Security-Certifications]] — Credential planning
- [[39-CheatSheets/Master-CheatSheet]] — Quick reference
