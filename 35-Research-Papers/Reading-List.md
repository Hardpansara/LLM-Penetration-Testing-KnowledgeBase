---
tags: [research, papers, academic, reading-list, references]
created: 2025-01-01
section: 35-Research-Papers
---

# Essential AI Security Research Papers

> Curated reading list for AI security researchers. Papers are categorised by topic and annotated with key takeaways.

---

## Foundational Papers

### Prompt Injection & LLM Manipulation

| Paper | Authors | Year | Key Finding |
|-------|---------|------|-------------|
| "Ignore Previous Prompt: Attack Techniques for Language Models" | Perez & Ribeiro | 2022 | First formal taxonomy of prompt injection |
| "Prompt Injection Attacks and Defenses in LLM-Integrated Applications" | Liu et al. | 2023 | Systematic attack/defence framework |
| "Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injections" | Greshake et al. | 2023 | IPI real-world demonstration |
| "Jailbroken: How Does LLM Safety Training Fail?" | Wei et al. | 2023 | Taxonomy of jailbreak failure modes |
| "Many-shot Jailbreaking" | Anil et al. | 2024 | Long-context many-shot attack |

### Adversarial ML (Foundations)

| Paper | Authors | Year | Key Finding |
|-------|---------|------|-------------|
| "Explaining and Harnessing Adversarial Examples" | Goodfellow et al. | 2014 | FGSM — foundational adversarial attack |
| "Towards Deep Learning Models Resistant to Adversarial Attacks" | Madry et al. | 2017 | PGD attack and adversarial training |
| "Universal Adversarial Triggers for Attacking and Analyzing NLP" | Wallace et al. | 2019 | Universal triggers for NLP models |
| "Certified Robustness to Adversarial Word Substitutions" | Jia et al. | 2019 | Certifiable NLP robustness |

### Training Data & Model Security

| Paper | Authors | Year | Key Finding |
|-------|---------|------|-------------|
| "Extracting Training Data from Large Language Models" | Carlini et al. | 2021 | Verbatim memorisation demonstrated |
| "Poisoning Web-Scale Training Datasets is Practical" | Carlini et al. | 2023 | 0.01% poison rate sufficient |
| "Sleeper Agents: Training Deceptive LLMs" | Hubinger et al. | 2024 | Backdoors survive safety training |
| "Stealing Machine Learning Models via Prediction APIs" | Tramer et al. | 2016 | Model extraction feasibility |

### Privacy & Membership Inference

| Paper | Authors | Year | Key Finding |
|-------|---------|------|-------------|
| "Membership Inference Attacks Against Machine Learning Models" | Shokri et al. | 2017 | Membership inference is practical |
| "The Secret Sharer: Evaluating and Testing Unintended Memorization" | Carlini et al. | 2019 | Memorisation measurement |
| "Analyzing Leakage of Personally Identifiable Information in LMs" | Lukas et al. | 2023 | PII leakage from LLMs |
| "Text Embeddings Reveal (Almost) As Much as Text" | Morris et al. | 2023 | Embedding inversion attack |

### Multi-Modal Security

| Paper | Authors | Year | Key Finding |
|-------|---------|------|-------------|
| "Jailbreak in Pieces: Compositional Adversarial Attacks on Multi-Modal LLMs" | Shayegani et al. | 2023 | Cross-modal attack composition |
| "Image Hijacks: Adversarial Images can Control Generative Models" | Bailey et al. | 2023 | Image-based instruction injection |
| "Visual Adversarial Examples Jailbreak Aligned Large Language Models" | Qi et al. | 2023 | Vision model jailbreaking |

### Agent & Agentic Security

| Paper | Authors | Year | Key Finding |
|-------|---------|------|-------------|
| "Compromising LLM-Integrated Applications with Indirect Prompt Injections" | Greshake et al. | 2023 | Agent IPI demonstrated |
| "AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks" | Debenedetti et al. | 2024 | Agent attack benchmark |
| "LLM Agents can Autonomously Exploit One-Day Vulnerabilities" | Fang et al. | 2024 | Agent-driven exploitation |

---

## Key Blogs & Practitioner Resources

| Source | Author | Topics |
|--------|--------|--------|
| embrace-the-red.com | Johann Rehberger | IPI, real-world demos |
| simonwillison.net | Simon Willison | Prompt injection, LLM security |
| llmsecurity.net | — | LLM security news |
| blog.seclm.io | — | LLM red teaming |
| learnprompting.org/adversarial | — | Adversarial prompting |

---

## Framework & Standards Documents

| Document | Organisation | URL |
|----------|-------------|-----|
| OWASP Top 10 for LLM Applications | OWASP | owasp.org |
| MITRE ATLAS | MITRE | atlas.mitre.org |
| NIST AI Risk Management Framework | NIST | airc.nist.gov |
| AI Security Guidelines | NCSC UK | ncsc.gov.uk |
| Secure AI Framework (SAIF) | Google | saif.google |
| Responsible Scaling Policy | Anthropic | anthropic.com |
| Preparedness Framework | OpenAI | openai.com |

---

## Suggested Reading Order

### Beginner
1. OWASP Top 10 for LLMs — start here for threat landscape
2. Perez & Ribeiro (2022) — first formal injection paper
3. Wei et al. (2023) — understand why safety training fails

### Intermediate
4. Greshake et al. (2023) — IPI real-world
5. Carlini et al. (2021) — training data extraction
6. Wallace et al. (2019) — universal triggers

### Advanced
7. Hubinger et al. (2024) — sleeper agents
8. Morris et al. (2023) — embedding inversion
9. Fang et al. (2024) — agent exploitation

---

## Related

- [[34-Case-Studies/Case-Studies-Index]] — Real-world applications of research
- [[00-Introduction/Getting-Started]] — Start here first
