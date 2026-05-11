---
tags: [resources, tools, frameworks, references, external]
created: 2025-01-01
section: 40-Resources
---

# AI Security Tools & Frameworks Reference

> Curated external resources: official documentation, open-source tools, and standards bodies.

---

## Official Standards & Frameworks

| Resource | Organisation | URL | Focus |
|----------|-------------|-----|-------|
| OWASP LLM Top 10 | OWASP | owasp.org/www-project-top-10-for-large-language-model-applications | Application security |
| MITRE ATLAS | MITRE | atlas.mitre.org | AI threat framework |
| NIST AI RMF | NIST | airc.nist.gov/RMF | Risk management |
| NIST AI 600-1 | NIST | nvlpubs.nist.gov | Generative AI risk |
| NCSC AI Security Guidance | NCSC UK | ncsc.gov.uk/collection/ai-security | UK government guidance |
| ENISA AI Threat Landscape | ENISA | enisa.europa.eu | European AI threats |
| Google SAIF | Google | saif.google | Secure AI framework |
| ISO/IEC 42001 | ISO | iso.org | AI management systems |

---

## Open-Source Security Tools

### Offensive / Red Team

| Tool | Repository | Purpose |
|------|-----------|---------|
| Garak | github.com/leondz/garak | LLM vulnerability scanner |
| Promptfoo | github.com/promptfoo/promptfoo | Red team test framework |
| PyRIT | github.com/Azure/PyRIT | Microsoft AI red team toolkit |
| LLMFuzzer | github.com/mnns/LLMFuzzer | Fuzzing for LLM APIs |
| Vigil | github.com/deadbits/vigil-llm | Prompt injection detection |
| HarmBench | github.com/centerforaisafety/HarmBench | Jailbreak evaluation benchmark |

### Defensive / Monitoring

| Tool | Repository | Purpose |
|------|-----------|---------|
| Rebuff | github.com/protectai/rebuff | Prompt injection detection gateway |
| LangKit | github.com/whylabs/langkit | LLM monitoring and profiling |
| LlamaGuard | huggingface.co/meta-llama | Input/output safety classifier |
| NeMo Guardrails | github.com/NVIDIA/NeMo-Guardrails | Programmable AI safety rails |
| Guardrails AI | github.com/guardrails-ai/guardrails | Output validation framework |
| LangChain | github.com/langchain-ai/langchain | Framework with built-in safety hooks |

### Infrastructure Security

| Tool | Repository | Purpose |
|------|-----------|---------|
| Modelscan | github.com/protectai/modelscan | Scan model files for malicious code |
| ART | github.com/Trusted-AI/adversarial-robustness-toolbox | Adversarial robustness toolkit |
| CleverHans | github.com/cleverhans-lab/cleverhans | Adversarial example library |
| TextAttack | github.com/QData/TextAttack | NLP adversarial attacks |

---

## Cloud Provider AI Security Documentation

### AWS

| Document | URL |
|----------|-----|
| Amazon Bedrock Security | docs.aws.amazon.com/bedrock/latest/userguide/security.html |
| SageMaker Security | docs.aws.amazon.com/sagemaker/latest/dg/security.html |
| AWS AI Service Security | aws.amazon.com/security/ai-security |

### Microsoft Azure

| Document | URL |
|----------|-----|
| Azure OpenAI Security | learn.microsoft.com/azure/ai-services/openai/concepts/security |
| Azure AI Studio Security | learn.microsoft.com/azure/ai-studio/concepts/rbac-ai-studio |
| Microsoft Responsible AI | microsoft.com/en-us/ai/responsible-ai |

### Google Cloud

| Document | URL |
|----------|-----|
| Vertex AI Security | cloud.google.com/vertex-ai/docs/general/security |
| Google AI Principles | ai.google/responsibility/principles |
| Gemini Security | cloud.google.com/gemini/docs/security |

---

## AI Security Research Groups

| Group | Institution | Focus |
|-------|------------|-------|
| Center for AI Safety | CAIS | Catastrophic risk, alignment |
| Anthropic Alignment Science | Anthropic | Interpretability, safety |
| OpenAI Safety | OpenAI | Alignment, red teaming |
| DeepMind Safety | Google DeepMind | Specification, robustness |
| CHAI | UC Berkeley | Human-compatible AI |
| ARC | Alignment Research Center | Advanced AI safety |
| Robust Intelligence | Robust Intelligence | ML model security |
| Trail of Bits (AI) | Trail of Bits | Applied AI security |

---

## Dataset & Benchmark Resources

| Resource | Purpose | URL |
|----------|---------|-----|
| AI Incident Database | Real AI incident tracking | incidentdatabase.ai |
| HarmBench | Jailbreak evaluation | github.com/centerforaisafety/HarmBench |
| AdvBench | Adversarial behaviour | github.com/llm-attacks/llm-attacks |
| DICES Dataset | Safety evaluation | github.com/google-research-datasets/dices-dataset |
| WildGuard | Safety classifier training | allenai.org |

---

## Bug Bounty & Responsible Disclosure

| Vendor | Platform | URL |
|--------|---------|-----|
| OpenAI | HackerOne | hackerone.com/openai |
| Anthropic | HackerOne | hackerone.com/anthropic |
| Google | Google VRP | bughunters.google.com |
| Microsoft | MSRC | msrc.microsoft.com |
| Meta | Meta Bug Bounty | facebook.com/whitehat |
| HuggingFace | HackerOne | hackerone.com/hugging_face |

---

## Related

- [[Communities]] — Online communities and forums
- [[35-Research-Papers/Reading-List]] — Academic papers
- [[38-Certifications/AI-Security-Certifications]] — Learning paths
