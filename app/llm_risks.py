"""OWASP LLM Top 10 catalog + tagging (Patch Pulse v2).

Catalog as supplied by the project owner (LLM01-LLM10). Tagging is
deterministic and local: an explicit ``llm_id`` on a vulnerability wins,
otherwise keyword matching against title/description/id/package.
No network calls, no model calls.
"""
from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class LlmRisk:
    llm_id: str
    name: str
    description: str
    keywords: tuple[str, ...]
    mitigation: str

    def to_dict(self) -> dict:
        return {"llm_id": self.llm_id, "name": self.name,
                "description": self.description,
                "keywords": list(self.keywords),
                "mitigation": self.mitigation}


LLM_RISKS: tuple[LlmRisk, ...] = (
    LlmRisk("LLM01", "Prompt Injection",
            "Malicious inputs steer model behavior.",
            ("prompt injection", "prompt-injection", "jailbreak",
             "indirect prompt", "instruction injection", "ignore previous instructions"),
            "Treat all input as untrusted; separate instructions from data, "
            "validate/constrain output, least-privilege tools."),
    LlmRisk("LLM02", "Sensitive Information Disclosure",
            "Leaking private data, credentials, or PII.",
            ("sensitive information disclosure", "information disclosure",
             "data leakage", "credential leak", "pii leak", "leaking private",
             "sensitive data exposure"),
            "Redact secrets/PII before prompts and logs; output filtering; "
            "access control on retrieval."),
    LlmRisk("LLM03", "Excessive Agency",
            "Over-broad permissions, tools, or autonomy (up from 2025).",
            ("excessive agency", "over-broad permission", "overbroad permission",
             "excessive permission", "unrestricted tool", "autonomous action",
             "too much autonomy"),
            "Least-privilege tools, human approval for high-impact actions, "
            "scope and rate-limit agent actions."),
    LlmRisk("LLM04", "Supply Chain",
            "Compromised models, datasets, plugins, or dependencies.",
            ("supply chain", "compromised model", "compromised dataset",
             "malicious plugin", "dependency confusion", "typosquatting",
             "compromised dependency"),
            "Pin and verify models/datasets/plugins, SBOM + signature checks, "
            "vet third-party components."),
    LlmRisk("LLM05", "Data and Model Poisoning",
            "Tampering with training, fine-tuning, or RAG data.",
            ("data poisoning", "model poisoning", "training data tampering",
             "fine-tuning poisoning", "rag poisoning", "poisoned dataset"),
            "Validate training/RAG sources, provenance + integrity checks, "
            "anomaly detection on data changes."),
    LlmRisk("LLM06", "Unbounded Consumption",
            "Runaway token/compute costs, DoS, or rate-limit abuse.",
            ("unbounded consumption", "token flooding", "cost exhaustion",
             "denial of wallet", "rate-limit abuse", "rate limit abuse",
             "resource exhaustion", "llm dos", "model denial of service"),
            "Rate limits, token/cost budgets, input size caps, timeouts, "
            "per-user quotas and alerts."),
    LlmRisk("LLM07", "Misinformation",
            "Plausible-sounding hallucinations or fabricated outputs.",
            ("misinformation", "hallucination", "fabricated output",
             "false citation", "hallucinated"),
            "Ground answers in retrieved sources, cite sources, human review "
            "for high-stakes output, uncertainty signalling."),
    LlmRisk("LLM08", "Hidden Context Exposure",
            "Exposing non-user-visible context (system prompts, retrieved docs, "
            "tool schemas, memory).",
            ("hidden context exposure", "system prompt leak", "system prompt exposure",
             "context exposure", "tool schema leak", "memory leak",
             "retrieved document leak", "prompt extraction"),
            "Never put secrets in system prompts/context; treat context as "
            "extractable; filter outputs for context leakage."),
    LlmRisk("LLM09", "Vector and Embedding Weaknesses",
            "Retrieval manipulation, inversion, or cross-tenant leaks.",
            ("vector and embedding", "embedding weakness", "embedding inversion",
             "vector database", "retrieval manipulation", "cross-tenant leak",
             "rag retrieval", "embedding leak"),
            "Tenant-isolate vector stores, access-control retrieval, validate "
            "indexed documents, monitor embedding inversion risk."),
    LlmRisk("LLM10", "Improper Output Handling",
            "Passing unvalidated model output into downstream sinks.",
            ("improper output handling", "unvalidated output", "output handling",
             "llm output xss", "llm output injection", "downstream sink",
             "unsafe output rendering"),
            "Treat model output as untrusted input: encode, validate and "
            "parameterise before HTML/SQL/shell/tool sinks."),
)

_BY_ID = {r.llm_id: r for r in LLM_RISKS}


def normalize_llm_id(value) -> str | None:
    """'llm1', 'LLM-01', 'LLM01:2025' -> 'LLM01'. None if not an LLM id."""
    if not value:
        return None
    match = re.fullmatch(r"\s*llm[-_ ]?0*(\d{1,2})(?::\d{4})?\s*",
                         str(value), re.IGNORECASE)
    if not match:
        return None
    number = int(match.group(1))
    return f"LLM{number:02d}" if 1 <= number <= 10 else None


def get_risk(llm_id) -> LlmRisk | None:
    normalized = normalize_llm_id(llm_id)
    return _BY_ID.get(normalized) if normalized else None


def list_risks() -> list[LlmRisk]:
    return list(LLM_RISKS)


def tag_text(text: str) -> list[LlmRisk]:
    """Keyword-tag free text (title/description). Order LLM01..LLM10."""
    haystack = f" {str(text or '').lower()} "
    found = []
    for risk in LLM_RISKS:
        name = risk.name.lower()
        if name in haystack or any(k in haystack for k in risk.keywords):
            found.append(risk)
    return found


def tag_vulnerability(vuln) -> dict:
    """Tag one vulnerability (dataclass or dict).

    Explicit llm_id wins (match='explicit'); otherwise keyword match on
    title, description, vulnerability_id and package (match='keyword').
    Returns {llm_id, llm_risk, llm_tags, llm_match}.
    """
    get = (lambda k: vuln.get(k, "")) if isinstance(vuln, dict) \
        else (lambda k: getattr(vuln, k, ""))
    explicit = get_risk(get("llm_id"))
    if explicit:
        return {"llm_id": explicit.llm_id, "llm_risk": explicit.name,
                "llm_tags": [explicit.llm_id], "llm_match": "explicit"}
    text = " ".join(str(get(k) or "") for k in
                    ("title", "description", "vulnerability_id", "package"))
    found = tag_text(text)
    if not found:
        return {"llm_id": "", "llm_risk": "", "llm_tags": [], "llm_match": ""}
    return {"llm_id": found[0].llm_id, "llm_risk": found[0].name,
            "llm_tags": [r.llm_id for r in found], "llm_match": "keyword"}
