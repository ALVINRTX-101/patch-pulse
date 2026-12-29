import json
from datetime import date

from app.governance.policy import GovernancePolicy
from app.llm_risks import (LLM_RISKS, get_risk, list_risks, normalize_llm_id,
                           tag_text, tag_vulnerability)
from app.main import load_vulnerabilities, main
from app.reporting import build_rows, summarize
from app.validation import validate_vulnerabilities


def test_catalog_complete_and_exact():
    assert [r.llm_id for r in list_risks()] == [f"LLM{i:02d}" for i in range(1, 11)]
    assert LLM_RISKS[0].name == "Prompt Injection"
    assert LLM_RISKS[2].name == "Excessive Agency"
    assert "up from 2025" in LLM_RISKS[2].description
    assert LLM_RISKS[7].name == "Hidden Context Exposure"
    assert LLM_RISKS[9].name == "Improper Output Handling"
    assert all(r.description and r.mitigation and r.keywords for r in LLM_RISKS)


def test_normalize_and_get():
    assert normalize_llm_id("llm1") == "LLM01"
    assert normalize_llm_id("LLM-10") == "LLM10"
    assert normalize_llm_id("LLM11") is None
    assert normalize_llm_id("CVE-1") is None
    assert get_risk("llm08").name == "Hidden Context Exposure"
    assert get_risk("nope") is None


def test_tag_text_keywords():
    assert [r.llm_id for r in tag_text("Prompt injection in chatbot")] == ["LLM01"]
    assert [r.llm_id for r in tag_text("system prompt leak")] == ["LLM08"]
    assert [r.llm_id for r in tag_text("hallucination / misinformation")] == ["LLM07"]
    assert tag_text("openssl buffer overflow") == []


def test_tag_vulnerability_explicit_wins():
    tag = tag_vulnerability({"llm_id": "llm3", "title": "prompt injection"})
    assert tag == {"llm_id": "LLM03", "llm_risk": "Excessive Agency",
                   "llm_tags": ["LLM03"], "llm_match": "explicit"}
    tag = tag_vulnerability({"title": "Vector and embedding weaknesses in RAG"})
    assert tag["llm_id"] == "LLM09" and tag["llm_match"] == "keyword"
    assert tag_vulnerability({"title": "curl CVE"})["llm_id"] == ""


def test_scan_integration_and_summary():
    policy = GovernancePolicy.from_file("config/config.yaml")
    rows = build_rows(load_vulnerabilities("examples/llm-vulnerabilities.json"),
                      policy, as_of=date(2026, 12, 29))
    by_id = {r["vulnerability_id"]: r for r in rows}
    assert by_id["LLM-EXAMPLE-1"]["llm_id"] == "LLM01"  # title match
    assert by_id["LLM-EXAMPLE-2"]["llm_id"] == "LLM03"  # explicit
    summary = summarize(rows)
    assert summary["llm_tagged"] == 2
    assert summary["by_llm_risk"] == {"LLM01": 1, "LLM03": 1}
    # existing non-LLM example stays untagged
    plain = build_rows(load_vulnerabilities("examples/vulnerabilities.json"),
                       policy, as_of=date(2026, 12, 29))
    assert summarize(plain)["llm_tagged"] == 0


def test_validation_rejects_bad_llm_id():
    base = {"vulnerability_id": "X", "asset": "a", "environment": "dev",
            "severity": "low", "asset_class": "s", "package": "p",
            "fixed_version": "1"}
    assert validate_vulnerabilities([{**base, "llm_id": "LLM01"}]) == []
    assert any("llm_id" in e for e in
               validate_vulnerabilities([{**base, "llm_id": "LLM99"}]))


def test_cli_llm_list_show_check(capsys):
    assert main(["llm", "list"]) == 0
    out = capsys.readouterr().out
    assert "LLM01: Prompt Injection" in out and "LLM10:" in out

    assert main(["llm", "show", "LLM03"]) == 0
    assert "Excessive Agency" in capsys.readouterr().out
    assert main(["llm", "show", "LLM99"]) == 1
    capsys.readouterr()

    assert main(["llm", "check", "prompt injection attack"]) == 2
    assert "LLM01" in capsys.readouterr().out
    assert main(["llm", "check", "openssl patch"]) == 0
    capsys.readouterr()

    assert main(["llm", "check", "--input", "examples/llm-vulnerabilities.json",
                 "--format", "json"]) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["tagged"] == 2

    assert main(["scan", "--input", "examples/llm-vulnerabilities.json",
                 "--llm", "LLM01", "--format", "json",
                 "--as-of", "2026-12-29"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["total"] == 1
    assert payload["vulnerabilities"][0]["llm_id"] == "LLM01"
