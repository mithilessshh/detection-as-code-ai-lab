from __future__ import annotations

import ast
import fnmatch
import json
import os
import re
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Tuple

import yaml
from google import genai
from pydantic import BaseModel, Field
from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline
from sigma.pipelines.splunk import splunk_windows_pipeline
from sigma.rule import SigmaRule

RULES_DIR = Path("rules")
TESTS_PATH = Path("tests/unit_tests.json")
COMPILED_KQL_DIR = Path("compiled/kql")
COMPILED_SPL_DIR = Path("compiled/splunk")
REPORTS_DIR = Path("reports")
COVERAGE_MD_PATH = Path("COVERAGE.md")
AI_CACHE_PATH = REPORTS_DIR / "ai_stress_cache.json"
MODEL_NAME = "gemini-3.5-flash-lite"
FENCE = "`" * 3

REQUIRED_FIELDS = [
    "title", "id", "status", "description", "author",
    "date", "tags", "logsource", "detection", "falsepositives", "level",
]


# ---------------- PYDANTIC SCHEMAS FOR AI STRESS-TESTER ----------------

class SyntheticEvent(BaseModel):
    scenario: str
    Image: str = ""
    CommandLine: str = ""
    ParentImage: str = ""
    User: str = ""
    rationale: str


class RuleStressTestReport(BaseModel):
    robustness_score: int = Field(ge=0, le=100)
    evasion_variants: List[SyntheticEvent]
    noisy_benign_variants: List[SyntheticEvent]
    tuning_recommendations: List[str]
    blind_spot_summary: str


# ---------------- 1. SIGMA VALIDATOR ----------------

def validate_rule_dict(rule_data: dict, filepath: Path) -> Tuple[List[str], List[str]]:
    errors = []
    mitre_techniques = []

    for field in REQUIRED_FIELDS:
        if not rule_data.get(field):
            errors.append(f"Missing required field `{field}`")

    rule_id = str(rule_data.get("id", ""))
    try:
        uuid.UUID(rule_id)
    except ValueError:
        errors.append(f"Invalid UUID in `id`: {rule_id}")

    tags = rule_data.get("tags") or []
    for t in tags:
        m = re.match(r"^attack\.(t\d{4}(?:\.\d{3})?)$", str(t).strip().lower())
        if m:
            mitre_techniques.append(m.group(1).upper())

    if not mitre_techniques:
        errors.append("Must include at least one MITRE ATT&CK technique tag (e.g., attack.t1059.001)")

    if str(rule_data.get("level", "")).lower() not in {"informational", "low", "medium", "high", "critical"}:
        errors.append(f"Invalid severity level: {rule_data.get('level')}")

    try:
        SigmaRule.from_yaml(filepath.read_text(encoding="utf-8"))
    except Exception as e:
        errors.append(f"pySigma parse error: {e}")

    return errors, sorted(set(mitre_techniques))


# ---------------- 2. MULTI-SIEM TRANSPILER (KQL + SPL) ----------------

def format_kql_multiline(kql: str) -> str:
    return re.sub(r"\s*\|\s*", "\n| ", kql.strip())


def compile_rule_multi_siem(raw_yaml: str, product: str) -> Tuple[str, str]:
    # Parse fresh rule objects so Kusto's pipeline never mutates Splunk's field names
    kql_rule = SigmaRule.from_yaml(raw_yaml)
    try:
        kusto_backend = KustoBackend(processing_pipeline=microsoft_xdr_pipeline())
        kql_out = format_kql_multiline(kusto_backend.convert_rule(kql_rule)[0])
    except Exception:
        kql_out = format_kql_multiline(KustoBackend().convert_rule(SigmaRule.from_yaml(raw_yaml))[0])

    spl_rule = SigmaRule.from_yaml(raw_yaml)
    try:
        if (product or "").lower() == "windows":
            splunk_backend = SplunkBackend(processing_pipeline=splunk_windows_pipeline())
        else:
            splunk_backend = SplunkBackend()
        spl_out = splunk_backend.convert_rule(spl_rule)[0].strip()
    except Exception:
        spl_out = SplunkBackend().convert_rule(SigmaRule.from_yaml(raw_yaml))[0].strip()

    return kql_out, spl_out


# ---------------- 3. DETERMINISTIC SIGMA LOGIC EVALUATOR ----------------

def _match_single_value(event_val: str, pattern: Any, modifiers: List[str]) -> bool:
    case_sensitive = "cased" in modifiers
    ev = str(event_val or "")
    pat = str(pattern or "")
    if not case_sensitive:
        ev_cmp, pat_cmp = ev.lower(), pat.lower()
    else:
        ev_cmp, pat_cmp = ev, pat

    if "re" in modifiers:
        flags = 0 if case_sensitive else re.IGNORECASE
        return bool(re.search(pat, ev, flags))
    if "contains" in modifiers:
        return pat_cmp in ev_cmp
    if "startswith" in modifiers:
        return ev_cmp.startswith(pat_cmp)
    if "endswith" in modifiers:
        return ev_cmp.endswith(pat_cmp)
    if "*" in pat_cmp or "?" in pat_cmp:
        return fnmatch.fnmatchcase(ev_cmp, pat_cmp)
    return ev_cmp == pat_cmp


def _eval_selection_block(block: Any, event: Dict[str, Any]) -> bool:
    if isinstance(block, list):
        return any(_eval_selection_block(item, event) for item in block)
    if not isinstance(block, dict):
        return False

    for raw_key, expected in block.items():
        parts = str(raw_key).split("|")
        field_name = parts[0]
        modifiers = [m.lower() for m in parts[1:]]

        ev_val = None
        for k, v in event.items():
            if k.lower() == field_name.lower():
                ev_val = v
                break
        if ev_val is None:
            return False

        patterns = expected if isinstance(expected, list) else [expected]
        require_all = "all" in modifiers
        results = [_match_single_value(str(ev_val), p, modifiers) for p in patterns]

        if require_all and not all(results):
            return False
        if not require_all and not any(results):
            return False

    return True


def _safe_eval_bool_expr(expr: str, env: Dict[str, bool]) -> bool:
    tree = ast.parse(expr, mode="eval")

    def _eval(node: ast.AST) -> bool:
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                return all(_eval(v) for v in node.values)
            if isinstance(node.op, ast.Or):
                return any(_eval(v) for v in node.values)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not _eval(node.operand)
        if isinstance(node, ast.Name) and node.id in env:
            return env[node.id]
        if isinstance(node, ast.Constant) and isinstance(node.value, bool):
            return node.value
        raise ValueError(f"Unsupported condition AST node: {ast.dump(node)}")

    return _eval(tree)


def evaluate_sigma_rule(detection: dict, event: Dict[str, Any]) -> bool:
    condition = str(detection.get("condition", "")).strip()
    block_results = {
        name: _eval_selection_block(spec, event)
        for name, spec in detection.items()
        if name != "condition"
    }

    def _expand_quantifier(match: re.Match) -> str:
        quant = match.group(1).lower()
        pattern = match.group(2)
        matched_names = [
            n for n in block_results
            if (pattern == "them" or fnmatch.fnmatchcase(n, pattern))
        ]
        if not matched_names:
            return "False"
        joiner = " and " if quant == "all" else " or "
        return "(" + joiner.join(matched_names) + ")"

    expanded = re.sub(
        r"\b(1|all)\s+of\s+([A-Za-z0-9_*]+)(?!\w)",
        _expand_quantifier,
        condition,
        flags=re.IGNORECASE,
    )
    return _safe_eval_bool_expr(expanded, block_results)


# ---------------- 4. AI RED-TEAM & FALSE-POSITIVE STRESS-TESTER ----------------

def get_changed_rule_names() -> set[str] | None:
    """Return changed .yml filenames in rules/ via git diff, or None to audit all."""
    event = os.environ.get("GITHUB_EVENT_NAME", "")
    if event == "workflow_dispatch":
        return None
    base_ref = os.environ.get("GITHUB_BASE_REF", "")
    if event == "pull_request" and base_ref:
        cmd = ["git", "diff", "--name-only", f"origin/{base_ref}...HEAD", "--", "rules/"]
    else:
        cmd = ["git", "diff", "--name-only", "HEAD~1", "HEAD", "--", "rules/"]
    try:
        out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL)
        return {Path(line.strip()).name for line in out.splitlines() if line.strip().endswith(".yml")}
    except Exception:
        return None


def run_ai_stress_test(
    client: genai.Client,
    rule_yaml: str,
    compiled_kql: str,
    existing_tests: List[dict],
) -> RuleStressTestReport:
    prompt = f"""
You are a Principal Purple-Team Detection Engineer auditing a Sigma detection rule before production deployment to Microsoft Defender XDR / Sentinel and Splunk.

Analyze the Sigma rule and compiled KQL below:
1. Generate EXACTLY 3 realistic ADVERSARIAL EVASION telemetry events (`evasion_variants`) that perform the same malicious technique/intent while attempting to bypass the rule's current string, flag, or path conditions (e.g., flag abbreviations, LOLBin indirection, alternate staging directories, quoting/concatenation, interpreter wrappers).
2. Generate EXACTLY 3 realistic NOISY ENTERPRISE BENIGN telemetry events (`noisy_benign_variants`) that could realistically occur in corporate IT, DevOps, or endpoint management and risk triggering a False Positive.
3. Fill realistic `Image`, `CommandLine`, `ParentImage`, and `User` values matching the rule's OS (Windows or Linux).
4. Provide 3 concise, concrete `tuning_recommendations` and a 1-2 sentence `blind_spot_summary`.
5. Score the rule's current resilience (`robustness_score` from 0 to 100).

--- SIGMA RULE (YAML) ---
{rule_yaml}
--- END SIGMA RULE ---

--- COMPILED MDE/SENTINEL KQL ---
{compiled_kql}
--- END KQL ---

EXISTING UNIT TESTS:
{json.dumps(existing_tests, indent=2)}
"""
    last_err = None
    for attempt in range(3):
        try:
            resp = client.models.generate_content(
                model=MODEL_NAME,
                contents=prompt,
                config={
                    "response_mime_type": "application/json",
                    "response_json_schema": RuleStressTestReport.model_json_schema(),
                },
            )
            raw = re.sub(rf"^{FENCE}(?:json)?\s*|\s*{FENCE}$", "", (resp.text or "").strip())
            return RuleStressTestReport.model_validate_json(raw)
        except Exception as e:
            last_err = e
            time.sleep(10 * (attempt + 1))
    raise RuntimeError(f"AI stress-test failed after retries: {last_err}")


# ---------------- 5. COVERAGE MATRIX & MITRE NAVIGATOR LAYER ----------------

def write_mitre_navigator_layer(results: List[dict], out_path: Path) -> None:
    tech_map: Dict[str, List[str]] = {}
    for r in results:
        for tid in r["mitre_techniques"]:
            tech_map.setdefault(tid, []).append(r["title"])

    techniques = [
        {
            "techniqueID": tid,
            "score": len(rule_titles),
            "color": "#1E88E5" if len(rule_titles) == 1 else "#0D47A1",
            "comment": "Covered by: " + "; ".join(rule_titles),
            "enabled": True,
        }
        for tid, rule_titles in sorted(tech_map.items())
    ]

    layer = {
        "name": "Detection-as-Code AI Lab Coverage",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Auto-generated from {len(results)} validated Sigma rules on {datetime.now(timezone.utc).strftime('%Y-%m-%d')}",
        "sorting": 0,
        "techniques": techniques,
        "gradient": {"colors": ["#E3F2FD", "#0D47A1"], "minValue": 0, "maxValue": 3},
        "legendItems": [{"label": "Covered by Tested Sigma Rule (KQL + SPL)", "color": "#1E88E5"}],
    }
    out_path.write_text(json.dumps(layer, indent=2), encoding="utf-8")


def write_coverage_and_stress_reports(results: List[dict]) -> None:
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    total_tests = sum(r["tests_total"] for r in results)
    total_passed = sum(r["tests_passed"] for r in results)
    all_mitre = sorted({t for r in results for t in r["mitre_techniques"]})

    # --- COVERAGE.md ---
    cov_lines = [
        "# Detection-as-Code Coverage Matrix",
        "",
        f"*Last auto-generated by GitHub Actions: **{now_str}***",
        "",
        f"- **Validated Sigma Rules:** {len(results)}",
        "- **Compiled SIEM Targets:** Microsoft Defender XDR / Sentinel (**KQL**) + Splunk (**SPL**)",
        f"- **Deterministic TP/FP Unit Tests:** {total_passed}/{total_tests} passed",
        f"- **MITRE ATT&CK Techniques Covered:** {len(all_mitre)} (`{', '.join(all_mitre)}`)",
        "- **ATT&CK Navigator Layer:** [`reports/mitre_navigator_layer.json`](./reports/mitre_navigator_layer.json)",
        "- **AI Red-Team & FP Stress-Test Report:** [`reports/stress_test_report.md`](./reports/stress_test_report.md)",
        "",
        "| Rule | Platform | Severity | MITRE ATT&CK | Unit Tests | KQL & SPL | AI Robustness | Live Confirmed Bypasses / FP Hits |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ]
    for r in results:
        test_badge = f"PASS ({r['tests_passed']}/{r['tests_total']})" if r["tests_passed"] == r["tests_total"] else f"FAIL ({r['tests_passed']}/{r['tests_total']})"
        ai_score = f"{r['ai_report'].robustness_score}/100" if r.get("ai_report") else "Skipped"
        ai_hits = (
            f"{r['ai_bypasses']}/3 bypasses, {r['ai_fp_hits']}/3 FP hits"
            if r.get("ai_report") else "—"
        )
        mitre_str = ", ".join(f"`{t}`" for t in r["mitre_techniques"])
        cov_lines.append(
            f"| [{r['title']}](./rules/{r['filename']}) | `{r['product']}` | `{r['level'].upper()}` | "
            f"{mitre_str} | {test_badge} | [KQL](./compiled/kql/{r['stem']}.kql) · [SPL](./compiled/splunk/{r['stem']}.spl) | "
            f"**{ai_score}** | {ai_hits} |"
        )

    COVERAGE_MD_PATH.write_text("\n".join(cov_lines) + "\n", encoding="utf-8")

    # --- reports/stress_test_report.md ---
    st_lines = [
        "# AI Red-Team & False-Positive Stress-Test Report",
        "",
        f"*Generated: **{now_str}** | Model: `{MODEL_NAME}` | Every AI-generated synthetic log below is executed live against the Sigma rule evaluator.*",
        "",
    ]
    for r in results:
        st_lines.extend([
            "---",
            f"## {r['title']} (`{r['filename']}`)",
            f"- **Platform:** `{r['product']}` | **Severity:** `{r['level'].upper()}` | **MITRE:** {', '.join(f'`{t}`' for t in r['mitre_techniques'])}",
            f"- **Deterministic Unit Tests:** **{r['tests_passed']}/{r['tests_total']} passed**",
            "",
            "**Compiled Microsoft Defender XDR / Sentinel KQL:**",
            f"{FENCE}kql",
            r["kql"],
            FENCE,
            "**Compiled Splunk SPL:**",
            f"{FENCE}spl",
            r["spl"],
            FENCE,
        ])

        ai_rep: RuleStressTestReport | None = r.get("ai_report")
        if not ai_rep:
            st_lines.append("*AI Stress-Test temporarily skipped (API unavailable or key not configured).*")
            st_lines.append("")
            continue

        st_lines.extend([
            f"### AI Stress-Test Scorecard: **{ai_rep.robustness_score}/100**",
            f"> **Blind-Spot Summary:** {ai_rep.blind_spot_summary}",
            "",
            "#### 1. Adversarial Evasion Tests (Live Execution)",
            "| Scenario | CommandLine / Image | Evaluator Result | Rationale |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for ev, matched in r["ai_evasion_results"]:
            verdict = "CAUGHT" if matched else "**BYPASSED (FN Risk)**"
            cmd = f"Image: {ev.Image} ; Cmd: {ev.CommandLine}".replace("|", "/")[:140]
            st_lines.append(f"| {ev.scenario} | `{cmd}` | {verdict} | {ev.rationale.replace('|', '/')} |")

        st_lines.extend([
            "",
            "#### 2. Noisy Enterprise Benign Tests (Live Execution)",
            "| Scenario | CommandLine / Image | Evaluator Result | Rationale |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for ev, matched in r["ai_benign_results"]:
            verdict = "**FALSE POSITIVE HIT**" if matched else "CLEAN (No Alert)"
            cmd = f"Image: {ev.Image} ; Cmd: {ev.CommandLine}".replace("|", "/")[:140]
            st_lines.append(f"| {ev.scenario} | `{cmd}` | {verdict} | {ev.rationale.replace('|', '/')} |")

        st_lines.append("")
        st_lines.append("#### 3. Concrete Tuning & Hardening Recommendations")
        for tip in ai_rep.tuning_recommendations:
            st_lines.append(f"- {tip}")
        st_lines.append("")

    report_text = "\n".join(st_lines)
    (REPORTS_DIR / "stress_test_report.md").write_text(report_text, encoding="utf-8")

    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as sf:
            sf.write(report_text)


# ---------------- MAIN PIPELINE ----------------

def main() -> int:
    COMPILED_KQL_DIR.mkdir(parents=True, exist_ok=True)
    COMPILED_SPL_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    unit_tests_map = json.loads(TESTS_PATH.read_text(encoding="utf-8")) if TESTS_PATH.exists() else {}
    rule_files = sorted(RULES_DIR.glob("*.yml"))
    if not rule_files:
        print("[ERROR] No Sigma .yml rules found in rules/")
        return 1

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    gemini_client = genai.Client(api_key=api_key) if api_key else None

    ai_cache: Dict[str, dict] = {}
    if AI_CACHE_PATH.exists():
        try:
            ai_cache = json.loads(AI_CACHE_PATH.read_text(encoding="utf-8"))
        except Exception:
            ai_cache = {}
    changed_rules = get_changed_rule_names()
    if changed_rules is not None:
        print(f"[INFO] Changed rules detected for AI stress-test: {sorted(changed_rules) or 'none'}")

    ci_failed = False
    results = []

    for idx, rf in enumerate(rule_files, start=1):
        print(f"\n=== [{idx}/{len(rule_files)}] Processing {rf.name} ===")
        raw_yaml = rf.read_text(encoding="utf-8")
        rule_data = yaml.safe_load(raw_yaml)

        # 1. Validate
        errors, mitre_techs = validate_rule_dict(rule_data, rf)
        if errors:
            print(f"  [FAIL] Validation errors in {rf.name}: {errors}")
            ci_failed = True
            continue
        print(f"  [OK] Schema & MITRE validation passed ({', '.join(mitre_techs)})")

        # 2. Transpile to KQL & SPL
        product = (rule_data.get("logsource") or {}).get("product", "generic")
        kql_out, spl_out = compile_rule_multi_siem(raw_yaml, product)
        (COMPILED_KQL_DIR / f"{rf.stem}.kql").write_text(kql_out + "\n", encoding="utf-8")
        (COMPILED_SPL_DIR / f"{rf.stem}.spl").write_text(spl_out + "\n", encoding="utf-8")
        print("  [OK] Compiled to Microsoft Defender XDR KQL and Splunk SPL")

        # 3. Deterministic TP/FP Unit Tests
        test_cases = unit_tests_map.get(rf.stem, [])
        passed = 0
        for tc in test_cases:
            actual = evaluate_sigma_rule(rule_data["detection"], tc["event"])
            expected = bool(tc["expected_match"])
            if actual == expected:
                passed += 1
                print(f"  [PASS] {tc['name']}")
            else:
                ci_failed = True
                print(f"  [FAIL] {tc['name']} (expected={expected}, actual={actual})")

        if not test_cases:
            print(f"  [WARN] No unit tests defined for {rf.stem}")

        # 4. AI Red-Team & False-Positive Stress-Test + Live Evaluator Verification
        ai_report = None
        ai_evasion_results = []
        ai_benign_results = []
        ai_bypasses = 0
        ai_fp_hits = 0

        if gemini_client:
            need_fresh_ai = (
                changed_rules is None
                or rf.name in changed_rules
                or rf.stem not in ai_cache
            )
            if need_fresh_ai:
                print("  [AI] Running adversarial evasion & noisy FP stress-test...")
                try:
                    ai_report = run_ai_stress_test(gemini_client, raw_yaml, kql_out, test_cases)
                    ai_cache[rf.stem] = ai_report.model_dump()
                    if idx < len(rule_files):
                        time.sleep(5)
                except Exception as ai_err:
                    print(f"  [WARN] Gemini temporarily unavailable ({ai_err}); using cache or skipping AI for {rf.name}")
                    if rf.stem in ai_cache:
                        ai_report = RuleStressTestReport.model_validate(ai_cache[rf.stem])
            else:
                print("  [AI] Rule unchanged — reusing cached AI stress-test logs & re-evaluating live")
                ai_report = RuleStressTestReport.model_validate(ai_cache[rf.stem])

            if ai_report:
                for ev in ai_report.evasion_variants:
                    matched = evaluate_sigma_rule(rule_data["detection"], ev.model_dump())
                    ai_evasion_results.append((ev, matched))
                    if not matched:
                        ai_bypasses += 1
                for ev in ai_report.noisy_benign_variants:
                    matched = evaluate_sigma_rule(rule_data["detection"], ev.model_dump())
                    ai_benign_results.append((ev, matched))
                    if matched:
                        ai_fp_hits += 1
                print(
                    f"  [AI] Robustness: {ai_report.robustness_score}/100 | "
                    f"Live confirmed: {ai_bypasses}/3 evasion bypasses, {ai_fp_hits}/3 FP hits"
                )

        results.append({
            "filename": rf.name,
            "stem": rf.stem,
            "title": rule_data["title"],
            "product": product,
            "level": rule_data["level"],
            "mitre_techniques": mitre_techs,
            "kql": kql_out,
            "spl": spl_out,
            "tests_passed": passed,
            "tests_total": len(test_cases),
            "ai_report": ai_report,
            "ai_evasion_results": ai_evasion_results,
            "ai_benign_results": ai_benign_results,
            "ai_bypasses": ai_bypasses,
            "ai_fp_hits": ai_fp_hits,
        })

    if gemini_client and ai_cache:
        AI_CACHE_PATH.write_text(json.dumps(ai_cache, indent=2), encoding="utf-8")

    if results:
        write_mitre_navigator_layer(results, REPORTS_DIR / "mitre_navigator_layer.json")
        write_coverage_and_stress_reports(results)
        print("\n[OK] Updated COVERAGE.md, reports/stress_test_report.md, and reports/mitre_navigator_layer.json")

    if ci_failed:
        print("\n[FAIL] One or more Sigma validation or TP/FP unit tests failed!")
        return 1
    print("\n[SUCCESS] All Detection-as-Code checks passed!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
