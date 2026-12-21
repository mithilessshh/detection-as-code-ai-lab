# Detection-as-Code (DaC) Pipeline & AI Stress-Test Lab

[![Detection-as-Code CI & AI Stress-Test](https://github.com/mithilessshh/detection-as-code-ai-lab/actions/workflows/dac_ci.yml/badge.svg)](https://github.com/mithilessshh/detection-as-code-ai-lab/actions/workflows/dac_ci.yml)

An automated **Detection-as-Code (DaC)** CI/CD pipeline built in Python and GitHub Actions that validates **Sigma** detection rules, transpiles them into both **Microsoft Defender XDR / Sentinel (KQL)** and **Splunk (SPL)**, executes deterministic **True Positive / False Positive unit tests**, and runs a live **AI Red-Team & False-Positive Stress-Tester** on every commit and pull request.

---

## Pipeline Architecture

    Sigma Rule (rules/*.yml)
            │
            ▼
    1. Schema & MITRE ATT&CK Validator (UUID, metadata, pySigma syntax)
            │
            ▼
    2. Multi-SIEM Transpiler ──► Microsoft Defender XDR / Sentinel (compiled/kql/*.kql)
                             └──► Splunk SPL (compiled/splunk/*.spl)
            │
            ▼
    3. Deterministic TP/FP Unit Test Suite (20/20 pass/fail regression tests)
            │
            ▼
    4. Gemini AI Red-Team & FP Stress-Tester (live execution of synthetic evasions & noisy logs)
            │
            ▼
    5. Auto-Published Artifacts ──► COVERAGE.md
                               ├──► reports/stress_test_report.md (+ PR review comments)
                               └──► reports/mitre_navigator_layer.json

---

## Key Engineering Highlights

* **Multi-SIEM Portability (Write Once, Deploy Twice):** Uses isolated `pySigma` backend pipelines (`microsoft_xdr_pipeline` + `splunk_windows_pipeline`) to emit clean Defender XDR KQL (`DeviceProcessEvents`, `FolderPath`, `ProcessCommandLine`) and Splunk SPL (`Image`, `CommandLine`) with zero cross-backend field leakage.
* **Deterministic CI Regression Gate:** Every rule is tested against realistic malicious payloads (`expected_match: true`) and near-miss enterprise admin events (`expected_match: false`) before passing CI.
* **Live-Verified AI Red-Teaming (Not LLM Opinion Alone):** Uses Google Gemini (`gemini-3.5-flash-lite`) with strict Pydantic schemas to generate 3 adversarial evasion logs and 3 noisy corporate benign logs per rule, then **executes them live** through the Sigma evaluator to confirm real `BYPASSED (FN Risk)` and `FALSE POSITIVE HIT` outcomes.
* **Iterative Tuning Proof:** Initial stress-testing uncovered real rule flaws—including an `mshta.exe` `System32` path self-bypass, missing short PowerShell flags (`-e`, `irm`), and Linux `/run/user/` + interpreter wrapper gaps. Tuning rules and locking those scenarios into `tests/unit_tests.json` expanded coverage from **12 to 20 unit tests** and raised AI robustness scores from **45–52/100 to 65/100** across all detections.

---

## Live Outputs & Artifacts

| Artifact | Description |
| :--- | :--- |
| **[`COVERAGE.md`](./COVERAGE.md)** | Live detection coverage matrix, test status, MITRE ATT&CK mapping, and robustness scores |
| **[`reports/stress_test_report.md`](./reports/stress_test_report.md)** | Full AI evasion bypasses, noisy enterprise FP simulations, and concrete tuning guidance |
| **[`compiled/kql/`](./compiled/kql)** | Auto-compiled Microsoft Defender XDR / Sentinel KQL detection queries |
| **[`compiled/splunk/`](./compiled/splunk)** | Auto-compiled Splunk SPL detection queries |
| **[`reports/mitre_navigator_layer.json`](./reports/mitre_navigator_layer.json)** | Ready-to-import MITRE ATT&CK Navigator v4.5 coverage heatmap |

---

## Repository Structure

    detection-as-code-ai-lab/
    ├── .github/workflows/dac_ci.yml    # Automated CI/CD + PR AI review workflow
    ├── rules/                          # Source-of-truth Sigma YAML detection rules
    ├── tests/unit_tests.json           # Deterministic TP & near-miss FP regression logs
    ├── scripts/dac_pipeline.py         # Validator, KQL/SPL transpiler, evaluator & AI auditor
    ├── compiled/
    │   ├── kql/                        # Generated Microsoft Defender XDR / Sentinel queries
    │   └── splunk/                     # Generated Splunk SPL queries
    ├── reports/
    │   ├── stress_test_report.md       # Live-executed AI stress-test scorecard
    │   └── mitre_navigator_layer.json  # ATT&CK Navigator export
    └── COVERAGE.md                     # Auto-updated detection coverage dashboard

---

## Tech Stack

* **Detection & SIEM:** Sigma, pySigma, Microsoft Defender XDR / Sentinel (KQL), Splunk (SPL), MITRE ATT&CK
* **Automation & AI:** Python 3.11, Google Gemini API (`google-genai`), Pydantic v2, GitHub Actions CI/CD

---

## Related Project

Pairs directly with **[`ai-threat-intel-briefing-agent`](https://github.com/mithilessshh/ai-threat-intel-briefing-agent)** — an autonomous daily CTI pipeline that ingests 18+ security feeds, enriches CVEs via CISA KEV & FIRST EPSS, and generates daily hunting briefings.
