# Contributing to MITRE ATT&CK-Based Detection Engineering Lab

Contributions that improve detection quality, add realistic held-out variants, harden Python tooling, or clarify documentation are welcome. Every contribution must uphold the lab's **safety boundaries**, **reproducibility**, and **marker-ban discipline**.

---

## 1. Mandatory Safety & Ethics Rules

- **No malware or offensive tooling:** Never submit exploit code, live C2 payloads, credential dumpers, ransomware logic, or external-target scanners.
- **Inert probes only:** New scenarios must reproduce observable OS telemetry safely (e.g., disabled accounts with `-NoPassword`, disabled tasks/services pointing to non-executing paths, RFC 6761 `.invalid` DNS names, comment-only `visudo -cf` validated edits).
- **Host & network guards:** Every simulation script must verify the lab hostname (`detlab-wazuh` or `DETLAB-WIN11`) and restrict network targets to `127.0.0.1` or `192.168.56.0/24`.
- **Zero secrets or PII:** Never commit `.env`, SSH keys, certificates, passwords, or personal workstation telemetry.

---

## 2. Detection Engineering Standards

1. **No Lab Markers in Rules:** Sigma and Wazuh rules must **never** match on lab-specific strings (`detlab`, `s01`–`s10`, `probe`, `noop`, `fakeuser`, or custom `audit.key` names). Enforced automatically by `detlab validate-rules` and CI.
2. **Complete Sigma Metadata:** Every Sigma rule must include `title`, unique RFC 4122 `id`, `status`, `description`, `author`, `date`, `level`, hyphenated `attack.*` tactic and `attack.tXXXX` technique tags, HTTP(S) `references`, and `falsepositives`.
3. **Benign Twin Required:** Every new scenario must include a realistic `benign` twin and a verified `cleanup` script.
4. **Honest Metrics Only:** Never fabricate evaluation results; record live runs via `scripts/Run-Evaluation.ps1`.

---

## 3. Local Pre-PR Verification Checklist

Before opening a pull request, run inside your project `.venv`:

```powershell
# 1. Validate Sigma rule syntax and ATT&CK tags (must report 0 errors, 0 issues)
.\.venv\Scripts\sigma check detection-rules\sigma

# 2. Validate metadata, lab marker ban, Wazuh XML, and sigma-to-wazuh mapping
.\.venv\Scripts\detlab validate-rules

# 3. Run offline unit & integration tests (matches GitHub Actions CI)
.\.venv\Scripts\pytest -m "not live"

# 4. (If lab VMs are running) Run full live suite
.\.venv\Scripts\pytest
```

All PRs automatically trigger [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
