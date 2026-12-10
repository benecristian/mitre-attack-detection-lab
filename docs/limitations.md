# Evaluation Limitations & Threats to Validity

A credible detection engineering study reports not only what worked, but where the metrics break down. Every limitation below directly constrains how the Phase 6 numbers should be interpreted.

---

## 1. Small Sample Size & Confidence Interval Width

Our primary suite evaluates `n = 10` scenarios and `n = 5` held-out variants across `n = 10` benign twins. At this sample size:
- A single missed primary scenario shifts Recall by **10 percentage points**; a single missed held-out variant shifts variant Recall by **20 percentage points**.
- A measured Precision of `100.0%` with `0/10` benign false positives and `0` idle false positives in `120s` does **not** imply a 0% enterprise false-positive rate; with `n = 10` negative trials, the 95% Wilson upper bound on the true FP rate remains substantial (`~28%`).

## 2. Author Bias (Empirically Observed in Phase 6)

When the same engineer authors both the simulations (`S01`–`S10`) and the detection rules (`100101`–`100110`), primary-suite Recall naturally trends toward `100%` because the author anticipates their own telemetry shape.

Our frozen-rule held-out test demonstrated this effect quantitatively:
- **Primary Recall:** `100.0%` (`10/10`)
- **Held-Out Variant Recall:** `60.0%` (`3/5`)
- **Why the two misses happened:** Both `V02` (`powershell.exe -nop -noni -win h -ec ...`) and `V07` (`24`-char hex DNS labels) achieved **`Stage C = PASS`** (telemetry reached `wazuh-archives-*`), confirming zero visibility gaps, yet bypassed static CLI token lists (`100102`) and fixed leftmost-label length cutoffs (`100107`).
- **Contrast with OS-audit rules:** `V04` (`Register-ScheduledTask`), `V08` (`sudo tee`), and `V10` (`New-Service`) all achieved **`TP`** because their frozen rules inspect OS-level security auditing (`4698`, `auditd SYSCALL`, `4697`) rather than brittle userland CLI flags.

## 3. Why True Negatives (TN) and Overall Accuracy Are Omitted

In machine learning, Accuracy $= \frac{TP + TN}{TP + TN + FP + FN}$ is common on balanced datasets. On continuous SIEM event streams, **Accuracy is mathematically misleading**:
- During a `120s` idle baseline alone, our two small lab VMs produced `88` benign archived events; an enterprise fleet produces billions per day.
- Counting every non-alerting raw log line as a True Negative inflates Accuracy above `99.99%` even for a broken rule set with `0%` Recall.
- Consequently, `detlab` reports **TP, FN, FP, Benign-Twin Pass Rate, Precision, Recall, F1, and Idle FP Count** rather than Accuracy.

## 4. Controlled Single-Host Diversity vs. Enterprise Noise

Our lab consists of one Ubuntu 24.04 VM and one clean Windows 11 Enterprise LTSC VM with no endpoint management agents, software updaters, build runners, or corporate users. In production environments, several rules would require site-specific allowlisting before deployment:
- `100104` / `100110` (user-writable scheduled task / service paths): per-user updaters under `AppData` or third-party utilities under `C:\ProgramData\` generate real false positives.
- `100105` (4+ discovery utilities under one parent): IT diagnostic scripts and monitoring agents routinely execute chains of `whoami`, `hostname`, `ipconfig`, and `net`.
- `100107` (32+ char DNS labels): CDN edge hostnames, cloud anti-virus reputation hashes, and anti-spam DNSBL queries can exceed 32 characters.

## 5. Lab Architecture & Telemetry Constraints

- **Docker NAT Source Attribution:** Outbound probes from containers on `detlab-wazuh` masquerade behind `192.168.56.110`; Windows WFP (`S06`) observes the gateway IP rather than an internal container IP.
- **Harmless Synthetic Probes vs. Real Tradecraft:** `S01` emits `sshd` failure messages via `logger` and `S09` targets `127.0.0.1` with nonexistent accounts to preserve laptop hygiene and safety. Real adversaries also employ distributed botnet IPs (breaking single-source `group-by: SourceIp` thresholds), low-and-slow credential stuffing spanning hours, and direct Win32/NT API calls bypassing userland command lines.
- **MITRE ATT&CK Parent-Technique Granularity:** Validating one simulation under `T1059` (PowerShell CLI) does **not** imply coverage of all `T1059` sub-techniques (e.g., VBScript, JScript, Python, Unix shells, or in-memory unmanaged PowerShell runners).
