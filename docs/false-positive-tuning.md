# False Positive Tuning Case Studies

High-signal detections balance **low alert fatigue** against **resistance to trivial attacker bypasses**. This document records the exact tuning decisions behind five rules in this repository, verified by [test_detection_regression.py](../tests/test_detection_regression.py).

---

## 1. LSASS Memory Access (`T1003.001`)

- **Rule:** [win_sysmon_lsass_memory_access.yml](../detections/sigma/windows/win_sysmon_lsass_memory_access.yml)
- **Noise source:** Legitimate OS subsystems (`csrss.exe`, `wininit.exe`) routinely open handles to `lsass.exe` with broad access masks.
- **Naive mistake:** Excluding `SourceImage|endswith: '\csrss.exe'`, which allows an attacker to evade detection by copying a dumper to `C:\Temp\csrss.exe`.
- **Tuned fix:** Exclude only exact canonical system paths (`C:\Windows\System32\csrss.exe`, `C:\Windows\System32\wininit.exe`, `C:\Windows\System32\lsass.exe`) while alerting on credential-dumping access masks (`0x1010`, `0x1410`, `0x1438`, `0x143a`, `0x1fffff`).
- **Verification:** `C:\Temp\csrss.exe` triggers a `critical` alert (TP); `C:\Windows\System32\csrss.exe` is suppressed (TN).

---

## 2. Encoded PowerShell Execution (`T1059.001`)

- **Rule:** [win_sysmon_encoded_powershell.yml](../detections/sigma/windows/win_sysmon_encoded_powershell.yml)
- **Noise source:** Substring matching on `-e` generates massive false positives against common administrative flags such as `-ErrorAction` and `-ExecutionPolicy`.
- **Evasion risk:** Attackers abbreviate `-EncodedCommand` to `-e`, `-ec`, `-en`, `-enc`, or randomize casing (`-eNc`) and switch to `pwsh.exe`.
- **Tuned fix:** Match both `Image|endswith` and `OriginalFileName` (catches renamed binaries), paired with a word-boundary case-insensitive regex covering unambiguous prefixes followed by a Base64-like payload of at least 12 characters.
- **Verification:** `pwsh.exe -NoP -eNc ...` triggers (TP); `powershell.exe -ErrorAction Stop -ExecutionPolicy Bypass ...` stays silent (TN).

---

## 3. Scheduled Task Persistence (`T1053.005`)

- **Rule:** [win_sysmon_schtasks_persistence.yml](../detections/sigma/windows/win_sysmon_schtasks_persistence.yml)
- **Noise source:** Built-in Windows maintenance tasks created via `schtasks.exe` invoking `cleanmgr.exe`, `defrag.exe`, `CompatTelRunner.exe`, or `UsoClient.exe`.
- **Bypass risk:** A loose `CommandLine|contains` exclusion allows attackers to append `C:\Windows\System32\cleanmgr.exe` as a harmless trailing argument to a malicious `powershell.exe` task.
- **Tuned fix:** Anchor `filter_os_maintenance` directly after the `/tr` (or `-tr`) task-run switch via regex (`(?i)(?:^|\s)[/-]tr\s+["']?C:\\Windows\\System32\\...`).
- **Verification:** Malicious `/tr "powershell.exe ... cleanmgr.exe"` still triggers (TP), while legitimate `/tr "C:\Windows\System32\cleanmgr.exe /autoclean"` is excluded (TN).

---

## 4. Linux `crontab` (`T1053.003`) & `sudoers` (`T1548.003`)

- **Rules:** [lnx_auditd_cron_persistence.yml](../detections/sigma/linux/lnx_auditd_cron_persistence.yml), [lnx_auditd_sudoers_tampering.yml](../detections/sigma/linux/lnx_auditd_sudoers_tampering.yml)
- **Noise source:** Read-only `crontab -l` checks, package manager installs (`dpkg`, `apt`, `rpm`), and administrators using `visudo` safely.
- **Lucene compatibility note:** `pySigma`'s `LuceneBackend` rejects inner `$` anchors inside alternation groups. Factoring `(?:\s|$)` outside the group kept the `crontab` regex valid for both the local evaluator and OpenSearch Lucene compilation.
- **Tuned fix:** Require mutating `crontab` flags (`-e`, `-`, or a cron file path), exclude known package manager executables for cron writes, and exclude only `/usr/sbin/visudo` / `/usr/bin/visudo` for `sudoers` changes.

---

## 5. `XDP-L2-Guard-v2` DDoS Auto-Ban Thresholding (`T1498`)

- **Rule:** [net_xdp_l2_guard_ddos_autoban.yml](../detections/sigma/network/net_xdp_l2_guard_ddos_autoban.yml)
- **Noise source:** Operators manually testing block rules (`MANUAL_DROP`) or transient low-rate spikes below the flood threshold.
- **Tuned fix:** Require all three ECS conditions simultaneously: `event.action: "xdp_drop"`, `xdp.event_type: "AUTO_BAN"`, and `xdp.pps_estimate|gte: 1000`.
- **Verification:** `AUTO_BAN` at `1000` and `2400` PPS trigger (TP); `MANUAL_DROP` at `1800` PPS and `AUTO_BAN` at `450` PPS stay silent (TN).
