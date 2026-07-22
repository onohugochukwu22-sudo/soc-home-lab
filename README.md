# SOC Home Lab: Dual-Dashboard Detection Pipeline (Wazuh + ELK)

A self-built Security Operations Center lab combining host telemetry, network IDS, and correlated threat detection across two independent visualization stacks — built, broken, and fixed entirely by hand across four VMs.

![Status](https://img.shields.io/badge/status-operational-brightgreen) ![Platform](https://img.shields.io/badge/platform-VirtualBox-blue) ![Stack](https://img.shields.io/badge/stack-Wazuh%20%7C%20ELK%20%7C%20Suricata%20%7C%20Sysmon-orange)

## Table of Contents
- [Overview](#1-overview)
- [Architecture](#2-architecture)
- [Environment](#3-environment)
- [Data Flow Summary](#4-data-flow-summary)
- [Build Process](#5-build-process)
- [Key Troubleshooting](#6-key-troubleshooting-the-part-that-actually-matters)
- [Validation](#7-validation)
- [Screenshots](#8-screenshots)
- [Skills Demonstrated](#9-skills-demonstrated)
- [Next Steps](#10-next-steps)
- [License / Disclaimer](#license--disclaimer)

---

---

## 1. Overview

This lab simulates a small enterprise SOC pipeline: an endpoint generating telemetry, a network sensor watching traffic, and two independent detection/visualization layers consuming the same underlying data through different paths. The goal wasn't just "get Wazuh running" — it was to build a setup where raw telemetry (Kibana) and correlated, MITRE-mapped detections (native Wazuh Dashboard) coexist side by side, fed from the same endpoint, so I could compare what a SIEM shows you versus what a purpose-built detection engine surfaces from identical data.

**What makes this project worth reading:** almost nothing here worked on the first try. Version mismatches, silent download failures, mapping conflicts, and a full disk all had to be diagnosed from raw logs — no tutorial covers this exact combination. Section 6 documents each failure and fix in detail, because that's the actual skill being demonstrated.

---

## 2. Architecture

```
┌─────────────────────────┐
│   Windows 10 VM          │
│   (Endpoint / Victim)    │
│                           │
│  Sysmon64  ──────────────┼──┐
│  Winlogbeat               │  │
│  Filebeat (Suricata)      │  │
│  Wazuh Agent               │  │
│  Suricata (NIDS)           │  │
└───────────┬───────────────┘  │
            │                   │
            │ Winlogbeat/Filebeat → ES directly
            ▼                   │
┌─────────────────────────┐     │  Wazuh Agent → Manager (1514/tcp)
│   Ubuntu VM #1 (VM2)     │◄────┘
│                           │
│  Elasticsearch  ──────────┼──► Kibana (raw telemetry: Sysmon, Suricata)
│  Kibana                   │
│  Wazuh Manager             │
│   ├─ analysisd (rules)    │
│   ├─ remoted (1514)       │
│   ├─ authd (1515)         │
│   └─ API (55000)          │
│  Filebeat (alerts.json)  ─┼──► ships correlated alerts to VM3
└───────────────────────────┘
            │
            ▼
┌─────────────────────────┐
│   Ubuntu VM #2 (VM3)     │
│                           │
│  Wazuh Indexer (OpenSearch)│
│  Wazuh Dashboard  ────────┼──► native UI: MITRE ATT&CK, compliance,
│                           │     rule-matched detections
└───────────────────────────┘

┌─────────────────────────┐
│   Kali Linux VM          │
│   Attacker / validation  │
└───────────────────────────┘
```

**Design decision:** rather than installing the full native Wazuh stack (indexer + dashboard) as a bundled all-in-one, I ran the Wazuh manager on the same host as my existing Elasticsearch/Kibana (VM2), and stood up Wazuh-indexer + Wazuh-dashboard on a **separate VM (VM3)**. This mirrors real SOC architecture more closely — detection/correlation infrastructure separated from log-shipping infrastructure — and avoided two JVM-based search engines competing for RAM and port 9200 on one host.

---

## 3. Environment

| VM | Role | OS | Key Software |
|---|---|---|---|
| VM1 | Endpoint | Windows 10 | Sysmon64, Winlogbeat, Filebeat, Wazuh Agent, Suricata |
| VM2 | SIEM + Manager | Ubuntu 22.04 | Elasticsearch, Kibana, Wazuh Manager 4.14.6, Filebeat |
| VM3 | Detection Dashboard | Ubuntu 22.04 | Wazuh Indexer 4.14.6, Wazuh Dashboard 4.14.6 |
| VM4 | Attacker | Kali Linux | Attack simulation / detection validation |

Hypervisor: VirtualBox, host-only networking between VMs, host machine on Windows 11 (SSH used for VM3 due to no GUI clipboard support on headless server install).

---

## 4. Data Flow Summary

| Source | Path | Destination |
|---|---|---|
| Sysmon (process, registry, network events) | Winlogbeat → direct ship | Kibana (raw) |
| Sysmon (same channel) | Wazuh Agent → Manager → `analysisd` → Filebeat | Wazuh Dashboard (correlated, MITRE-tagged) |
| Windows Security/System/App logs | Winlogbeat | Kibana |
| Suricata network alerts (`eve.json`) | Filebeat | Kibana |
| Host activity on VM2 itself (PAM, sudo, systemd) | Wazuh Agent (self, ID 000) → Manager | Wazuh Dashboard |

Confirmed via direct query — a discovery-technique Sysmon event mapped to **MITRE T1087 (Account Discovery)** landed correctly in the Wazuh alerts index with full rule/tactic/technique metadata attached, proving the full chain end to end rather than just "service is running."

---

## 5. Build Process

1. **Verified existing pipeline** — confirmed Sysmon → Winlogbeat/Filebeat → Elasticsearch was live using `Get-WinEvent`, `winlogbeat test output`, and direct `_cat/indices` / `_count` queries against Elasticsearch — not just checking that services were "Running."
2. **Discovered an orphaned Wazuh manager** — the Wazuh agent on Windows was already connecting to a manager on VM2 that I hadn't documented. Confirmed via `ossec.log` connection events and `ss -tulnp` showing `wazuh-remoted`/`wazuh-authd`/API ports live.
3. **Diagnosed the missing hop** — manager was generating fully-formed, MITRE-mapped alerts locally in `alerts.json`, but nothing was shipping them anywhere. No Filebeat instance existed for the alert stream.
4. **Resolved a VM cloning conflict** — VM3 shared an IP (and likely a MAC) with VM2 after being provisioned from the same base image; regenerated the MAC via `VBoxManage modifyvm --macaddress1 auto` and reassigned via netplan.
5. **Generated and distributed shared TLS certs** — used `wazuh-certs-tool.sh` with a `config.yml` listing indexer/server/dashboard nodes, packaged and `scp`'d between VMs.
6. **Installed and configured Wazuh Indexer** — placed certs, set `opensearch.yml` node identity, ran the security-init script, confirmed cluster health `green`.
7. **Installed Wazuh Dashboard**, wired it to the manager's API — required tracking down the real `wazuh-wui` API password from the original assisted-install's `wazuh-passwords.txt` archive after the default bootstrap credentials didn't work.
8. **Fixed the alert-shipping Filebeat pipeline** — this was the majority of the real engineering work; see Section 6.

---

## 6. Key Troubleshooting (the part that actually matters)

### 6.1 — VM IP/MAC collision after cloning
**Symptom:** VM2 and VM3 reported identical IPs.
**Root cause:** VM3 was provisioned from a template sharing VM2's virtual NIC MAC.
**Fix:** `VBoxManage modifyvm "VM3" --macaddress1 auto`, followed by a netplan static-IP reassignment.

### 6.2 — Filebeat/OpenSearch `_license` incompatibility
**Symptom:** Filebeat 8.19.x refused to connect to the Wazuh-indexer with `invalid_index_name_exception: [_license]`.
**Root cause:** Modern Elastic-licensed Filebeat performs a build-flavor/license capability check against `/_license` — an Elastic-only API that OpenSearch (which Wazuh-indexer forks) doesn't implement, causing it to misinterpret the request as an index name.
**Fix:** Downgraded to **Filebeat OSS 7.10.2**, the version Wazuh's own architecture is templated against, which predates this check entirely.

### 6.3 — Stale download URLs
**Symptom:** `wazuh-template.json` silently downloaded as a `404: Not Found` page instead of the real template, causing a downstream `invalid character ':' after top-level value` JSON parse error.
**Fix:** Diagnosed with `curl -f` (fail loudly instead of saving garbage) and located the correct **version-tagged** GitHub URL (`v4.14.6`) instead of the stale `4.x` branch path.

### 6.4 — Full disk breaking package management
**Symptom:** `apt-get remove` failed mid-operation with `zstd: error 25: Write error: No space left on device`.
**Root cause:** `/boot` (a separate, small partition) was at 90% capacity from accumulated old kernel images.
**Fix:** Identified and purged the inactive kernel (`linux-image-6.8.0-117-generic`) via `apt-get purge`, freeing 649MB.

### 6.5 — Index/template mismatch (`filebeat-7.10.2-*` instead of `wazuh-alerts-*`)
**Symptom:** Filebeat connected and shipped successfully, but documents landed in a default `filebeat-*` index instead of the expected `wazuh-alerts-4.x-*`.
**Root cause:** ILM (Index Lifecycle Management) was enabled by default and silently overrode the intended index name.
**Fix:** Explicitly set `output.elasticsearch.index` with a dated pattern and disabled `setup.ilm.enabled`, which in turn required setting `setup.template.pattern` (a Filebeat requirement whenever the output index name is overridden).

### 6.6 — Field mapping conflict rejecting every document
**Symptom:** Index existed, Filebeat reported successful connections, but document count stayed at zero — with `mapper_parsing_exception: failed to parse field [host] of type [keyword]` in the logs.
**Root cause:** Filebeat's default event structure nests `host` as an object (`{"name": "..."}`, ECS-style), but the Wazuh index template expects a flat keyword string — a structural mismatch between two conventions that don't normally interact.
**Fix:** Added a `drop_fields` processor to strip Filebeat's auto-injected `host` field before shipping, since the alert payload already carries its own `agent`/`manager` identity fields.

### 6.7 — Terminal paste-duplication (environmental, not architectural)
**Symptom:** Recurring command duplication when pasting multi-line blocks into the SSH session, causing malformed commands and once a corrupted YAML file.
**Fix:** Standardized on writing config files via `nano` with post-edit verification (`cat -n`) rather than piping heredocs into a live shell, and ran multi-step sequences as saved shell scripts instead of pasted command blocks.

---

## 7. Validation

Every claim in this README was verified with a command, not assumed from a service status:

- `curl -k -u admin:admin https://<indexer>:9200/_cluster/health?pretty` → `"status": "green"`
- `curl ".../_cat/indices?v" | grep wazuh` → confirmed `wazuh-alerts-4.x-*` growing in real time after triggering activity (`sudo whoami`)
- `curl ".../wazuh-alerts-4.x-*/_search?q=rule.groups:sysmon"` → 34 hits, including a T1087-mapped Discovery-tactic alert generated directly from Sysmon telemetry
- Wazuh Dashboard **API Connections** screen → `Online`, correct manager version reported
- Wazuh Dashboard health checks (alerts/monitoring/statistics index patterns) → all passing

---

## 8. Screenshots

**Wazuh Dashboard — Overview**
Live view showing the registered Windows agent, 24-hour alert severity breakdown, and the full module set (Configuration Assessment, Malware Detection, File Integrity Monitoring, Threat Hunting, Vulnerability Detection, MITRE ATT&CK) all rendering correctly against the pipeline built above.

![Wazuh Dashboard Overview](images/wazuh-dashboard-overview.png)

**MITRE ATT&CK — windows10-SOC**
Filtered to agent 002, showing six distinct MITRE techniques firing across four tactics (Defense Evasion, Impact, Command and Control, Discovery) — Modify Registry, Stored Data Manipulation, Ingress Tool Transfer, Account Discovery, and File Deletion — broken down by rule severity level. This confirms the pipeline is surfacing genuine technique-level breadth from Sysmon telemetry, not a single isolated detection.

![MITRE ATT&CK View](images/mitre-attack-view.png)

**Live Index Growth — Before/After Trigger**
Direct terminal proof that the pipeline processes new activity in near-real-time rather than just holding static historical data: `wazuh-alerts-4.x-*` document count captured at 151, a `sudo whoami` triggered on the manager, then re-queried 10 seconds later at 154 — three new alerts generated and indexed within the wait window.

![Index Growth Proof](images/index-growth-proof.png)

**Security Events Feed**
Threat Hunting view filtered to `windows10-SOC`, showing a live stream of distinct detections — PowerShell deleting files, PowerShell writing an executable to the Windows root folder, a suspiciously-located `SecEdit.exe` launch, and repeated Discovery-tactic activity — each with its own rule ID and severity level, confirming the pipeline distinguishes between genuinely different behaviors rather than repeating one alert type.

![Security Events Feed](images/security-events-feed.png)

**Fully Expanded Alert — Raw Metadata**
A single alert expanded to its full field set (Table view), showing the complete chain of custody for one event: `agent.id`, `agent.name`, `agent.ip`, `agent.type: filebeat`, `agent.version: 7.10.2`, through to the raw Windows event data (`data.win.system.eventID`, `eventSourceName`, `message`) that triggered the rule. This is the level of detail an analyst would actually pivot on during an investigation, not just a summary count.

![Alert Expanded Metadata](images/alert-expanded-metadata.png)

**Raw Collection vs. Curated Detection**
A `notepad.exe` process launch, captured in full forensic detail by Sysmon and shipped via Winlogbeat straight to Kibana — process GUID, parent process chain, file hashes (MD5/SHA256/IMPHASH), integrity level, command line, all present with zero judgment applied. This exact event **never appears as a Wazuh alert** — Wazuh's Sysmon ruleset only fires on suspicious patterns (unusual parent/child relationships, LOLBins, odd launch locations), and a plain Notepad launch from `System32` doesn't meet that bar.

This is arguably the most important comparison in this project: it's not a limitation, it's the design working correctly. **Kibana retains everything** for forensic reconstruction and threat hunting after the fact; **Wazuh filters aggressively** down to what an analyst actually needs to act on right now. Running both side by side means nothing is silently lost, but nothing is drowned in noise either.

![Kibana Raw Sysmon Event - Process Create](images/kibana-raw-sysmon-1.png)
![Kibana Raw Sysmon Event - Full Metadata](images/kibana-raw-sysmon-2.png)

---

## 9. Skills Demonstrated

- Multi-VM network architecture and troubleshooting (VirtualBox, netplan, MAC/IP conflicts)
- Elastic Stack administration (Elasticsearch, Kibana, Winlogbeat, Filebeat) independent of Wazuh
- Wazuh manager, indexer, and dashboard deployment in a **distributed** (non-all-in-one) configuration
- TLS certificate generation and distribution across a multi-node security stack
- Reading and diagnosing raw `journalctl`/service logs to root-cause failures rather than guessing
- Index template / mapping conflict resolution in an OpenSearch-based system
- Linux system administration: disk management, package/dpkg recovery, kernel cleanup
- MITRE ATT&CK-aware detection validation

---

## 10. Next Steps

- [ ] Add an Active Directory domain controller to unlock lateral-movement and Kerberoasting detections
- [ ] Deploy Atomic Red Team on the Kali VM for repeatable, MITRE-mapped attack simulation
- [ ] Add Zeek alongside Suricata for richer network metadata
- [ ] Tune `local_rules.xml` to reduce low-severity noise and add custom high-fidelity detections
- [ ] Introduce Splunk as a third detection stack for cross-platform comparison
- [ ] Set up Index Lifecycle Management / retention policy before disk pressure becomes a recurring issue

---

## License / Disclaimer

Personal home lab for education and skill-building. Not a production security configuration — default credentials and simplified TLS trust settings were used intentionally to keep the build tractable and should never be replicated outside an isolated lab network.
