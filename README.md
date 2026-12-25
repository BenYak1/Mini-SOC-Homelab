# Mini‑SOC Homelab — Splunk SIEM + Python Mini‑SOAR

A compact, five‑VM security operations lab that **detects**, **responds**, and **enriches** common attacks in under a minute.

* **Stack** : Splunk (Docker), custom async Python SOAR engine, Cowrie honeypot, rsyslog log shipping, AbuseIPDB, VirusTotal, Telegram Bot
* **Scenarios covered** : web recon / directory brute‑force (**Gobuster**, ffuf, dirb…) detected by behaviour, not user agent, SSH **honeypot** login, **honeypot malware fetch & analysis** (curl/wget issued *inside* Cowrie — analysis‑only, no mitigation)
* **Automated actions** : iptables blocking (web recon), reputation look‑ups, malware detonation, Telegram alerts, round‑trip enrichment back to Splunk via HEC

## MITRE ATT&CK Coverage

| Scenario | Technique(s) | Detection | Automated response |
| -------- | ------------ | --------- | ------------------ |
| Web directory brute‑force (Gobuster, ffuf, dirb…) | [T1595.003 Active Scanning: Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/) | 404 burst across many paths from one IP (2.1) | `iptables_block`: block on target + AbuseIPDB + Telegram + HEC |
| SSH login to the Cowrie honeypot | [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/), [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) | Successful Cowrie login (2.2) | `alert`: AbuseIPDB + Telegram + HEC |
| Malware download inside the honeypot (curl/wget) | [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/), [T1059.004 Command and Scripting Interpreter: Unix Shell](https://attack.mitre.org/techniques/T1059/004/) | `CMD: curl` / `CMD: wget` in Cowrie (2.3) | `malware_fetch&analyze`: fetch + VirusTotal + Telegram + HEC |

Each rule in `rules.yml` carries its technique IDs, and the SOAR adds them to the Telegram alert and to the event sent to Splunk, so `soar_actions` can be searched by technique.

---


**Watch a demonstration of the homelab in action:**

https://github.com/user-attachments/assets/bb170fef-43ab-46bb-a364-ffbea6cf15aa




## Lab Topology

| VM             | IP               | Role                             | RAM  | Notes                               |
| -------------- | ---------------- | -------------------------------- | ---- | ----------------------------------- |
| **targetvm**   | `192.168.56.110` | Apache 2 server (attack surface) | 2 GB | Access log → rsyslog sender         |
| **honeypot**   | `192.168.56.109` | Cowrie SSH honeypot              | 2 GB | Cowrie log → rsyslog sender         |
| **attackervm** | `192.168.56.101` | Kali (attack generator)          | 2 GB | Launches Gobuster / SSH / wget      |
| **splunk‑vm**  | `192.168.56.105` | Splunk in Docker (SIEM)          | 4 GB | Receives UDP 514, runs alerts       |
| **mini‑soar**  | `192.168.56.108` | Python SOAR engine               | 2 GB | Tails forwarded log, runs playbooks |

---

## Repository Layout

```text
Mini-SOC-Homelab/
├─ SOAR/
│  ├─ soar.py                # async SOAR engine
│  └─ README.md
├─ Webhook/
│  ├─ webhook.py             # Splunk alert → log file forwarder
│  └─ README.md
├─ rsyslog_configs/
│  ├─ TargetVM/forward_to_splunk.conf
│  ├─ Honeypot/forward_to_splunk.conf
│  ├─ Splunk Server/{udp-listener,honeypot,targetvm,splunk-forwarded}.conf
│  └─ Mini-SOAR/{udp-listener,splunk-forwarded}.conf
├─ img/                      # diagram & demo video
├─ docker-compose.yml        # Splunk container (password from .env)
├─ config.yml                # SOAR: files to tail
├─ rules.yml                 # SOAR: detection regexes → playbooks
├─ targets.yml               # SOAR: SSH targets for iptables blocks
├─ requirements.txt
├─ .env.example              # copy to .env and fill in secrets
└─ README.md
```

---

## Setup & Secrets

No passwords or API keys are stored in this repo. Copy the template and fill in your own values on each VM:

```bash
cp .env.example .env
# splunk-vm:  SPLUNK_PASSWORD
# mini-soar:  ABUSEIPDB_KEY, TELEGRAM_TOKEN, TELEGRAM_CHAT_ID, VT_API_KEY, SPLUNK_HEC_URL, SPLUNK_HEC_TOKEN
```

* **splunk-vm**: `docker compose up -d` (refuses to start until `SPLUNK_PASSWORD` is set), then `sudo python3 Webhook/webhook.py`.
* **mini-soar**: `pip install -r requirements.txt`, then `python3 SOAR/soar.py -d` from the repo root.

`.env` is git-ignored.

---

# End-to-End Data-Flow Diagram

![`Diagram`](img/diagram.jpg)

## 1 – Log & Alert Pipeline

1. **rsyslog** (on targetvm & honeypot) tails local logs → **UDP 514** to splunk‑vm.
2. splunk‑vm writes each source to its own file (`/var/log/targetvm.log`, `/var/log/honeypot.log`).
3. Those logs are mounted into the Splunk container, and indexed into `soar`.
4. Saved Search fires every minute, posts JSON to `http://172.17.0.1:8080` (small Python `http.server` webhook, no Flask).
5. Webhook appends message to `/var/log/splunk_forwarded.log` → rsyslog forwards it over UDP 514 to mini‑soar.
6. **mini‑soar** tails that file, matches YAML regex, triggers playbook based on match.
7. Playbook acts (iptables / VT / AbuseIPDB), sends Telegram, **posts enriched event with the result** (blocked / VT score / reputation) to Splunk **HEC** → index `soar_actions`.

**Design choice:** each hop uses a different transport and format on purpose (Splunk SPL → HTTP/JSON webhook → flat file → syslog over UDP → tailed file → regex parsing → REST APIs → HEC/JSON), to show moving, reshaping and parsing the same data across many formats. In production the Splunk alert would post straight to the SOAR.

---

## 2 – Detection Rules (Splunk Alerts)

### 2.1 Web Recon / Directory Brute‑Force (behavioural)

*ATT&CK*: [T1595.003 Active Scanning: Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/)

Matches what a scanner **does**, not what it calls itself. Changing the user agent (`gobuster -a`, ffuf, dirb, feroxbuster, a custom script) doesn't get around it, because every directory brute‑force produces a burst of 404s on many different paths from one IP.

```spl
index=soar sourcetype=targetvm_apache2 earliest=-5m@m latest=@m
| rex field=_raw "^(?<src_host>\S+)\s+(?<src_ip>\d{1,3}(?:\.\d{1,3}){3})\s"
| rex field=_raw "\"(?<method>[A-Z]+)\s(?<uri>\S+)[^\"]*\"\s(?<status>\d{3})\s"
| where isnotnull(src_ip) AND isnotnull(status)
| bin _time span=1m
| stats count AS requests, count(eval(status="404")) AS not_found, dc(uri) AS distinct_paths BY _time, src_host, src_ip
| where not_found >= 20 AND distinct_paths >= 20
| eval msg = src_host . " " . src_ip . " - - [" . strftime(_time,"%d/%b/%Y:%H:%M:%S %z") . "] scanned the server (directory brute-force: " . not_found . " 404s, " . distinct_paths . " paths in 1m)"
| table msg
```

*Schedule*: 1 min cron, look‑back 5 min, trigger **for each result**, **HTTP POST** alert action.
*Thresholds*: 20+ 404s **and** 20+ distinct paths from one IP inside one minute. A normal visitor or a broken link never gets close, while Gobuster on default settings sends hundreds per minute. Tune both numbers to your traffic.

### 2.2 Honeypot Login

*ATT&CK*: [T1110.001 Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/), [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/)

```spl
index=soar sourcetype="cowrie_log" host=honeypot "login attempt" "succeeded"
| rex field=_raw "HoneyPotSSHTransport,\d+,(?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| eval _time = _indextime
| eval msg = host . " " . src_ip . " - - [" . strftime(_time,"%d/%b/%Y:%H:%M:%S %z") . "] connected to the honeypot"
| table msg
```

*Schedule*: 1 min, look‑back 2 min.

### 2.3 Malware Fetch & Analyze (Cowrie)

*ATT&CK*: [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/), [T1059.004 Command and Scripting Interpreter: Unix Shell](https://attack.mitre.org/techniques/T1059/004/)

```spl
index=soar sourcetype="cowrie_log" host=honeypot ("CMD: curl" OR "CMD: wget")
| rex field=_raw "HoneyPotSSHTransport,\d+,(?<src_ip>\d{1,3}(?:\.\d{1,3}){3})"
| rex field=_raw "(CMD: (curl|wget) (?<url>https?:\/\/\S+))"
| eval _time = _indextime
| eval msg = host . " " . src_ip . " - - [" . strftime(_time,"%d/%b/%Y:%H:%M:%S %z") . "] downloaded a suspicious file to the honeypot from " . url
| table msg
```

*Schedule*: 1 min, look‑back 5 min.

![soarindex](img/soar_index.png)

---

## 3 – SOAR Configuration

### config.yml

```yaml
# config.yml
tail_paths:
  - "/var/log/splunk_forwarded.log"
```

### rules.yml

```yaml
# rules.yml
- id: web_recon_scan
  match: '^\s*(?P<tgt>[a-zA-Z0-9_-]+)\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+-\s+-\s+\[[^\]]+\]\s+scanned the server\b'
  severity: high
  mitre: [T1595.003]
  playbook: iptables_block

- id: honeypot_login
  match: '^\s*\w+\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3}) - - \[.*\] connected to the honeypot'
  severity: medium
  mitre: [T1110.001, T1078]
  playbook: alert

- id: honeypot_malware_fetch&analyze
  match: '^\s*(?P<tgt>[a-zA-Z0-9_-]+)\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+-\s+-\s+\[[^\]]+\]\s+downloaded a suspicious file to the honeypot from (?P<url>https?:\/\/[^\s]+)'
  severity: medium
  mitre: [T1105, T1059.004]
  playbook: malware_fetch&analyze
```

### targets.yml

```yaml
targets:
  targetvm:
    host: 192.168.56.110
    user: soarbot
    key_path: /home/user/.ssh/soar_pubkey

  honeypot:
    host: 192.168.56.109
    user: vboxuser
    key_path: /home/user/.ssh/soar
```

---

## 4 – Playbooks

| **Playbook**                | **Trigger**                                   | **Key Actions**                                                                                                                                                                                                                 | **Telegram Alert**                                                                                    |
| --------------------------- | --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| **`iptables_block`**        | Web recon / dir brute‑force (404 burst)       | - SSH into target with passwordless key<br>- Run: `iptables -I INPUT -s <IP> -j DROP`<br>- Query [AbuseIPDB](https://www.abuseipdb.com/) for threat enrichment<br>- Send enriched event + block result to Splunk via HEC        | ![iptables\_block](img/iptables_block.png)   |
| **`alert`**                 | Successful login to Cowrie SSH honeypot       | - Parse source IP from login event<br>- Query AbuseIPDB for threat score<br>- Send alert to Telegram with origin IP and score context<br>- Send enriched event to Splunk via HEC                                                   | ![alert\_enrichment](img/alert_enrichment.png) |
| **`malware_fetch&analyze`** | File download attempt via curl/wget in Cowrie | - Extract URL from log line<br>- Download file directly from SOAR VM<br>- Submit to [VirusTotal](https://virustotal.com/) for analysis<br>- Send detection score, link, and verdict to Telegram<br>- Send full report to Splunk | ![malware\_fetch](img/malware_fetch.png)    |



## VIRUSTOTAL report output:

![Screenshot_20250615_230717](img/screenshot_20250615_230717.png)


## Enriched event goes back to splunk, to index soar_actions:

![Screenshot_20250615_230241](img/screenshot_20250615_230241.png)

---

## 5 – rsyslog Highlights

```conf
# rsyslog_configs/TargetVM/forward_to_splunk.conf
$ModLoad imfile
$InputFileName /var/log/apache2/access.log
$InputFileTag targetvm:
$InputFileStateFile stat-targetvm
$InputFileSeverity info
$InputFileFacility local6
$InputRunFileMonitor
local6.* @192.168.56.105:514
```

```conf
# rsyslog_configs/Splunk Server/udp-listener.conf
module(load="imudp")
input(type="imudp" port="514")
```

*(See repo for all configs.)*

---

Author: Ben Yakoubov
