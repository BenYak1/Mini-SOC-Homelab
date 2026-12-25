# SOAR‑Lite (`soar.py`)

A **Security Orchestration, Automation & Response (SOAR) micro‑engine** I built for this homelab.
It watches Splunk alert logs, matches each line against YAML‑defined rules, and runs **asynchronous playbooks** that can:

* **Block attackers** with a remote `iptables` rule over SSH
* **Enrich events** via AbuseIPDB & VirusTotal
* **Send enriched incidents back to Splunk (HEC)**, including the block / analysis result
* **Alert on Telegram in real time**

---

## How the pipeline works 🚦

```
[SPLUNK alert log] → tail() → process_line() → asyncio.Queue
                ↓                             ↑
        Regex rule hit            worker() pulls (event, playbook)
                                        ↓
                         Playbook (iptables / malware / alert)
                                        ↓
     Telegram  ←  AbuseIPDB / VirusTotal  →  Splunk HEC enrichment
```

| Stage           | Purpose                                                    | Key code                     |
| --------------- | ---------------------------------------------------------- | ---------------------------- |
| **File tail**   | Follow one or more Splunk‑generated log files in real time | `tail()`                     |
| **Rule engine** | Apply `rules.yml` regexes, build an `event` dict           | `process_line()`             |
| **Async queue** | Decouple I/O‑heavy playbooks from log ingestion            | `asyncio.Queue` + `worker()` |
| **Playbooks**   | `pb_iptables`, `pb_malware_analysis`, `pb_alert`           | see *Playbooks* section      |
| **Cooldown**    | Suppress duplicate actions (default 1 h)                   | `_allow_event()`             |
| **Splunk HEC**  | Push enriched events back for dashboards                   | `send_to_splunk_hec()`       |

All network calls (AbuseIPDB, VirusTotal, Telegram, HEC) and the SSH block use `aiohttp` / `asyncio` subprocesses, so a slow playbook (for example the VirusTotal wait) never stops the engine from reading new log lines.

---

## Configuration essentials

The config files live in the repository root:

* **`config.yml`** – log files to tail (`tail_paths`).
* **`rules.yml`** – detection rules: regex pattern, severity, MITRE ATT&CK technique IDs (`mitre`) and playbook name.
* **`targets.yml`** – hostname → SSH user and private key for remote firewall actions.
* **`.env`** – API keys & tokens, created from `.env.example`, *never* committed to git.

### Required environment variables

| Var                | Purpose                                       |
| ------------------ | --------------------------------------------- |
| `TELEGRAM_TOKEN`   | Bot API token                                 |
| `TELEGRAM_CHAT_ID` | Chat / group ID for alerts                    |
| `ABUSEIPDB_KEY`    | IP reputation look‑ups                        |
| `VT_API_KEY`       | Malware analysis                              |
| `SPLUNK_HEC_URL`   | e.g. `http://<splunk-vm-ip>:8088/services/collector` |
| `SPLUNK_HEC_TOKEN` | HEC auth token                                |

---

## Quick‑start ▶️

Run from the repository root, so the YAML files and `.env` are found:

```bash
# 1. deps
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt      # aiohttp, PyYAML, python-dotenv

# 2. secrets and config
cp .env.example .env                 # then fill in your keys
# edit config.yml, rules.yml, targets.yml for your lab

# 3. run in verbose mode
python3 SOAR/soar.py -d
```

`Ctrl‑C` shuts down all tasks cleanly. `--oneshot` replays the log file from the start once and exits, which is handy for testing rules.

---

## Playbooks 🛠️

### `iptables_block`

1. Check the IP is a valid address and the target is listed in `targets.yml`.
2. SSH to the target and insert a `DROP` rule: `sudo iptables -I INPUT -s <IP> -j DROP`.
3. Query AbuseIPDB → attach score.
4. Telegram alert + Splunk HEC event with the block result (`blocked`, `block failed`, `ssh timeout` …).

### `malware_fetch&analyze`

1. Download the URL captured by the honeypot (in memory, capped at 32 MB).
2. Upload the file to VirusTotal and check for the report without blocking the engine.
3. Telegram alert with the detection count and report link.
4. Splunk HEC event with the VirusTotal result.

### `alert`

Honeypot login: AbuseIPDB lookup + Telegram alert, no active blocking (logged to Splunk as `alert_only`).

---

## Splunk HEC enrichment 📈

`send_to_splunk_hec()` wraps every playbook result as

```json
{ "event": { "rule": "…", "ip": "…", "raw": "…", "severity": "high", "mitre": ["T1595.003"], "block_result": "…", "abuseipdb_score": 0, "vt_result": { }, "soar_action": "…" }, "sourcetype": "soar" }
```

and `POST`s it with the HEC token. The token's default index is `soar_actions`, so every action and its outcome can be searched and charted in Splunk.

---

## Security & op‑sec notes 🛡️

* **SSH keys**: dedicate a user with sudo limited to `iptables`. Host keys are trusted on first use (`StrictHostKeyChecking=accept-new`) and a changed key is refused.
* **Input checks**: the attacker IP is validated before it reaches the remote command, and attacker‑controlled text is HTML‑escaped before it goes to Telegram.
* **VirusTotal quota**: the free API allows 4 requests per minute, so bursts of uploads will be slow.
* **Cooldown**: tune via `COOLDOWN_SEC`.
