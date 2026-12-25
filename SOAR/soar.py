#!/usr/bin/env python3
"""
SOAR-Lite: tails Splunk alert lines, matches them against rules.yml
and runs async playbooks (iptables block, VirusTotal analysis, alert).

Author: Ben Yakoubov
"""

import argparse
import asyncio
import html
import ipaddress
import logging
import os
import re
import signal
import sys
import time
from collections import defaultdict
from pathlib import Path

import aiohttp
import yaml
from dotenv import load_dotenv, find_dotenv

COOLDOWN_SEC = 3600                      # 1-hour window per event key
VT_WAIT_SEC = 30                         # wait between VirusTotal report checks
VT_MAX_CHECKS = 2                        # how many times to check for the report
MAX_SAMPLE_BYTES = 32 * 1024 * 1024      # VirusTotal public API upload limit (32 MB)
SSH_TIMEOUT_SEC = 10
HTTP_TIMEOUT = aiohttp.ClientTimeout(total=30)

_last_action: dict[str, float] = defaultdict(float)

# env var keys we must have
REQ_ENV = ("TELEGRAM_TOKEN", "TELEGRAM_CHAT_ID", "ABUSEIPDB_KEY",
           "VT_API_KEY", "SPLUNK_HEC_URL", "SPLUNK_HEC_TOKEN")

# startup helpers

def check_env() -> dict:                                       # verify env vars
    load_dotenv(find_dotenv(usecwd=True) or ".env")            # load .env if present
    missing = [v for v in REQ_ENV if not os.getenv(v)]         # collect missing keys
    if missing:                                                # bail if anything absent
        sys.stderr.write(f"[startup] Missing env vars: {', '.join(missing)}\n")
        sys.exit(1)
    return {v: os.getenv(v) for v in REQ_ENV}                  # return dict of values


def cli(argv=None):                                            # parse CLI flags
    p = argparse.ArgumentParser(prog="soar-lite")
    p.add_argument("-c", "--config", default="config.yml")     # config path
    p.add_argument("-r", "--rules", default="rules.yml")       # rules path
    p.add_argument("-t", "--targets", default="targets.yml")   # targets path
    p.add_argument("-d", "--debug", action="store_true")       # verbose logging
    p.add_argument("--oneshot", action="store_true",           # replay the file once, then exit
                   help="read the log file(s) from the start, run playbooks, then exit")
    return p.parse_args(argv)

# logging

class ColorFormatter(logging.Formatter):                       # colourise levels
    LEVEL = {
        'DEBUG':    '\x1b[36m',
        'INFO':     '\x1b[32m',
        'WARNING':  '\x1b[33m',
        'ERROR':    '\x1b[31m',
        'CRITICAL': '\x1b[35m',
    }
    RESET = '\x1b[0m'

    def format(self, record):                                  # inject colour+brackets
        colour = self.LEVEL.get(record.levelname, '')
        record.levelname = f"{colour}[{record.levelname}]{self.RESET}"
        return super().format(record)


def setup_log(debug=False):                                    # root logger config
    level = logging.DEBUG if debug else logging.INFO
    handler = logging.StreamHandler()                          # stdout handler
    handler.setFormatter(ColorFormatter('%(levelname)s %(asctime)s %(name)s: %(message)s',
                                        '%Y-%m-%d %H:%M:%S'))
    logging.root.handlers = [handler]                          # replace default handler
    logging.root.setLevel(level)
    logging.getLogger('asyncio').setLevel(logging.WARNING)     # quiet asyncio

# yaml load

def load_yaml(cfg_path: str, rules_path: str, trgs_path: str):
    def read(p):                                               # parse a single file
        if not Path(p).exists():                               # missing file -> exit
            sys.exit(f"[startup] File not found: {p}")
        with open(p, encoding='utf-8') as f:
            return yaml.safe_load(f) or {}                     # empty file -> {}
    cfg, rules, trgs = read(cfg_path), read(rules_path), read(trgs_path)
    if not isinstance(rules, list):                            # rules must be a list
        sys.exit("[startup] rules.yml must be a YAML list")
    return cfg, rules, trgs

# file tail

async def tail(path: str, rules, q: asyncio.Queue, oneshot=False):
    log = logging.getLogger(f"tail:{path}")
    try:
        with open(path, encoding='utf-8', errors='replace') as f:
            if not oneshot:
                f.seek(0, os.SEEK_END)                         # live mode: only new lines
            while True:
                line = f.readline()
                if not line:                                   # nothing new
                    if oneshot:
                        break
                    await asyncio.sleep(0.5)                   # non-blocking wait
                    continue
                await process_line(rules, q, line.strip(), path)
    except FileNotFoundError:
        log.error("file not found")


async def process_line(rules, q, line: str, src: str):         # handle a single line
    if not line:
        return
    logging.info(f"New log line from {src}: {line}")
    tgt_id_match = re.match(r'^([a-zA-Z0-9_-]+)\s+[0-9.]+\s+-\s+-', line)   # first word before "IP - -"
    tgt_id = tgt_id_match.group(1) if tgt_id_match else None

    for rule in rules:
        m = re.search(rule['match'], line)
        if m:
            ev = m.groupdict()                                 # all named regex fields
            logging.info(f"Captured groups: {ev}")
            await q.put(({'rule': rule['id'],
                          'ip': ev.get('ip'),
                          'tgt_id': ev.get('tgt', tgt_id),
                          'raw': line,
                          'url': ev.get('url'),
                          'severity': rule.get('severity'),
                          'mitre': list(rule.get('mitre') or [])},
                         rule.get('playbook', 'alert')))
            logging.debug(f"rule hit {rule['id']}")

# shared helpers

def valid_ip(ip) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except (ValueError, TypeError):
        return False


async def abuseipdb_score(ip: str, sess: aiohttp.ClientSession, env: dict):
    """Return the AbuseIPDB confidence score for ip, or None if the lookup failed."""
    try:
        async with sess.get('https://api.abuseipdb.com/api/v2/check',
                            params={'ipAddress': ip, 'maxAgeInDays': 90},
                            headers={'Key': env['ABUSEIPDB_KEY'], 'Accept': 'application/json'},
                            timeout=HTTP_TIMEOUT) as r:
            data = await r.json()
        return data['data']['abuseConfidenceScore']
    except Exception as e:
        logging.warning(f"AbuseIPDB lookup failed for {ip}: {e}")
        return None


def mitre_line(ev: dict) -> str:
    """Telegram line with the rule's MITRE ATT&CK technique IDs (empty if none)."""
    ids = ev.get('mitre') or []
    return f"\nATT&amp;CK: <code>{html.escape(', '.join(ids))}</code>" if ids else ""


async def send_telegram(text: str, sess: aiohttp.ClientSession, env: dict):
    try:
        async with sess.post(f"https://api.telegram.org/bot{env['TELEGRAM_TOKEN']}/sendMessage",
                             data={'chat_id': env['TELEGRAM_CHAT_ID'], 'text': text,
                                   'parse_mode': 'HTML'},
                             timeout=HTTP_TIMEOUT) as r:
            if r.status != 200:
                logging.warning(f"Telegram send failed: {r.status} - {await r.text()}")
    except Exception as e:
        logging.warning(f"Telegram send failed: {e}")

# playbooks

async def pb_iptables(ev, sess, env, trgs):                    # web recon response flow
    ip = ev['ip']
    tgt_id = ev.get('tgt_id')
    targets = trgs.get('targets', {}) or {}

    if not valid_ip(ip):                                       # never pass a non-IP to a remote shell
        logging.warning(f"Refusing to block invalid IP value: {ip!r}")
        ev['block_result'] = 'invalid ip'
        return
    if not tgt_id or tgt_id not in targets:                    # check for known target
        logging.warning(f"No credentials found for target '{tgt_id}'")
        ev['block_result'] = 'unknown target'
        return
    creds = targets[tgt_id]                                    # {host,user,key_path}

    # block the IP on the target over SSH (non-blocking for the event loop)
    ssh_cmd = [
        'ssh', '-o', 'StrictHostKeyChecking=accept-new',       # trust on first use, reject changed keys
        '-o', 'BatchMode=yes',                                 # never prompt
        '-i', creds['key_path'],                               # private-key path
        f"{creds['user']}@{creds['host']}",                    # user@target
        f"sudo iptables -I INPUT -s {ip} -j DROP"]             # add DROP rule

    if not os.path.exists(creds['key_path']):                  # check key file exists
        logging.warning(f"SSH key not found: {creds['key_path']}")
        note = 'key missing'
    else:
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *ssh_cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=SSH_TIMEOUT_SEC)
            if proc.returncode == 0:
                logging.info(f"iptables rule added on {creds['host']}, {ip} blocked")
                note = 'blocked'
            else:
                err = stderr.decode(errors='replace').strip()
                if "Could not fetch rule set generation id" in err and "Permission denied" in err:
                    logging.warning('You must run as root in order for iptables rules to be changed!')
                else:
                    logging.warning(err or 'iptables command failed')
                note = 'block failed'
        except asyncio.TimeoutError:
            if proc and proc.returncode is None:
                proc.kill()
            logging.warning("SSH command timed out")
            note = 'ssh timeout'
        except Exception as e:
            logging.warning(f"SSH command failed: {e}")
            note = 'ssh error'

    ev['block_result'] = note                                  # carried to Splunk HEC

    logging.info(f"Starting AbuseIPDB search for {ip}")
    score = await abuseipdb_score(ip, sess, env)
    ev['abuseipdb_score'] = score
    logging.info("AbuseIPDB search finished")

    score_txt = score if score is not None else 'n/a'
    text = (
        f"🚨 <b>{html.escape(ev['rule'])}</b>\n"
        f"IP: <code>{html.escape(ip)}</code>\n"
        f"AbuseIPDB rep score={score_txt} | {note}"
        f"{mitre_line(ev)}"
    )
    await send_telegram(text, sess, env)
    logging.info(f"Sent Telegram alert for rule {ev['rule']} and IP {ip}")

# malware analysis playbook, used when someone curls/wgets a file while inside the honeypot.
# fetches the file the attacker tried to download, sends it to VirusTotal,
# then reports the verdict to Telegram (and Splunk via the worker).

async def download_sample(url: str, sess: aiohttp.ClientSession):
    """Download url into memory, refusing anything over MAX_SAMPLE_BYTES."""
    async with sess.get(url, timeout=aiohttp.ClientTimeout(total=60)) as r:
        r.raise_for_status()
        buf = bytearray()
        async for chunk in r.content.iter_chunked(64 * 1024):
            buf.extend(chunk)
            if len(buf) > MAX_SAMPLE_BYTES:
                raise ValueError(f"sample larger than {MAX_SAMPLE_BYTES} bytes")
        return bytes(buf)


async def pb_malware_analysis(ev, sess, env):                  # Malware analysis flow
    ip = ev.get("ip")
    url = ev.get("url")

    if not url:
        logging.warning("No URL found in malware log line.")
        ev['vt_result'] = {'error': 'no url', 'url': None}
        return

    try:
        sample = await download_sample(url, sess)
    except Exception as e:
        logging.warning(f"Failed to fetch malware from {url}: {e}")
        ev['vt_result'] = {'error': 'download failed', 'url': url}
        return

    vt_key = env["VT_API_KEY"]
    form = aiohttp.FormData()
    form.add_field("file", sample, filename="sample.bin",
                   content_type="application/octet-stream")
    try:
        async with sess.post("https://www.virustotal.com/vtapi/v2/file/scan",
                             data=form, params={"apikey": vt_key},
                             timeout=aiohttp.ClientTimeout(total=120)) as res:
            scan = await res.json(content_type=None)
            logging.debug(f"VT scan POST response: {res.status} - {scan}")
        scan_id = scan.get("scan_id")
    except Exception as e:
        logging.warning(f"VirusTotal upload failed: {e}")
        ev['vt_result'] = {'error': 'vt upload failed', 'url': url}
        return

    data = {}
    for attempt in range(1, VT_MAX_CHECKS + 1):                # poll without blocking the event loop
        await asyncio.sleep(VT_WAIT_SEC)
        try:
            async with sess.get("https://www.virustotal.com/vtapi/v2/file/report",
                                params={"apikey": vt_key, "resource": scan_id},
                                timeout=HTTP_TIMEOUT) as rpt:
                data = await rpt.json(content_type=None) or {}
        except Exception as e:
            logging.warning(f"VirusTotal report check {attempt} failed: {e}")
            data = {}
        if data.get("positives") is not None:
            break
        logging.debug(f"VT report not ready (check {attempt}/{VT_MAX_CHECKS})")

    detections = data.get("positives")
    total = data.get("total")
    permalink = data.get("permalink", "N/A")
    det_txt = f"{detections}/{total}" if detections is not None else "report not ready yet"

    text = (
        f"🦠 <b>Malware Download Detected on Honeypot</b>\n"
        f"🧑‍💻: <code>{html.escape(str(ip))}</code>\n"
        f"🔗 File URL: <code>{html.escape(url)}</code>\n"
        f"🧪 VT: <b>{html.escape(det_txt)}</b> engines flagged it\n"
        f"<a href=\"{html.escape(permalink, quote=True)}\">📄 View Full Report</a>"
        f"{mitre_line(ev)}"
    )
    await send_telegram(text, sess, env)

    ev["vt_result"] = {                                        # passed to Splunk HEC by the worker
        "detections": detections,
        "total": total,
        "report": permalink,
        "url": url,
    }
    logging.info(f"VT result for {url}: {det_txt} ({permalink})")
    logging.info(f"Malware playbook complete for IP {ip}")


# AbuseIPDB enrichment + alert, used for honeypot logins
async def pb_alert(ev, sess, env):
    ip = ev.get("ip")
    if not ip:
        logging.warning("No IP found in event")
        return

    logging.info(f"Running AbuseIPDB enrichment for IP {ip}")
    score = await abuseipdb_score(ip, sess, env)
    ev['abuseipdb_score'] = score
    logging.info(f"AbuseIPDB enrichment complete, score={score}")

    score_txt = score if score is not None else 'n/a'
    text = (
        f"🚨 <b>{html.escape(ev['rule'])}</b>\n"
        f"IP: <code>{html.escape(ip)}</code>\n"
        f"AbuseIPDB rep score={score_txt}"
        f"{mitre_line(ev)}"
    )
    await send_telegram(text, sess, env)
    logging.info(f"Sent alert for rule {ev['rule']} and IP {ip}")


def _allow_event(ev: dict) -> bool:
    """
    Return True if this event should trigger a playbook.
    Malware downloads: cooldown per (rule, ip, url).
    Honeypot logins:   cooldown per (rule, ip).
    Recon scans:       cooldown per (rule, ip, target).
    """
    rule = ev.get("rule")
    ip = ev.get("ip")
    tgt = ev.get("tgt_id")
    url = ev.get("url")

    if rule == "honeypot_malware_fetch&analyze":
        key = f"{rule}|{ip}|{url}"
    elif rule == "honeypot_login":
        key = f"{rule}|{ip}"
    else:
        key = f"{rule}|{ip}|{tgt}"

    now = time.time()
    if now - _last_action[key] < COOLDOWN_SEC:
        logging.debug(f"Cooldown hit, skipping duplicate action for {key}")
        return False
    _last_action[key] = now
    return True

# worker - task processor

async def worker(q: asyncio.Queue, env, sess, trgs):
    while True:
        ev, playbook = await q.get()
        try:
            if not _allow_event(ev):                           # cooldown filter
                continue
            logging.info(f"Playbook trigger -> {playbook}")
            if playbook == 'iptables_block' and ev.get('ip'):
                ev['playbook'] = 'iptables_block'
                await pb_iptables(ev, sess, env, trgs)
            elif playbook == 'malware_fetch&analyze' and ev.get('ip'):
                ev['playbook'] = 'malware_fetch&analyze'
                await pb_malware_analysis(ev, sess, env)
            else:
                ev['playbook'] = 'alert_only'
                await pb_alert(ev, sess, env)
            await send_to_splunk_hec(ev, env, sess)
        except Exception:
            logging.exception("Playbook execution failed")
        finally:
            q.task_done()

# send the enriched event to Splunk via HEC

def build_soar_action(ev: dict) -> str:
    """Human-readable summary of what the playbook did, from the fields it set on ev."""
    playbook = ev.get("playbook", "alert_only")
    summary = []

    if ev.get("abuseipdb_score") is not None:
        summary.append(f"AbuseIPDB score {ev['abuseipdb_score']}")

    if playbook == "iptables_block":
        summary.append({
            "blocked": "IP blocked on target",
            "block failed": "IP block failed",
            "ssh timeout": "SSH timeout",
            "ssh error": "SSH error",
            "key missing": "SSH key missing",
            "unknown target": "no credentials for target",
            "invalid ip": "invalid IP, not blocked",
        }.get(ev.get("block_result"), f"block result: {ev.get('block_result')}"))

    elif playbook == "malware_fetch&analyze":
        vt = ev.get("vt_result") or {}
        if vt.get("error"):
            summary.append(vt["error"])
        elif vt.get("detections") is not None:
            summary.append(f"VT {vt['detections']}/{vt.get('total', '?')}")
            summary.append("malware analyzed")
        else:
            summary.append("VT report not ready")

    elif ev.get("rule") == "honeypot_login":
        summary.append("AbuseIPDB lookup only")
    else:
        summary.append("Generic alert")

    return f"{playbook} → " + " | ".join(summary)


async def send_to_splunk_hec(ev: dict, env: dict, sess: aiohttp.ClientSession):
    """Send the enriched SOAR event to Splunk HEC (index set on the HEC token, e.g. soar_actions)."""
    ev["soar_action"] = build_soar_action(ev)

    payload = {
        "event": ev,                                           # rule, ip, raw, results...
        "sourcetype": "soar",
        "time": time.time(),
    }
    headers = {
        "Authorization": f"Splunk {env['SPLUNK_HEC_TOKEN']}",
        "Content-Type": "application/json",
    }
    try:
        async with sess.post(env["SPLUNK_HEC_URL"], headers=headers, json=payload,
                             timeout=HTTP_TIMEOUT) as res:
            if res.status != 200:
                logging.warning(f"Splunk HEC failed: {res.status} - {await res.text()}")
            else:
                logging.info(f"Event sent to Splunk HEC for rule {ev.get('rule')}: {ev['soar_action']}")
    except Exception as e:
        logging.error(f"Splunk HEC request failed: {e}")

# entrypoint

async def main():
    args = cli()
    env = check_env()
    setup_log(args.debug)
    cfg, rules, trgs = load_yaml(args.config, args.rules, args.targets)

    q = asyncio.Queue()
    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):                # Ctrl-C / systemd stop
        loop.add_signal_handler(sig, stop.set)

    async with aiohttp.ClientSession() as sess:
        tails = [asyncio.create_task(tail(p, rules, q, oneshot=args.oneshot))
                 for p in cfg.get('tail_paths', [])]
        work = asyncio.create_task(worker(q, env, sess, trgs))

        if args.oneshot:                                       # read to EOF, finish queued work, exit
            await asyncio.gather(*tails)
            await q.join()
        else:
            await stop.wait()

        logging.info("shutdown…")
        for t in (*tails, work):
            t.cancel()
        await asyncio.gather(*tails, work, return_exceptions=True)


if __name__ == '__main__':
    asyncio.run(main())
