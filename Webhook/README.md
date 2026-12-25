# Splunk Alert Webhook (`webhook.py`)

A tiny webhook that forwards Splunk alerts from the Splunk container to the splunk-vm host, so the SOAR engine can act on them.

* Written with Python's standard library `http.server` (no Flask, no extra dependencies).
* Runs directly on splunk-vm (not inside the Docker container) and listens on port **8080**.
* Each Splunk alert action sends an HTTP POST to `http://172.17.0.1:8080`, which reaches the host through Docker's default bridge gateway.
* The handler takes `result.msg` from the alert JSON and appends it as one line to `/var/log/splunk_forwarded.log`.
* rsyslog on splunk-vm (`rsyslog_configs/Splunk Server/splunk-forwarded.conf`) forwards each new line to the mini-soar VM.

## Network exposure

By default the webhook binds only to the Docker bridge address `172.17.0.1`, so the Splunk container can reach it but other machines on the LAN cannot. If your bridge uses a different address, set it before starting:

```bash
WEBHOOK_BIND=172.17.0.1 WEBHOOK_PORT=8080 sudo -E python3 webhook.py
```

Docker must be running first, because the `docker0` bridge address only exists while Docker is up.

## Run

```bash
sudo python3 webhook.py      # needs write access to /var/log/splunk_forwarded.log
```

Bad requests (non-JSON body, missing `result.msg`, oversized body) get a `400` and are not written to the log.
