"""
Tiny Splunk alert webhook (Python standard library only, no Flask).

Splunk (in Docker) POSTs each alert to http://172.17.0.1:8080. The handler
takes result.msg from the JSON body and appends it to
/var/log/splunk_forwarded.log, which rsyslog forwards to the mini-soar VM.

By default it listens only on the Docker bridge address (172.17.0.1), so it is
reachable from the Splunk container but not from the rest of the LAN.
Override with WEBHOOK_BIND / WEBHOOK_PORT if your bridge uses another address.
"""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import logging
import os
from pathlib import Path

LOG_PATH = Path("/var/log/splunk_forwarded.log")
LISTEN_HOST = os.getenv("WEBHOOK_BIND", "172.17.0.1")   # docker0 bridge address
LISTEN_PORT = int(os.getenv("WEBHOOK_PORT", "8080"))
MAX_BODY_BYTES = 1024 * 1024                            # Splunk alert payloads are small


class SplunkWebhookHandler(BaseHTTPRequestHandler):
    # suppress default access log lines; comment out to re-enable
    def log_message(self, *_):
        pass

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_BODY_BYTES:
                raise ValueError(f"bad Content-Length: {length}")
            raw_body = self.rfile.read(length)
            payload = json.loads(raw_body)

            msg = (payload.get("result") or {}).get("msg")
            if msg:
                msg = " ".join(str(msg).splitlines())               # one alert = one log line
                LOG_PATH.parent.mkdir(parents=True, exist_ok=True)  # ensure /var/log exists
                with LOG_PATH.open("a", encoding="utf-8") as f:
                    f.write(f"{msg}\n")
                logging.info("Forwarded msg: %s", msg)
                status = 200
                body = b"OK\n"
            else:
                logging.warning("JSON received but no result.msg field")
                status = 400
                body = b'Missing "result.msg"\n'
        except (json.JSONDecodeError, AttributeError):
            logging.warning("Body is not a valid Splunk alert JSON object")
            status = 400
            body = b"Invalid JSON\n"
        except ValueError as e:
            logging.warning("%s", e)
            status = 400
            body = b"Bad request\n"
        except Exception:
            logging.exception("Unhandled error")
            status = 500
            body = b"Server error\n"

        self.send_response(status)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    server = HTTPServer((LISTEN_HOST, LISTEN_PORT), SplunkWebhookHandler)
    print(f"[+] Listening on {LISTEN_HOST}:{LISTEN_PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down…")
        server.shutdown()


if __name__ == "__main__":
    main()
