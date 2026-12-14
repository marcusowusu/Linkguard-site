"""Local web server and blocklist API for LinkGuardGH."""

import argparse
import ipaddress
import json
import logging
import re
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit


BASE_DIR = Path(__file__).resolve().parent
BLOCKLIST_PATH = BASE_DIR / "blocklist.txt"
MAX_REQUEST_BYTES = 4096
STATIC_FILES = {
    "/",
    "/index.html",
    "/app.js",
    "/styles.css",
    "/favicon.svg",
    "/robots.txt",
    "/sitemap.xml",
}
LOGGER = logging.getLogger("linkguard")


def normalize_domain(value: str) -> str:
    """Return a normalized domain/IP or raise ValueError for invalid input."""
    if not isinstance(value, str):
        raise ValueError("Domain must be a string.")

    domain = value.strip()
    if domain.startswith("[") and domain.endswith("]"):
        domain = domain[1:-1]
    domain = domain.rstrip(".")
    if not domain or "%" in domain:
        raise ValueError("Enter a valid domain or IP address.")

    try:
        return str(ipaddress.ip_address(domain))
    except ValueError:
        if re.fullmatch(r"[0-9.]+", domain):
            raise ValueError("Enter a valid domain or IP address.") from None

    try:
        ascii_domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise ValueError("Enter a valid domain name.") from error

    if len(ascii_domain) > 253:
        raise ValueError("Domain name is too long.")

    labels = ascii_domain.split(".")
    label_pattern = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
    if len(labels) < 2 or any(not label_pattern.fullmatch(label) for label in labels):
        raise ValueError("Enter a complete domain name, such as example.com.")

    return ascii_domain


def is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def check_blocklist(value: str, blocklist_path: Path = BLOCKLIST_PATH) -> str | None:
    """Return the matching blocklist entry, including matches on its subdomains."""
    domain = normalize_domain(value)
    entries = []

    try:
        lines = blocklist_path.read_text(encoding="utf-8").splitlines()
    except OSError as error:
        raise RuntimeError("The local blocklist could not be read.") from error

    for line_number, line in enumerate(lines, start=1):
        entry_text = line.split("#", 1)[0].strip()
        if not entry_text:
            continue
        try:
            entries.append(normalize_domain(entry_text))
        except ValueError as error:
            raise RuntimeError(
                "Invalid blocklist entry on line " + str(line_number) + "."
            ) from error

    for entry in entries:
        if domain == entry:
            return entry
        if not is_ip_address(entry) and domain.endswith("." + entry):
            return entry

    return None


class LinkGuardGHRequestHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(BASE_DIR), **kwargs)

    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; connect-src 'self'; base-uri 'none'; "
            "frame-ancestors 'none'",
        )
        super().end_headers()

    def send_json(self, status_code: int, payload: dict):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def serve_static_file(self):
        path = urlsplit(self.path).path
        if path not in STATIC_FILES:
            self.send_error(404, "Not found")
            return
        super().do_GET()

    def do_GET(self):
        self.serve_static_file()

    def do_HEAD(self):
        path = urlsplit(self.path).path
        if path not in STATIC_FILES:
            self.send_error(404, "Not found")
            return
        super().do_HEAD()

    def do_POST(self):
        if urlsplit(self.path).path != "/api/check":
            self.send_json(404, {"error": "Not found."})
            return

        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_json(400, {"error": "Invalid request size."})
            return

        if content_length <= 0 or content_length > MAX_REQUEST_BYTES:
            self.send_json(413, {"error": "Request body must be between 1 and 4096 bytes."})
            return

        try:
            payload = json.loads(self.rfile.read(content_length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_json(400, {"error": "Request body must be valid JSON."})
            return

        if not isinstance(payload, dict) or not isinstance(payload.get("domain"), str):
            self.send_json(400, {"error": "Provide a domain string."})
            return

        try:
            domain = normalize_domain(payload["domain"])
            match = check_blocklist(domain)
        except ValueError as error:
            self.send_json(400, {"error": str(error)})
            return
        except RuntimeError as error:
            LOGGER.exception("Blocklist check failed")
            self.send_json(500, {"error": str(error)})
            return

        self.send_json(
            200,
            {"domain": domain, "blocked": match is not None, "match": match},
        )


def create_server(host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), LinkGuardGHRequestHandler)


def main():
    parser = argparse.ArgumentParser(description="Run LinkGuardGH and its local blocklist API.")
    parser.add_argument("--port", type=int, default=8000, help="Local port (default: 8000)")
    args = parser.parse_args()

    server = create_server(port=args.port)
    print("LinkGuardGH is running at http://127.0.0.1:" + str(args.port))
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping LinkGuardGH.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
