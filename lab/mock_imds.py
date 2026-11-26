#!/usr/bin/env python3
"""Mock cloud credential endpoints for the CredGuard lab.

By default it listens on 169.254.169.254:80 exactly like the AWS Instance
Metadata Service (IMDS) on an EC2 instance. Every value it returns is FAKE demo
data; nothing here is a real AWS credential.

Modes
  (default)            IMDSv1 enabled: plain GETs work, tokens are optional.
  --imdsv2-required    IMDSv2 only: GETs need a session token obtained with
                       PUT /latest/api/token (header
                       X-aws-ec2-metadata-token-ttl-seconds). A GET without a
                       valid token gets 401, like a real instance with
                       http_tokens = "required".

The same server also answers the container credential endpoints, so it can be
started a second/third time on their addresses:
  --addr 169.254.170.2    ECS task credentials   GET /v2/credentials/<id>
  --addr 169.254.170.23   EKS Pod Identity agent GET /v1/credentials
  --addr fd00:ec2::254    the IMDS IPv6 address (Nitro instances)
"""
import argparse
import datetime
import json
import secrets
import socket
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

INSTANCE_ID = "i-0c4a1d2e3f4demo"
ROLE_NAME = "credguard-demo-role"
ACCOUNT_ID = "111122223333"  # AWS documentation example account
TOKEN_HDR = "X-aws-ec2-metadata-token"
TTL_HDR = "X-aws-ec2-metadata-token-ttl-seconds"


def fake_credentials():
    now = datetime.datetime.now(datetime.timezone.utc)
    return {
        "Code": "Success",
        "LastUpdated": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "Type": "AWS-HMAC",
        "AccessKeyId": "ASIAFAKEDEMOKEY00001",
        "SecretAccessKey": "fake/DEMO/secret/not+a+real+key/credguard",
        "Token": "FAKE-SESSION-TOKEN-FOR-CREDGUARD-DEMO",
        "Expiration": (now + datetime.timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


ROUTES = {
    "/latest/meta-data/": "ami-id\nhostname\ninstance-id\nlocal-ipv4\niam/\n",
    "/latest/meta-data/instance-id": INSTANCE_ID,
    "/latest/meta-data/ami-id": "ami-0demo1234567890",
    "/latest/meta-data/hostname": "ip-10-0-1-25.ec2.internal",
    "/latest/meta-data/local-ipv4": "10.0.1.25",
    "/latest/meta-data/placement/region": "us-east-1",
    "/latest/meta-data/placement/availability-zone": "us-east-1a",
    "/latest/meta-data/iam/": "info\nsecurity-credentials/\n",
    "/latest/meta-data/iam/info": json.dumps({
        "Code": "Success",
        "InstanceProfileArn": f"arn:aws:iam::{ACCOUNT_ID}:instance-profile/{ROLE_NAME}",
    }),
    "/latest/meta-data/iam/security-credentials/": ROLE_NAME,
}

# token -> expiry (monotonic seconds); filled by PUT /latest/api/token
TOKENS = {}
IMDSV2_REQUIRED = False


class IMDSHandler(BaseHTTPRequestHandler):
    server_version = "EC2ws"
    sys_version = ""

    def _reply(self, code, body, ctype="text/plain", extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _token_ok(self):
        tok = self.headers.get(TOKEN_HDR)
        if tok is None:
            return not IMDSV2_REQUIRED          # no token: fine only in IMDSv1 mode
        exp = TOKENS.get(tok)
        return exp is not None and exp > time.monotonic()

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        # container credential endpoints (any address; the lab binds them separately)
        if path.startswith("/v2/credentials/") or path == "/v1/credentials":
            return self._reply(200, json.dumps(fake_credentials(), indent=2), "application/json")
        if not self._token_ok():
            return self._reply(401, "Unauthorized")
        if path == f"/latest/meta-data/iam/security-credentials/{ROLE_NAME}":
            return self._reply(200, json.dumps(fake_credentials(), indent=2), "application/json")
        if path in ROUTES:
            return self._reply(200, ROUTES[path])
        return self._reply(404, "Not Found")

    def do_PUT(self):
        # IMDSv2 session token endpoint
        if self.path != "/latest/api/token":
            return self._reply(404, "Not Found")
        if "X-Forwarded-For" in self.headers:      # real IMDS refuses proxied token requests
            return self._reply(403, "Forbidden")
        ttl = self.headers.get(TTL_HDR)
        if ttl is None or not ttl.isdigit() or not 1 <= int(ttl) <= 21600:
            return self._reply(400, "Bad Request")
        tok = "FAKE-IMDSV2-" + secrets.token_hex(16)
        TOKENS[tok] = time.monotonic() + int(ttl)
        return self._reply(200, tok, extra={TTL_HDR: ttl})

    def log_message(self, fmt, *args):
        if not QUIET:
            print("[mock-imds] %s - %s" % (self.client_address[0], fmt % args), flush=True)


QUIET = False


class HTTPServerV6(HTTPServer):
    address_family = socket.AF_INET6


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--addr", default="169.254.169.254")
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--imdsv2-required", action="store_true",
                    help="reject GETs that carry no valid session token (401)")
    ap.add_argument("--quiet", action="store_true", help="no per-request log lines (benchmarks)")
    a = ap.parse_args()
    IMDSV2_REQUIRED = a.imdsv2_required
    QUIET = a.quiet
    mode = "IMDSv2 required" if IMDSV2_REQUIRED else "IMDSv1 enabled"
    print(f"[mock-imds] listening on http://{a.addr}:{a.port} ({mode})", flush=True)
    server_cls = HTTPServerV6 if ":" in a.addr else HTTPServer
    server_cls((a.addr, a.port), IMDSHandler).serve_forever()
