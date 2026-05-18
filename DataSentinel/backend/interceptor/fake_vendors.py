"""
DataSentinel — Fake External Vendor Server
Simulates 10 real third-party endpoints so mitmproxy has actual
external-looking traffic to intercept and scan for PII violations.

All 10 *.shopindia.fake domains map to 127.0.0.1 via /etc/hosts.
This server listens on port 9001 and responds to every POST/GET.

Run with: python fake_vendors.py
"""
from http.server import HTTPServer, BaseHTTPRequestHandler
import json

# Maps fake host → real vendor it simulates (for logging only)
VENDOR_MAP = {
    "analytics.shopindia.fake":  "Mixpanel / Google Analytics",
    "payments.shopindia.fake":   "Stripe / Razorpay",
    "tracking.shopindia.fake":   "DoubleClick / Meta Pixel",
    "email.shopindia.fake":      "SendGrid / Mailchimp",
    "crm.shopindia.fake":        "Salesforce / HubSpot",
    "search.shopindia.fake":     "Algolia / Elasticsearch",
    "ads.shopindia.fake":        "Google Ads / Facebook Ads",
    "support.shopindia.fake":    "Zendesk / Freshdesk",
    "kyc.shopindia.fake":        "DigiLocker / CKYC",
    "logs.shopindia.fake":       "Datadog / Splunk",
}

class FakeVendorHandler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        pass  # suppress default Apache-style logs

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body   = self.rfile.read(length).decode(errors="ignore")
        host   = self.headers.get("Host", "unknown").split(":")[0]
        real   = VENDOR_MAP.get(host, "unknown vendor")

        print(f"\n  [fake-vendor] [{real}]  POST {host}{self.path}")
        try:
            data = json.loads(body)
            for k, v in data.items():
                print(f"       {k}: {v}")
        except Exception:
            print(f"       raw: {body[:200]}")

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"status": "ok", "vendor": host}).encode())

    def do_GET(self):
        host = self.headers.get("Host", "unknown").split(":")[0]
        real = VENDOR_MAP.get(host, "unknown vendor")
        print(f"\n  [fake-vendor] [{real}]  GET {host}{self.path}")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(json.dumps({"status": "ok"}).encode())


if __name__ == "__main__":
    PORT = 9001
    server = HTTPServer(("0.0.0.0", PORT), FakeVendorHandler)
    print(f"\n  Fake vendor server running on port {PORT}")
    print(f"\n  Make sure ALL 10 entries are in your hosts file:\n")
    for domain, real in VENDOR_MAP.items():
        print(f"  127.0.0.1   {domain:<40} # {real}")
    print()
    server.serve_forever()
