"""
DataSentinel — mitmproxy Live Demo Sender
Sends 10 real HTTP requests WITH PII through mitmproxy (port 8080)
to 10 fake external vendor domains so proxy.py intercepts them.

All requests go to http://<host>:9001 (fake_vendors.py listens here).
mitmproxy sits in between and proxy.py classifies + stores violations.

Run with: python send_through_proxy.py
Requires: hosts file entries + fake_vendors.py running + mitmproxy running
"""
import requests, json, time

# ── All traffic routed through mitmproxy ──────────────────────────────
PROXIES = {
    "http":  "http://127.0.0.1:8080",
    "https": "http://127.0.0.1:8080",
}

# Fake vendors run on port 9001
BASE = "http://{host}:9001"

# ── 10 demo flows — intentional PII violations ────────────────────────
DEMO_FLOWS = [
    {
        "service":     "frontend",
        "host":        "analytics.shopindia.fake",
        "path":        "/collect",
        "real_vendor": "Mixpanel / Google Analytics",
        "description": "Frontend leaking EMAIL + HEALTH data to analytics",
        "payload": {
            "user_id":    "usr_8821",
            "email":      "priya.sharma@gmail.com",      # PII: EMAIL  ← VIOLATION
            "health_tag": "diabetic_diet",               # PII: HEALTH_DATA  ← VIOLATION
            "page":       "/checkout",
            "event":      "page_view",
        }
    },
    {
        "service":     "checkoutservice",
        "host":        "payments.shopindia.fake",
        "path":        "/charge",
        "real_vendor": "Stripe / Razorpay",
        "description": "Checkout sending AADHAAR + card number to payments vendor",
        "payload": {
            "email":       "rahul.verma@outlook.com",    # PII: EMAIL (authorized)
            "aadhaar":     "4321-8765-0912",             # PII: NATIONAL_ID ← VIOLATION
            "card_number": "4111-1111-1111-1111",        # PII: FINANCIAL_DATA (authorized)
            "amount":      1299,
            "currency":    "INR",
        }
    },
    {
        "service":     "adservice",
        "host":        "tracking.shopindia.fake",
        "path":        "/event",
        "real_vendor": "DoubleClick / Meta Pixel",
        "description": "Ad service leaking AGE + LOCATION to tracker",
        "payload": {
            "device_id": "dev_abc123",                   # PII: DEVICE_ID (authorized)
            "age":       24,                             # PII: AGE ← VIOLATION
            "latitude":  28.6139,                        # PII: LOCATION ← VIOLATION
            "longitude": 77.2090,
            "event":     "ad_click",
            "campaign":  "diwali_sale",
        }
    },
    {
        "service":     "emailservice",
        "host":        "email.shopindia.fake",
        "path":        "/send",
        "real_vendor": "SendGrid / Mailchimp",
        "description": "Email service leaking NAME + HEALTH to email vendor",
        "payload": {
            "name":        "Sneha Patel",                # PII: NAME
            "email":       "sneha.patel@yahoo.in",       # PII: EMAIL (authorized)
            "health_plan": "premium_wellness",           # PII: HEALTH_DATA ← VIOLATION
            "template":    "order_confirmation",
        }
    },
    {
        "service":     "checkoutservice",
        "host":        "crm.shopindia.fake",
        "path":        "/contact",
        "real_vendor": "Salesforce / HubSpot",
        "description": "Checkout pushing full customer profile to CRM",
        "payload": {
            "name":           "Arjun Mehta",             # PII: NAME
            "email":          "arjun.mehta@gmail.com",   # PII: EMAIL (authorized)
            "phone":          "+91-98765-43210",         # PII: PHONE (authorized)
            "pan_number":     "ABCDE1234F",              # PII: NATIONAL_ID ← VIOLATION
            "address":        "12 MG Road, Bengaluru",   # PII: ADDRESS/LOCATION ← VIOLATION
            "purchase_value": 4599,
        }
    },
    {
        "service":     "searchservice",
        "host":        "search.shopindia.fake",
        "path":        "/index",
        "real_vendor": "Algolia / Elasticsearch",
        "description": "Search service sending USER_ID + query history to search vendor",
        "payload": {
            "user_id":      "usr_4492",                  # PII: USER_ID (authorized)
            "email":        "kavya.r@hotmail.com",       # PII: EMAIL ← VIOLATION
            "search_query": "insulin pump price india",  # PII: HEALTH_DATA (inferred) ← VIOLATION
            "session_id":   "sess_xyz789",
        }
    },
    {
        "service":     "adservice",
        "host":        "ads.shopindia.fake",
        "path":        "/impression",
        "real_vendor": "Google Ads / Facebook Ads",
        "description": "Ad service sending DOB + religion to ad network",
        "payload": {
            "user_id":   "usr_1193",                     # PII: USER_ID ← VIOLATION
            "dob":       "1998-04-15",                   # PII: AGE/DOB ← VIOLATION
            "religion":  "Hindu",                        # PII: SENSITIVE (GDPR Art.9) ← VIOLATION
            "income":    "5-10 LPA",                     # PII: FINANCIAL_DATA ← VIOLATION
            "device_id": "dev_samsung_s24",              # PII: DEVICE_ID (authorized)
        }
    },
    {
        "service":     "frontend",
        "host":        "support.shopindia.fake",
        "path":        "/ticket",
        "real_vendor": "Zendesk / Freshdesk",
        "description": "Support ticket leaking medical complaint details",
        "payload": {
            "name":      "Rohit Gupta",                  # PII: NAME
            "email":     "rohit.g@gmail.com",            # PII: EMAIL (authorized)
            "phone":     "+91-91234-56789",              # PII: PHONE (authorized)
            "complaint": "wrong medicine delivered — need insulin",  # PII: HEALTH_DATA ← VIOLATION
            "order_id":  "ORD-88821",
        }
    },
    {
        "service":     "checkoutservice",
        "host":        "kyc.shopindia.fake",
        "path":        "/verify",
        "real_vendor": "DigiLocker / CKYC",
        "description": "KYC sending Aadhaar + PAN + biometric flag to verifier",
        "payload": {
            "name":      "Meera Iyer",                   # PII: NAME
            "aadhaar":   "9988-7766-5544",               # PII: NATIONAL_ID (authorized)
            "pan":       "PQRST9876W",                   # PII: NATIONAL_ID (authorized)
            "dob":       "1995-08-20",                   # PII: DOB ← VIOLATION
            "biometric": True,                           # PII: BIOMETRIC ← VIOLATION
            "purpose":   "account_opening",
        }
    },
    {
        "service":     "recommendationservice",
        "host":        "logs.shopindia.fake",
        "path":        "/ingest",
        "real_vendor": "Datadog / Splunk",
        "description": "Logging service shipping raw user data into log pipeline",
        "payload": {
            "user_id":    "usr_3310",                    # PII: USER_ID ← VIOLATION
            "email":      "dev.null@shopindia.in",       # PII: EMAIL ← VIOLATION
            "ip_address": "103.21.58.144",               # PII: IP/LOCATION ← VIOLATION
            "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17)",
            "action":     "checkout_complete",
            "cart_value": 8299,
        }
    },
]


def send_flow(index, flow):
    url     = BASE.format(host=flow["host"]) + flow["path"]
    headers = {
        "Content-Type":   "application/json",
        "X-Service-Name": flow["service"],
    }

    print(f"\n{'─'*60}")
    print(f"  [{index}/{len(DEMO_FLOWS)}] {flow['description']}")
    print(f"  Service : {flow['service']}")
    print(f"  Vendor  : {flow['host']}  ({flow['real_vendor']})")
    print(f"  URL     : {url}")
    print(f"  Payload :")
    for k, v in flow["payload"].items():
        print(f"    {k}: {v}")

    try:
        r = requests.post(
            url,
            json=flow["payload"],
            headers=headers,
            proxies=PROXIES,
            timeout=5,
            verify=False,   # mitmproxy HTTPS interception
        )
        print(f"  Result  : Vendor responded {r.status_code} — mitmproxy intercepted ✓")
    except requests.exceptions.ConnectionError as e:
        print(f"  ERROR   : Connection failed — {e}")
        print(f"            → Is fake_vendors.py running on port 9001?")
        print(f"            → Is /etc/hosts missing the entry for {flow['host']}?")
        print(f"            → Is mitmproxy running on port 8080?")
    except Exception as e:
        print(f"  ERROR   : {e}")


if __name__ == "__main__":
    # Suppress urllib3 InsecureRequestWarning (expected when going through mitmproxy)
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    print("\n" + "="*60)
    print("  DataSentinel — mitmproxy Live Demo")
    print("  Sending 10 PII-laden flows through mitmproxy...")
    print("  Proxy : http://127.0.0.1:8080")
    print("  Target: http://<host>:9001  (fake_vendors.py)")
    print("  Watch connected_dashboard.html for live violations!")
    print("="*60)

    for i, flow in enumerate(DEMO_FLOWS, 1):
        send_flow(i, flow)
        time.sleep(1.5)

    print(f"\n\n{'='*60}")
    print("  All 10 flows sent through mitmproxy!")
    print("  Check your dashboard — violations should be live.")
    print("  Or run:  curl http://localhost:8000/api/violations")
    print("="*60 + "\n")
