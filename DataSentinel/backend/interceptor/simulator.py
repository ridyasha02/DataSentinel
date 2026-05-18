"""
DataSentinel Traffic Simulator — Extended Version
20 microservices, 25+ vendors including Indian-specific vendors.
Simulates realistic traffic with PII violations.
"""
import sys, os, json, time, random
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from classifier.pii_engine import classify_payload, get_all_categories
from policy.engine import evaluate_flow, get_authorized_flow
from graph.store import insert_flow, insert_violation, upsert_vendor, init_db

# ── EXTENDED SAMPLE FLOWS ─────────────────────────────────────────────
# 12 microservices × multiple vendors = rich realistic dataset
SAMPLE_FLOWS = [

    # ── Analytics vendors ──────────────────────────────────────────
    {
        "src_service": "checkoutservice",
        "dst_host": "mixpanel.com",
        "dst_url": "https://api.mixpanel.com/track",
        "method": "POST",
        "payload": {
            "email": "priya.sharma@gmail.com",
            "event": "checkout_completed",
            "amount": 2499,
            "card_number": "4111 1111 1111 1111",
            "user_id": "usr_7734",
            "purchase_history": ["laptop", "mouse"]
        }
    },
    {
        "src_service": "frontend",
        "dst_host": "google-analytics.com",
        "dst_url": "https://www.google-analytics.com/collect",
        "method": "POST",
        "payload": {
            "user_id": "usr_5543",
            "search_query": "blood pressure medication",
            "location": {"lat": 28.61, "lng": 77.20},
            "page": "/pharmacy",
            "diagnosis": "hypertension"
        }
    },
    {
        "src_service": "frontend",
        "dst_host": "amplitude.com",
        "dst_url": "https://api2.amplitude.com/2/httpapi",
        "method": "POST",
        "payload": {
            "email": "rahul.verma@outlook.com",
            "device_id": "d8f3a2b1",
            "ip_address": "103.21.58.92",
            "session_duration": 342,
            "user_id": "usr_9182",
            "age": 27
        }
    },
    {
        "src_service": "frontend",
        "dst_host": "hotjar.com",
        "dst_url": "https://in.hotjar.com/api/v2/client/sites/track",
        "method": "POST",
        "payload": {
            "email": "sneha.r@gmail.com",
            "user_id": "usr_3345",
            "screen_recording": True,
            "heatmap_data": "click_coordinates",
            "session_id": "hj_sess_abc123"
        }
    },
    {
        "src_service": "productservice",
        "dst_host": "heap.io",
        "dst_url": "https://heapanalytics.com/api/track",
        "method": "POST",
        "payload": {
            "email": "arjun.k@startup.in",
            "phone": "+919876543210",
            "product_viewed": "iPhone 15",
            "user_id": "usr_6621",
            "browsing_history": ["phones", "tablets", "accessories"]
        }
    },

    # ── Payment vendors ────────────────────────────────────────────
    {
        "src_service": "paymentservice",
        "dst_host": "stripe.com",
        "dst_url": "https://api.stripe.com/v1/charges",
        "method": "POST",
        "payload": {
            "email": "anita.patel@yahoo.com",
            "amount": 5999,
            "card_number": "4111 1111 1111 1111",
            "card_holder": "Anita Patel"
        }
    },
    {
        "src_service": "paymentservice",
        "dst_host": "razorpay.com",
        "dst_url": "https://api.razorpay.com/v1/payments",
        "method": "POST",
        "payload": {
            "email": "vikram@startup.in",
            "phone": "+918765432109",
            "amount": 1299,
            "card_number": "5500 0000 0000 0004",
            "aadhaar": "2345 6789 0123",
            "pan": "ABCDE1234F"
        }
    },
    {
        "src_service": "paymentservice",
        "dst_host": "payu.in",
        "dst_url": "https://secure.payu.in/_payment",
        "method": "POST",
        "payload": {
            "email": "deepak@example.com",
            "phone": "+919988776655",
            "firstname": "Deepak Kumar",
            "amount": 3499,
            "card_number": "4111 1111 1111 1111",
            "bank_account": "50100123456789"
        }
    },
    {
        "src_service": "checkoutservice",
        "dst_host": "paytm.com",
        "dst_url": "https://securegw.paytm.in/theia/processTransaction",
        "method": "POST",
        "payload": {
            "email": "meera.joshi@gmail.com",
            "phone": "+917654321098",
            "amount": 799,
            "user_id": "usr_8812",
            "wallet_balance": 1500,
            "transaction_id": "TXN123456"
        }
    },

    # ── Cloud / infra vendors ──────────────────────────────────────
    {
        "src_service": "notificationservice",
        "dst_host": "firebase.google.com",
        "dst_url": "https://fcm.googleapis.com/fcm/send",
        "method": "POST",
        "payload": {
            "email": "user@example.com",
            "phone": "+919876543210",
            "device_token": "fcm_tok_abc123",
            "notification_body": "Your order for blood pressure pills has shipped",
            "user_id": "usr_4421"
        }
    },
    {
        "src_service": "userprofileservice",
        "dst_host": "cloudinary.com",
        "dst_url": "https://api.cloudinary.com/v1_1/demo/image/upload",
        "method": "POST",
        "payload": {
            "user_id": "usr_2211",
            "email": "profile@test.com",
            "image_type": "id_card",
            "aadhaar": "9876 5432 1012"
        }
    },
    {
        "src_service": "orderservice",
        "dst_host": "sentry.io",
        "dst_url": "https://o123456.ingest.sentry.io/api/capture",
        "method": "POST",
        "payload": {
            "user_id": "usr_3311",
            "email": "debug@test.com",
            "ip_address": "49.37.21.101",
            "error_trace": "payment failed",
            "session_id": "sess_error_xyz"
        }
    },

    # ── Indian-specific vendors ────────────────────────────────────
    {
        "src_service": "kycservice",
        "dst_host": "aadhaar-api.gov.in",
        "dst_url": "https://aadhaar-api.gov.in/api/v2/ekyc",
        "method": "POST",
        "payload": {
            "aadhaar": "2345 6789 0123",
            "name": "Rajesh Kumar",
            "dob": "1990-05-15",
            "address": "123 MG Road, Bengaluru",
            "email": "rajesh.k@gmail.com",
            "phone": "+919876543210"
        }
    },
    {
        "src_service": "kycservice",
        "dst_host": "digilocker.gov.in",
        "dst_url": "https://api.digitallocker.gov.in/public/oauth2/1/token",
        "method": "POST",
        "payload": {
            "aadhaar": "3456 7890 1234",
            "pan": "BCDEA2345G",
            "voter_id": "ABC1234567",
            "name": "Sunita Sharma",
            "email": "sunita.s@yahoo.in"
        }
    },
    {
        "src_service": "kycservice",
        "dst_host": "indiastack.org",
        "dst_url": "https://api.indiastack.org/v2/upi/verify",
        "method": "POST",
        "payload": {
            "phone": "+919876543210",
            "aadhaar": "1234 5678 9012",
            "bank_account": "50100123456789",
            "ifsc": "HDFC0001234",
            "email": "payments@test.in"
        }
    },

    # ── Existing vendors (authorized) ─────────────────────────────
    {
        "src_service": "frontend",
        "dst_host": "auth0.com",
        "dst_url": "https://myapp.auth0.com/oauth/token",
        "method": "POST",
        "payload": {
            "email": "user@demo.com",
            "user_id": "usr_7890",
            "client_id": "app_001",
            "device_id": "dev_abc"
        }
    },
    {
        "src_service": "searchservice",
        "dst_host": "elastic-cloud.com",
        "dst_url": "https://search.elastic.cloud/api/search",
        "method": "POST",
        "payload": {
            "user_id": "usr_3345",
            "query": "running shoes size 10"
        }
    },

    # ── New microservices ──────────────────────────────────────────
    {
        "src_service": "inventoryservice",
        "dst_host": "segment.io",
        "dst_url": "https://api.segment.io/v1/track",
        "method": "POST",
        "payload": {
            "email": "warehouse@logistics.in",
            "user_id": "usr_5511",
            "product_id": "SKU_9988",
            "ip_address": "10.0.0.45",
            "browsing_history": ["electronics", "gadgets"]
        }
    },
    {
        "src_service": "orderservice",
        "dst_host": "doubleclick.net",
        "dst_url": "https://ad.doubleclick.net/ddm/track",
        "method": "GET",
        "payload": {
            "device_id": "x7y8z9",
            "ip_address": "103.21.58.92",
            "age": 28,
            "user_id": "usr_8812",
            "location": {"lat": 19.07, "lng": 72.87}
        }
    },
    {
        "src_service": "notificationservice",
        "dst_host": "sendgrid.com",
        "dst_url": "https://api.sendgrid.com/v3/mail/send",
        "method": "POST",
        "payload": {
            "email": "sneha@gmail.com",
            "name": "Sneha R",
            "diagnosis": "Type 2 Diabetes",
            "prescription": "Metformin 500mg",
            "phone": "+919876543210"
        }
    },
    {
        "src_service": "checkoutservice",
        "dst_host": "stripe-analytics.com",
        "dst_url": "https://analytics.stripe.com/v1/events",
        "method": "POST",
        "payload": {
            "email": "deepak@example.com",
            "transaction_value": 8999,
            "aadhaar": "2345 6789 0123",
            "card_number": "4111 1111 1111 1111"
        }
    },
    {
        "src_service": "userprofileservice",
        "dst_host": "clevertap.com",
        "dst_url": "https://api.clevertap.com/1/upload",
        "method": "POST",
        "payload": {
            "email": "user@example.com",
            "phone": "+919988776655",
            "age": 32,
            "gender": "M",
            "location": {"city": "Mumbai", "lat": 19.07, "lng": 72.87},
            "health_interest": "diabetes management"
        }
    },
    {
        "src_service": "recommendationservice",
        "dst_host": "moengage.com",
        "dst_url": "https://api-01.moengage.com/v1/customer",
        "method": "POST",
        "payload": {
            "email": "customer@shop.in",
            "phone": "+917654321098",
            "user_id": "usr_7722",
            "browsing_history": ["medicines", "health supplements"],
            "aadhaar": "9876 5432 1012"
        }
    },
    {
        "src_service": "frontend",
        "dst_host": "aws-cloudfront.net",
        "dst_url": "https://d123.cloudfront.net/assets/app.js",
        "method": "GET",
        "payload": {
            "device_id": "cf_device_88",
            "ip_address": "49.37.21.101"
        }
    },
]


def run_simulation(rounds=1, delay=0.1):
    print("\n╔══════════════════════════════════════════════════════╗")
    print("║   DataSentinel — Extended Traffic Simulator          ║")
    print("║   12 microservices · 25+ vendors · India-specific   ║")
    print("╚══════════════════════════════════════════════════════╝\n")

    total_flows = 0
    total_violations = 0

    for r in range(rounds):
        flows = SAMPLE_FLOWS.copy()
        random.shuffle(flows)
        for flow_data in flows:
            src     = flow_data["src_service"]
            dst     = flow_data["dst_host"]
            payload = flow_data["payload"]

            pii_fields = classify_payload(payload)
            all_cats   = get_all_categories(pii_fields)

            flow_record = {
                "timestamp":       datetime.utcnow().isoformat(),
                "src_service":     src,
                "dst_host":        dst,
                "dst_url":         flow_data["dst_url"],
                "method":          flow_data["method"],
                "pii_fields":      list(pii_fields.keys()),
                "pii_categories":  all_cats,
                "payload_snippet": json.dumps(payload)[:300],
            }
            flow_id    = insert_flow(flow_record)
            violations = evaluate_flow(src, dst, pii_fields)

            auth_flow   = get_authorized_flow(src, dst)
            unauth_cats = set()
            for v in violations:
                unauth_cats.update(v.get("pii_categories", []))
                insert_violation(v, flow_id)
                total_violations += 1
                print(f"  ⚠  [{v['severity']:8s}] {src:28s} → {dst}")
                print(f"       GDPR: {v['gdpr_article'][:60]}")
                print(f"       DPDP: {v['dpdp_section'][:60]}")

            upsert_vendor(dst, set(all_cats), unauth_cats, auth_flow)
            if not violations and all_cats:
                print(f"  ✓  COMPLIANT  {src:28s} → {dst}  ({', '.join(all_cats[:2])})")

            total_flows += 1
            time.sleep(delay)

    print(f"\n✅ Simulation complete.")
    print(f"   Flows processed : {total_flows}")
    print(f"   Violations found: {total_violations}")


if __name__ == "__main__":
    init_db()
    run_simulation(rounds=2, delay=0.05)
