"""
DataSentinel — mitmproxy Traffic Interceptor
Captures HTTP flows, classifies PII, runs policy engine, stores violations.

Run with:
    mitmdump -s interceptor/proxy.py --listen-port 8080

Every request sent through the proxy is intercepted in the `response` hook.
Requests to localhost / 127.0.0.1 / DataSentinel internals are skipped.
All *.shopindia.fake domains ARE intercepted (they are fake external vendors).
"""
import sys, os, json
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from mitmproxy import http
from classifier.pii_engine import classify_payload, summarize, get_all_categories
from policy.engine import evaluate_flow, get_authorized_flow
from graph.store import insert_flow, insert_violation, upsert_vendor

# Only intercept ShopIndia fake vendor domains
# This prevents real browser traffic (Google, Canva, etc.) from polluting the DB
SHOPINDIA_DOMAINS = {
    "analytics.shopindia.fake",
    "payments.shopindia.fake",
    "tracking.shopindia.fake",
    "email.shopindia.fake",
    "crm.shopindia.fake",
    "search.shopindia.fake",
    "ads.shopindia.fake",
    "support.shopindia.fake",
    "kyc.shopindia.fake",
    "logs.shopindia.fake",
}

# Internal hosts to always skip
SKIP_HOSTS = {"localhost", "127.0.0.1", "datasentinel", "internal-analytics", "mitm.it"}


class DataSentinelInterceptor:
    def response(self, flow: http.HTTPFlow):
        try:
            host = flow.request.pretty_host.lower()

            # ONLY process our fake vendor domains — ignore all real internet traffic
            # This stops Canva, Google, etc. from appearing as violations
            if host not in SHOPINDIA_DOMAINS:
                return

            # Parse request body
            body = {}
            ct = flow.request.headers.get("content-type", "")
            if "application/json" in ct:
                try:
                    body = json.loads(flow.request.content)
                except Exception:
                    pass
            elif "application/x-www-form-urlencoded" in ct:
                body = {
                    item.split("=")[0]: item.split("=")[1]
                    for item in flow.request.content.decode(errors="ignore").split("&")
                    if "=" in item
                }

            # Also scan query-string params
            for k, v in flow.request.query.items():
                body[f"query.{k}"] = v

            if not body:
                return  # nothing to classify

            # Classify PII
            pii_found  = classify_payload(body)
            all_cats   = get_all_categories(pii_found)   # list of category strings
            src_service = flow.request.headers.get("X-Service-Name", "unknown-service")

            ts = datetime.utcnow().isoformat()
            flow_record = {
                "timestamp":       ts,
                "src_service":     src_service,
                "dst_host":        host,
                "dst_url":         flow.request.pretty_url,
                "method":          flow.request.method,
                "pii_fields":      list(pii_found.keys()),
                "pii_categories":  all_cats,
                "payload_snippet": json.dumps(body)[:300],
            }

            insert_flow(flow_record)

            # Policy evaluation
            violations  = evaluate_flow(src_service, host, pii_found) if pii_found else []
            auth_flow   = get_authorized_flow(src_service, host)

            # Collect unauthorized category strings
            unauth_cats = set()
            for v in violations:
                unauth_cats.update(v.get("pii_categories", []))
                insert_violation(v)

            upsert_vendor(host, set(all_cats), unauth_cats, auth_flow)

            if violations:
                for v in violations:
                    print(
                        f"[VIOLATION] {v['severity'].upper():8} | "
                        f"{src_service} → {host} | "
                        f"{v['pii_categories']} | "
                        f"{v['gdpr_article']} | {v['dpdp_section']}"
                    )
            else:
                if pii_found:
                    print(f"[CLEAN]     {src_service} → {host} | PII: {list(pii_found.keys())}")
                else:
                    print(f"[SKIP]      {src_service} → {host}  (no PII detected)")

        except Exception as e:
            print(f"[ERROR] {e}")


addons = [DataSentinelInterceptor()]
