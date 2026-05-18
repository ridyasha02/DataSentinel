"""
DataSentinel Policy Engine
Evaluates data flows against ISMS policy rules.
Dual GDPR + DPDP Act 2023 violation mapping.
"""
import yaml, os, json
from datetime import datetime

POLICY_PATH = os.path.join(os.path.dirname(__file__), "policy.yaml")
with open(POLICY_PATH) as f:
    POLICY = yaml.safe_load(f)

REGULATION_DB = {
    "EMAIL": {
        "gdpr_article": "GDPR Art. 5(1)(c) — Data minimisation",
        "dpdp_section": "DPDP Act Sec. 6(4) — Consent for necessary data only",
        "severity": "HIGH",
    },
    "PHONE": {
        "gdpr_article": "GDPR Art. 5(1)(c) — Data minimisation",
        "dpdp_section": "DPDP Act Sec. 6(4) — Consent for necessary data only",
        "severity": "HIGH",
    },
    "FINANCIAL_DATA": {
        "gdpr_article": "GDPR Art. 5(1)(c) — Data minimisation",
        "dpdp_section": "DPDP Act Sec. 2(t) + RBI Data Localisation",
        "severity": "HIGH",
    },
    "HEALTH_DATA": {
        "gdpr_article": "GDPR Art. 9 — Special Category Data — explicit consent required",
        "dpdp_section": "DPDP Act Sec. 9 — Sensitive data protection",
        "severity": "CRITICAL",
    },
    "NATIONAL_ID": {
        "gdpr_article": "GDPR Art. 87 — National Identification Numbers",
        "dpdp_section": "DPDP Act Sec. 2(t) — India-specific sensitive personal data",
        "severity": "CRITICAL",
    },
    "LOCATION": {
        "gdpr_article": "GDPR Art. 5(1)(b) — Purpose limitation",
        "dpdp_section": "DPDP Act Sec. 5 — Purpose limitation",
        "severity": "MEDIUM",
    },
    "BEHAVIORAL": {
        "gdpr_article": "GDPR Art. 4(4) — Profiling — consent or legitimate interest needed",
        "dpdp_section": "DPDP Act Sec. 5 — Purpose limitation",
        "severity": "MEDIUM",
    },
    "DEVICE_ID": {
        "gdpr_article": "GDPR Art. 4(1) — Online identifier as personal data",
        "dpdp_section": "DPDP Act Sec. 2(t) — Personal data",
        "severity": "LOW",
    },
    "USER_ID": {
        "gdpr_article": "GDPR Art. 4(1) — Personal data",
        "dpdp_section": "DPDP Act Sec. 2(t) — Personal data",
        "severity": "LOW",
    },
}

REMEDIATION_MAP = {
    "EMAIL":          "Remove email field from this third-party payload. Use a pseudonymous ID instead.",
    "PHONE":          "Remove phone number from analytics/vendor payload. Share only session-level identifiers.",
    "FINANCIAL_DATA": "Financial data must not flow to non-payment vendors. Verify DPA with this vendor.",
    "HEALTH_DATA":    "CRITICAL: Health data is special category under GDPR Art.9 and protected under DPDP Act Sec.9. Obtain explicit consent or remove from payload immediately.",
    "NATIONAL_ID":    "CRITICAL: Aadhaar/PAN must never flow to third-party analytics or non-authorised vendors.",
    "LOCATION":       "Location data requires purpose limitation. Verify this vendor is authorised for location processing.",
    "BEHAVIORAL":     "Behavioural profiling data requires consent under GDPR Art.4(4). Review consent records.",
    "DEVICE_ID":      "Device IDs are personal data under GDPR/DPDP. Ensure legitimate interest or consent basis.",
    "USER_ID":        "Review whether this vendor needs the user ID or a pseudonymous alternative is sufficient.",
}

def get_authorized_flow(src_service, dst_vendor):
    for flow in POLICY.get("authorized_flows", []):
        if flow["from_service"] == src_service and flow["to_vendor"] == dst_vendor:
            return flow
    return None

def evaluate_flow(src_service, dst_host, detected_pii_fields):
    """
    Evaluate a data flow against ISMS policy.
    Returns list of violation dicts (empty = compliant).
    """
    violations = []
    all_detected_cats = set()
    for cats in detected_pii_fields.values():
        all_detected_cats.update(cats)

    if not all_detected_cats:
        return violations

    auth_flow = get_authorized_flow(src_service, dst_host)

    if auth_flow is None:
        # Completely unauthorized vendor
        if POLICY.get("denied_by_default", True):
            for cat in all_detected_cats:
                reg = REGULATION_DB.get(cat, REGULATION_DB["EMAIL"])
                violations.append({
                    "timestamp": datetime.utcnow().isoformat(),
                    "src_service": src_service,
                    "dst_vendor": dst_host,
                    "unauthorized_fields": [f for f, cats in detected_pii_fields.items() if cat in cats],
                    "pii_categories": [cat],
                    "gdpr_article": reg["gdpr_article"],
                    "dpdp_section": reg["dpdp_section"],
                    "regulation": "GDPR + DPDP Act 2023",
                    "severity": reg["severity"],
                    "remediation": f"Vendor '{dst_host}' is not in the authorized vendor list. " + REMEDIATION_MAP.get(cat, "Review this data flow immediately."),
                })
    else:
        # Vendor is authorized — check field-level authorization
        allowed = set(auth_flow.get("allowed_pii", []))
        unauthorized_cats = all_detected_cats - allowed
        for cat in unauthorized_cats:
            reg = REGULATION_DB.get(cat, REGULATION_DB["EMAIL"])
            violations.append({
                "timestamp": datetime.utcnow().isoformat(),
                "src_service": src_service,
                "dst_vendor": dst_host,
                "unauthorized_fields": [f for f, cats in detected_pii_fields.items() if cat in cats],
                "pii_categories": [cat],
                "gdpr_article": reg["gdpr_article"],
                "dpdp_section": reg["dpdp_section"],
                "regulation": "GDPR + DPDP Act 2023",
                "severity": reg["severity"],
                "remediation": REMEDIATION_MAP.get(cat, "Remove this unauthorized field from the payload."),
            })

    return violations

if __name__ == "__main__":
    test_fields = {"email": ["EMAIL"], "health_query": ["HEALTH_DATA"], "session_id": ["USER_ID"]}
    v = evaluate_flow("checkoutservice", "mixpanel.com", test_fields)
    for viol in v:
        print(f"VIOLATION [{viol['severity']}]: {viol['src_service']} -> {viol['dst_vendor']}")
        print(f"  GDPR: {viol['gdpr_article']}")
        print(f"  DPDP: {viol['dpdp_section']}")
        print(f"  Fix:  {viol['remediation']}\n")
