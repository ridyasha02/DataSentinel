"""
DataSentinel PII Classifier
Detects PII in JSON payloads. Dual-mapped to GDPR + DPDP Act 2023.
"""
import re, json, yaml, os

TAXONOMY_PATH = os.path.join(os.path.dirname(__file__), "taxonomy.yaml")
with open(TAXONOMY_PATH) as f:
    TAXONOMY = yaml.safe_load(f)

PATTERNS = {
    "EMAIL":          re.compile(r'\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b'),
    "PHONE":          re.compile(r'(\+91[\-\s]?)?[6-9]\d{9}|\+\d{1,3}[\s\-]?\(?\d{1,4}\)?[\s\-]?\d{3,4}[\s\-]?\d{4}'),
    "FINANCIAL_DATA": re.compile(r'\b(?:\d{4}[\s\-]?){3}\d{4}\b'),
    "NATIONAL_ID":    re.compile(r'\b[2-9]\d{3}\s\d{4}\s\d{4}\b|[A-Z]{5}\d{4}[A-Z]\b'),
    "DEVICE_ID":      re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b'),
}

FIELD_KEYWORDS = {
    "EMAIL":          ["email","mail","e_mail","user_email"],
    "PHONE":          ["phone","mobile","cell","contact_no","tel"],
    "FINANCIAL_DATA": ["card","credit","debit","account","cvv","payment","amount","transaction"],
    "NATIONAL_ID":    ["aadhaar","aadhar","pan","voter_id","passport","national_id","nid"],
    "LOCATION":       ["lat","lng","latitude","longitude","location","address","city","zip","pincode"],
    "HEALTH_DATA":    ["health","medical","diagnosis","prescription","disease","patient","symptoms","blood"],
    "DEVICE_ID":      ["ip","ip_address","device_id","mac","fingerprint","user_agent"],
    "USER_ID":        ["user_id","uid","account_id","customer_id"],
    "BEHAVIORAL":     ["query","search","history","browsing","session","clicks","page_view","event"],
}

def classify_field(fname, fval):
    detected = []
    fname_lower = str(fname).lower()
    fval_str = str(fval)
    for cat, kws in FIELD_KEYWORDS.items():
        if any(k in fname_lower for k in kws) and cat not in detected:
            detected.append(cat)
    for cat, pat in PATTERNS.items():
        if pat.search(fval_str) and cat not in detected:
            detected.append(cat)
    return detected

def classify_payload(payload, depth=0):
    if depth > 4 or not isinstance(payload, dict):
        return {}
    results = {}
    for key, value in payload.items():
        if isinstance(value, dict):
            for nk, nv in classify_payload(value, depth+1).items():
                results[f"{key}.{nk}"] = nv
        elif isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    for nk, nv in classify_payload(item, depth+1).items():
                        results[f"{key}[].{nk}"] = nv
        else:
            cats = classify_field(key, value)
            if cats:
                results[key] = cats
    return results

def get_regulation_info(category):
    info = TAXONOMY["categories"].get(category, {})
    return {
        "gdpr": info.get("gdpr_article", "Art. 4(1)"),
        "dpdp": info.get("dpdp_section", "Sec. 2(t)"),
        "sensitivity": info.get("sensitivity", "medium"),
        "score": info.get("score", 50),
    }

def get_all_categories(field_results):
    cats = set()
    for cats_list in field_results.values():
        cats.update(cats_list)
    return list(cats)

if __name__ == "__main__":
    test = {"user": {"email": "john@test.com", "phone": "+919876543210"}, "query": "blood pressure medication", "card": "4111 1111 1111 1111"}
    r = classify_payload(test)
    print("PII detected:")
    for field, cats in r.items():
        print(f"  {field}: {cats}")

def summarize(pii_fields: dict) -> dict:
    """Summarize PII classification results for proxy.py."""
    all_cats = set()
    for cats in pii_fields.values():
        all_cats.update(cats)
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    max_sens = "low"
    for cat in all_cats:
        info = TAXONOMY.get("categories", {}).get(cat, {})
        s = info.get("sensitivity", "low")
        if order.get(s, 0) > order.get(max_sens, 0):
            max_sens = s
    return {"field_count": len(pii_fields), "max_sensitivity": max_sens, "all_categories": list(all_cats)}
