"""
DataSentinel SQLite Store — fixed version
"""
import sqlite3, json, os
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "..", "database", "datasentinel.db")
SCHEMA_PATH = os.path.join(os.path.dirname(__file__), "..", "database", "schema.sql")

def get_conn():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = get_conn()
    with open(SCHEMA_PATH) as f:
        conn.executescript(f.read())
    conn.commit()
    conn.close()

def insert_flow(flow: dict) -> int:
    conn = get_conn()
    cur = conn.execute("""
        INSERT INTO flows (timestamp, src_service, dst_host, dst_url, method, pii_fields, pii_categories, payload_snippet)
        VALUES (?,?,?,?,?,?,?,?)
    """, (
        flow.get("timestamp", datetime.utcnow().isoformat()),
        flow.get("src_service", "unknown"),
        flow.get("dst_host", ""),
        flow.get("dst_url", ""),
        flow.get("method", "POST"),
        json.dumps(flow.get("pii_fields", [])),
        json.dumps(flow.get("pii_categories", [])),
        flow.get("payload_snippet", "")[:500],
    ))
    conn.commit()
    fid = cur.lastrowid
    conn.close()
    return fid

def insert_violation(v: dict, flow_id: int = None):
    conn = get_conn()
    conn.execute("""
        INSERT INTO violations (timestamp, src_service, dst_vendor, unauthorized_fields,
            pii_categories, gdpr_article, dpdp_section, regulation, severity, remediation, flow_id)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)
    """, (
        v.get("timestamp", datetime.utcnow().isoformat()),
        v["src_service"], v["dst_vendor"],
        json.dumps(v.get("unauthorized_fields", [])),
        json.dumps(v.get("pii_categories", [])),
        v.get("gdpr_article", ""),
        v.get("dpdp_section", ""),
        v.get("regulation", "GDPR + DPDP Act 2023"),
        v.get("severity", "HIGH"),
        v.get("remediation", ""),
        flow_id,
    ))
    conn.commit()
    conn.close()

def upsert_vendor(host, pii_cats, unauthorized_cats, auth_flow):
    conn = get_conn()
    existing = conn.execute("SELECT * FROM vendors WHERE vendor_host=?", (host,)).fetchone()
    # Calculate risk score based on highest sensitivity of unauthorized categories
    SENS = {"CRITICAL": 90, "HIGH": 70, "MEDIUM": 50, "LOW": 20}
    from classifier.pii_engine import get_regulation_info
    risk = 15
    for cat in unauthorized_cats:
        info = get_regulation_info(cat)
        cat_score = info.get("score", 50)
        if cat_score > risk:
            risk = cat_score
    authorized = 1 if auth_flow and not unauthorized_cats else 0
    if existing:
        existing_pii   = set(json.loads(existing["pii_sent"]))
        existing_unauth = set(json.loads(existing["unauthorized_pii"]))
        existing_pii.update(pii_cats)
        existing_unauth.update(unauthorized_cats)
        conn.execute("""
            UPDATE vendors SET pii_sent=?, unauthorized_pii=?, risk_score=?, authorized=?, last_seen=?
            WHERE vendor_host=?
        """, (json.dumps(list(existing_pii)), json.dumps(list(existing_unauth)),
              risk, authorized, datetime.utcnow().isoformat(), host))
    else:
        tier  = "1st party" if auth_flow else "3rd party"
        juris = auth_flow.get("jurisdiction", "US") if auth_flow else "US"
        gb    = auth_flow.get("gdpr_legal_basis", "None") if auth_flow else "None"
        db    = auth_flow.get("dpdp_legal_basis", "None") if auth_flow else "None"
        conn.execute("""
            INSERT INTO vendors (vendor_host, tier, authorized, jurisdiction, legal_basis_gdpr,
                legal_basis_dpdp, risk_score, pii_sent, unauthorized_pii, last_seen)
            VALUES (?,?,?,?,?,?,?,?,?,?)
        """, (host, tier, authorized, juris, gb, db, risk,
              json.dumps(list(pii_cats)), json.dumps(list(unauthorized_cats)),
              datetime.utcnow().isoformat()))
    conn.commit()
    conn.close()

def _row_to_dict(row):
    """Convert sqlite3.Row to dict safely."""
    return dict(row) if row else {}

def _parse_json_fields(rows, fields):
    result = []
    for r in rows:
        d = dict(r)
        for f in fields:
            if isinstance(d.get(f), str):
                try: d[f] = json.loads(d[f])
                except: d[f] = []
        result.append(d)
    return result

def get_all_violations():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM violations ORDER BY created_at DESC").fetchall()
    conn.close()
    return _parse_json_fields(rows, ["unauthorized_fields", "pii_categories"])

def get_all_vendors():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM vendors ORDER BY risk_score DESC").fetchall()
    conn.close()
    return _parse_json_fields(rows, ["pii_sent", "unauthorized_pii"])

def get_all_flows():
    conn = get_conn()
    rows = conn.execute("SELECT * FROM flows ORDER BY created_at DESC LIMIT 200").fetchall()
    conn.close()
    return _parse_json_fields(rows, ["pii_fields", "pii_categories"])

def get_stats():
    conn = get_conn()
    flows     = conn.execute("SELECT COUNT(*) as c FROM flows").fetchone()["c"]
    violations = conn.execute("SELECT COUNT(*) as c FROM violations").fetchone()["c"]
    critical  = conn.execute("SELECT COUNT(*) as c FROM violations WHERE severity='CRITICAL'").fetchone()["c"]
    vendors   = conn.execute("SELECT COUNT(*) as c FROM vendors").fetchone()["c"]
    unauth    = conn.execute("SELECT COUNT(*) as c FROM vendors WHERE authorized=0 AND unauthorized_pii != '[]'").fetchone()["c"]
    conn.close()
    return {"total_flows": flows, "total_violations": violations,
            "critical_violations": critical, "total_vendors": vendors,
            "unauthorized_vendors": unauth}

def get_graph_data():
    conn = get_conn()
    flows   = conn.execute("SELECT src_service, dst_host, pii_categories FROM flows").fetchall()
    vendors = conn.execute("SELECT vendor_host, authorized, risk_score FROM vendors").fetchall()
    viol_rows = conn.execute("SELECT src_service, dst_vendor FROM violations").fetchall()
    conn.close()

    vendor_map     = {v["vendor_host"]: dict(v) for v in vendors}
    violation_edges = {(vr["src_service"], vr["dst_vendor"]) for vr in viol_rows}

    nodes = {}
    links = []

    # Internal services
    for row in flows:
        svc = row["src_service"]
        if svc not in nodes:
            nodes[svc] = {"id": svc, "type": "internal", "label": svc}

    # Vendors
    for row in flows:
        dst = row["dst_host"]
        if dst not in nodes:
            v = vendor_map.get(dst, {})
            vtype = "authorized" if v.get("authorized", 0) else "unauthorized"
            nodes[dst] = {"id": dst, "type": vtype, "label": dst, "risk": v.get("risk_score", 50)}
        edge_key = (row["src_service"], dst)
        if not any(l["source"] == row["src_service"] and l["target"] == dst for l in links):
            links.append({"source": row["src_service"], "target": dst,
                          "violation": edge_key in violation_edges})

    return {"nodes": list(nodes.values()), "links": links}
