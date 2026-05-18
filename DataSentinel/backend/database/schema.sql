CREATE TABLE IF NOT EXISTS flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_service TEXT NOT NULL,
    dst_host TEXT NOT NULL,
    dst_url TEXT NOT NULL,
    method TEXT DEFAULT 'POST',
    pii_fields TEXT DEFAULT '[]',
    pii_categories TEXT DEFAULT '[]',
    payload_snippet TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS violations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_service TEXT NOT NULL,
    dst_vendor TEXT NOT NULL,
    unauthorized_fields TEXT DEFAULT '[]',
    pii_categories TEXT DEFAULT '[]',
    gdpr_article TEXT DEFAULT '',
    dpdp_section TEXT DEFAULT '',
    regulation TEXT DEFAULT 'GDPR+DPDP',
    severity TEXT DEFAULT 'HIGH',
    remediation TEXT DEFAULT '',
    flow_id INTEGER,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS vendors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_host TEXT UNIQUE NOT NULL,
    tier TEXT DEFAULT '3rd party',
    authorized INTEGER DEFAULT 0,
    jurisdiction TEXT DEFAULT 'US',
    legal_basis_gdpr TEXT DEFAULT 'None',
    legal_basis_dpdp TEXT DEFAULT 'None',
    risk_score INTEGER DEFAULT 50,
    pii_sent TEXT DEFAULT '[]',
    unauthorized_pii TEXT DEFAULT '[]',
    last_seen TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
