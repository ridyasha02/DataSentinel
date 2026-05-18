"""
DataSentinel FastAPI Server — Complete Version
/api/flow endpoint connects ShopIndia UI to the real pipeline.
"""
import sys, os, json
from datetime import datetime
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from pydantic import BaseModel
from typing import Optional
import uvicorn

from graph.store import (init_db, get_stats, get_all_violations, get_all_vendors,
                          get_all_flows, get_graph_data, insert_flow, insert_violation,
                          upsert_vendor)
from classifier.pii_engine import classify_payload, get_all_categories
from policy.engine import evaluate_flow, get_authorized_flow
from reports.pdf_generator import generate_report

app = FastAPI(title="DataSentinel API", version="1.0.0",
              description="DBOM Privacy Intelligence — GDPR + DPDP Act 2023")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True,
                   allow_methods=["*"], allow_headers=["*"])

class ConnectionManager:
    def __init__(self): self.active = []
    async def connect(self, ws):
        await ws.accept(); self.active.append(ws)
    def disconnect(self, ws):
        if ws in self.active: self.active.remove(ws)
    async def broadcast(self, data):
        dead = []
        for ws in self.active:
            try: await ws.send_json(data)
            except: dead.append(ws)
        for ws in dead: self.disconnect(ws)

manager = ConnectionManager()

class FlowRequest(BaseModel):
    src_service: str
    dst_host: str
    payload: dict
    dst_url: Optional[str] = ""
    method: Optional[str] = "POST"

@app.on_event("startup")
def startup():
    init_db()
    print("\n DataSentinel running on http://localhost:8000")
    print(" API Docs  : http://localhost:8000/docs")
    print(" ShopIndia : open ShopIndia_DataSentinel.html\n")

@app.get("/")
def root():
    return {"tool":"DataSentinel","version":"1.0.0",
            "main_endpoint":"POST /api/flow  <- ShopIndia connects here",
            "docs":"http://localhost:8000/docs"}

# ══ MAIN ENDPOINT — ShopIndia sends every user action here ══════════
@app.post("/api/flow", tags=["core"])
async def api_flow(req: FlowRequest):
    """
    Receives one flow from ShopIndia UI.
    Runs: classify PII → evaluate policy → store → broadcast WebSocket.
    """
    pii_fields = classify_payload(req.payload)
    all_cats   = get_all_categories(pii_fields)

    fid = insert_flow({
        "timestamp":       datetime.utcnow().isoformat(),
        "src_service":     req.src_service,
        "dst_host":        req.dst_host,
        "dst_url":         req.dst_url or f"https://{req.dst_host}",
        "method":          req.method,
        "pii_fields":      list(pii_fields.keys()),
        "pii_categories":  all_cats,
        "payload_snippet": json.dumps(req.payload)[:300],
    })

    violations  = evaluate_flow(req.src_service, req.dst_host, pii_fields)
    auth_flow   = get_authorized_flow(req.src_service, req.dst_host)
    unauth_cats = set()

    for v in violations:
        unauth_cats.update(v.get("pii_categories", []))
        insert_violation(v, fid)
        await manager.broadcast({"type": "violation", "data": v})

    upsert_vendor(req.dst_host, set(all_cats), unauth_cats, auth_flow)
    await manager.broadcast({"type": "stats", "data": get_stats()})

    return {
        "flow_id":         fid,
        "src_service":     req.src_service,
        "dst_host":        req.dst_host,
        "pii_detected":    all_cats,
        "pii_fields":      pii_fields,
        "violations":      violations,
        "compliant":       len(violations) == 0,
        "violation_count": len(violations),
        "stats":           get_stats()
    }

@app.get("/api/stats")
def api_stats(): return get_stats()

@app.get("/api/violations")
def api_violations(severity: str = None, vendor: str = None, limit: int = 200):
    rows = get_all_violations()
    if severity: rows = [r for r in rows if r.get("severity","").upper() == severity.upper()]
    if vendor:   rows = [r for r in rows if vendor.lower() in r.get("dst_vendor","").lower()]
    return rows[:limit]

@app.get("/api/vendors")
def api_vendors(): return get_all_vendors()

@app.get("/api/flows")
def api_flows(limit: int = 200): return get_all_flows()[:limit]

@app.get("/api/graph")
def api_graph(): return get_graph_data()

@app.post("/api/simulate")
async def api_simulate(count: int = 4):
    import random
    try:
        from interceptor.simulator import SAMPLE_FLOWS
        flows_to_run = random.sample(SAMPLE_FLOWS, min(count, len(SAMPLE_FLOWS)))
    except Exception as e:
        return {"error": str(e)}

    new_viols = []
    for fd in flows_to_run:
        src, dst, payload = fd["src_service"], fd["dst_host"], fd["payload"]
        pii_fields = classify_payload(payload)
        all_cats   = get_all_categories(pii_fields)
        fid = insert_flow({"timestamp":datetime.utcnow().isoformat(),"src_service":src,
                            "dst_host":dst,"dst_url":fd.get("dst_url",""),"method":fd.get("method","POST"),
                            "pii_fields":list(pii_fields.keys()),"pii_categories":all_cats,
                            "payload_snippet":json.dumps(payload)[:300]})
        violations  = evaluate_flow(src, dst, pii_fields)
        auth_flow   = get_authorized_flow(src, dst)
        unauth_cats = set()
        for v in violations:
            unauth_cats.update(v.get("pii_categories", []))
            insert_violation(v, fid); new_viols.append(v)
            await manager.broadcast({"type": "violation", "data": v})
        upsert_vendor(dst, set(all_cats), unauth_cats, auth_flow)

    await manager.broadcast({"type": "stats", "data": get_stats()})
    return {"simulated_flows": len(flows_to_run), "new_violations": len(new_viols), "stats": get_stats()}

@app.delete("/api/reset")
def api_reset():
    import sqlite3; from graph.store import DB_PATH
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM flows"); conn.execute("DELETE FROM violations")
    conn.execute("DELETE FROM vendors"); conn.commit(); conn.close()
    return {"message": "All data cleared."}

@app.get("/api/report/pdf")
def api_pdf():
    out = "/tmp/ds_report.pdf"
    generate_report(get_stats(), get_all_violations(), get_all_vendors(), out)
    return FileResponse(out, media_type="application/pdf",
                        filename=f"DataSentinel_DBOM_{datetime.now().strftime('%Y%m%d_%H%M')}.pdf")

@app.websocket("/ws/violations")
async def ws_violations(websocket: WebSocket):
    await manager.connect(websocket)
    await websocket.send_json({"type": "connected", "stats": get_stats()})
    try:
        while True:
            data = await websocket.receive_text()
            if data == "ping": await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        manager.disconnect(websocket)

if __name__ == "__main__":
    uvicorn.run("server:app", host="0.0.0.0", port=8000, reload=True, log_level="info")
