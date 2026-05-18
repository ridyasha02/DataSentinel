#!/bin/bash
echo "╔══════════════════════════════════════════════╗"
echo "║     DataSentinel — Setup & Run Script        ║"
echo "╚══════════════════════════════════════════════╝"
echo ""

# 1. Install Python deps
echo "[1/4] Installing Python dependencies..."
pip install fastapi uvicorn pyyaml reportlab websockets python-multipart aiofiles --break-system-packages -q
echo "      ✓ Python dependencies installed"

# 2. Run simulator to seed data
echo "[2/4] Seeding demo data..."
cd backend
python -c "
import sys; sys.path.insert(0, '.')
from graph.store import init_db
from interceptor.simulator import run_simulation
init_db()
run_simulation(rounds=2, delay=0.05)
"
echo "      ✓ Demo data seeded"

# 3. Start backend
echo "[3/4] Starting FastAPI backend on port 8000..."
cd api
python server.py &
BACKEND_PID=$!
echo "      ✓ Backend started (PID $BACKEND_PID)"
sleep 2

# 4. Open dashboard
echo "[4/4] Opening dashboard..."
cd ../..
if command -v xdg-open &>/dev/null; then
    xdg-open datasentinel_dashboard.html
elif command -v open &>/dev/null; then
    open datasentinel_dashboard.html
else
    echo "      Open datasentinel_dashboard.html in your browser"
fi

echo ""
echo "═══════════════════════════════════════════════"
echo "  DataSentinel is running!"
echo "  Backend API : http://localhost:8000"
echo "  Dashboard   : open datasentinel_dashboard.html"
echo "  API Docs    : http://localhost:8000/docs"
echo "═══════════════════════════════════════════════"
echo ""
echo "Press Ctrl+C to stop."
wait $BACKEND_PID
