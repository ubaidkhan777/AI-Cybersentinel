# CyberSentinel AI

Real-time network intrusion detection with live packet capture, Random Forest +
Isolation Forest + behavioral rules, SHAP explanations, FastAPI and Streamlit.

## Phase 1 setup (Windows 11)

1. Install **Python 3.11** (tick "Add to PATH").
2. Install **Npcap** from https://npcap.com and tick
   **"Install Npcap in WinPcap API-compatible Mode"**.
3. In PowerShell, inside this folder:
   ```powershell
   py -3.11 -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```
   If activation is blocked: `Set-ExecutionPolicy -Scope Process Bypass`
4. Verify interfaces:  `python scripts/check_interfaces.py`
5. Verify capture (open PowerShell **as Administrator**, activate the venv):
   `python scripts/capture_test.py --iface "Wi-Fi" --count 20`
6. Run tests: `pytest`

## Layout
```
src/cybersentinel/
  capture/    packet capture (Scapy, metadata only)
  flow/       bidirectional flow manager + 14 features
  ml/         CICIDS2017 preprocessing, training, inference
  risk/       risk score + behavioral rules + SHAP
  db/         SQLite incident repository
  api/        FastAPI backend
  dashboard/  Streamlit app
scripts/      phase check scripts
data/raw/     put CICIDS2017 CSVs here (git-ignored)
models/       saved models + feature order (git-ignored)
```

## Phases
1. Setup + interface discovery  <- you are here
2. Capture + flow manager
3. CICIDS2017 preprocessing (14-feature schema)
4. Train/evaluate RF + Isolation Forest
5. Risk engine, SHAP, SQLite, FastAPI
6. Streamlit dashboard + lab attack tests
