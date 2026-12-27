r"""Start the Streamlit dashboard (the API must already be running).

    python scripts\run_dashboard.py
Opens http://localhost:8501
"""
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
app = ROOT / "src" / "cybersentinel" / "dashboard" / "app.py"
env = dict(os.environ, PYTHONPATH=str(ROOT / "src"))
subprocess.run([sys.executable, "-m", "streamlit", "run", str(app), "--server.port", "8501",
                "--browser.gatherUsageStats", "false"], env=env, check=False)
