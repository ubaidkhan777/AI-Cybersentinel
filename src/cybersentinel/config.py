"""Central configuration. Values here come from the project proposal unless noted."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = ROOT / "data"
MODEL_DIR = ROOT / "models"
DB_PATH = ROOT / "cybersentinel.db"

# Flow manager
FLOW_IDLE_TIMEOUT_S = 15
FLOW_ACTIVE_TIMEOUT_S = 60
MAX_ACTIVE_FLOWS = 20_000

# Risk score: R = 100 * (0.5*P + 0.3*A + 0.2*B)   (tune on validation results)
W_CLASSIFIER = 0.5
W_ANOMALY = 0.3
W_BEHAVIOR = 0.2

# Severity bands on the 0-100 risk score.
# Medium starts at 50 (initially 40): in two normal-use sessions (~34,000 and 1,444 flows) every
# benign flow that crossed 40 scored between 40.3 and 48.7, while sampled attack traffic scored 60+.
# Re-check with a fresh normal-use session and the real Nmap tests before changing it again.
SEVERITY_BANDS = [(0, "Low"), (50, "Medium"), (65, "High"), (85, "Critical")]

# Design decision (not in the proposal formula): strong multi-flow behavioral evidence
# (e.g. a 30-port scan) is never rated below High, even if the per-flow models are unsure.
# Set B_FLOOR_THRESHOLD above 1.0 to disable.
B_FLOOR_THRESHOLD = 0.8
B_FLOOR_SCORE = 65.0

# Behavioral rules: rolling window per source IP, (start_count, full_score_count)
BEHAVIOR_WINDOW_S = 30.0
VSCAN = (10, 30)      # distinct ports probed on ONE target host
HSWEEP = (40, 100)    # distinct hosts probed on ONE port
FLOOD = (100, 300)    # flows to the same host:port

# Incidents
INCIDENT_MERGE_WINDOW_S = 60.0   # repeated alerts for the same source/target merge into one incident
MAX_STORED_FLOWS = 20_000        # recent-flow history kept in SQLite
