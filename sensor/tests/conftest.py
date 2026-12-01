import sys
from pathlib import Path

# Ensure standalone sensor package is importable without backend dependencies
SENSOR_DIR = str(Path(__file__).resolve().parents[1])
if SENSOR_DIR not in sys.path:
    sys.path.insert(0, SENSOR_DIR)
