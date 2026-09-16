r"""
Visual Analysis in Threat Detection System (VSTD) - Root Application Launcher
Automatically detects environment and runs app.py from VisualThreatDashboard directory.

Commands to start:
  Windows:     .\venv\Scripts\python.exe app.py
  Linux/macOS: ./venv/bin/python app.py
"""

import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent
SUB_DIR = ROOT_DIR / "VisualThreatDashboard"

if str(SUB_DIR) not in sys.path:
    sys.path.insert(0, str(SUB_DIR))
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

# Change current working directory to VisualThreatDashboard if app.py exists there
if (SUB_DIR / "app.py").exists():
    os.chdir(SUB_DIR)
    sys.argv[0] = str(SUB_DIR / "app.py")
    exec(open(SUB_DIR / "app.py").read(), {'__name__': '__main__', '__file__': str(SUB_DIR / "app.py")})
