import os
import subprocess
import sys
import venv
from pathlib import Path
import webbrowser
import time
import shutil
import sqlite3

ROOT = Path(__file__).resolve().parent
VENV_DIR = ROOT / ".venv"
PYTHON_EXE = VENV_DIR / "Scripts" / "python.exe"
REQUIREMENTS = ROOT / "requirements.txt"

def create_venv():
    if not VENV_DIR.exists():
        print("[+] Creating virtual environment (.venv)...")
        venv.EnvBuilder(with_pip=True).create(VENV_DIR)
    else:
        print("[+] .venv already exists, skipping creation.")

def install_requirements():
    print("[+] Upgrading pip...")
    subprocess.run([str(PYTHON_EXE), "-m", "pip", "install", "--upgrade", "pip"])

    print("[+] Installing requirements...")
    subprocess.run([str(PYTHON_EXE), "-m", "pip", "install", "-r", str(REQUIREMENTS)])


def reset_database():
    db = ROOT / "timefusion" / "backend" / "timefusion.db"

    if db.exists():
        db.unlink()
        print("[+] Removed existing database. A new database will be created.")
    else:
        print("[+] No existing database found — creating database.")

def start_server():
    print("[+] Starting TimeFusion backend on http://127.0.0.1:8001 ...")

    # open browser after slight delay
    def open_browser():
        time.sleep(2)
        print("[+] Opening dashboard in browser...")
        webbrowser.open("http://127.0.0.1:8001/")

    import threading
    threading.Thread(target=open_browser).start()

    subprocess.run([
        str(PYTHON_EXE), "-m", "uvicorn",
        "timefusion.backend.app.main:app",
        "--reload", "--port", "8001"
    ])

if __name__ == "__main__":
    print("=== TimeFusion Launcher ===")

    # 1. Create venv if missing
    create_venv()

    # 2. Install requirements
    install_requirements()

    # 3. Drop the fusion_windows table
    reset_database() 

    # 4. Start API server + dashboard
    start_server()