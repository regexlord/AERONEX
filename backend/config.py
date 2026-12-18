import os
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
DATA = Path(os.getenv("LOCALAPPDATA", str(BASE))) / "Aeronex-v010"
DATA.mkdir(parents=True, exist_ok=True)

FILES = DATA / "files"
FILES.mkdir(exist_ok=True)
