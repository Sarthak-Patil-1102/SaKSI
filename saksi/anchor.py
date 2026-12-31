"""Public timestamp: fix a checkpoint in time even if every witness colludes.

  python -m saksi.anchor --url http://127.0.0.1:8000

Saves the current checkpoint note in anchors/. If the OpenTimestamps client is installed
(pip install opentimestamps-client) it also runs `ots stamp`, which sends ONLY the file's hash to public
calendars. Without it, publish the printed SHA-256 anywhere public, such as a gazette or a newspaper.
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path


def save(note: str, folder: str = "anchors") -> tuple[Path, str]:
    out = Path(folder)
    out.mkdir(exist_ok=True)
    f = out / f"checkpoint-{time.strftime('%Y%m%d-%H%M%S')}.txt"
    f.write_text(note, encoding="utf-8")
    return f, hashlib.sha256(note.encode()).hexdigest()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://127.0.0.1:8000")
    text = urllib.request.urlopen(p.parse_args().url + "/api/checkpoint.txt", timeout=5).read().decode()
    file, digest = save(text)
    print(f"{file}\nSHA-256 {digest}")
    if shutil.which("ots"):
        subprocess.run(["ots", "stamp", str(file)], check=True)
    else:
        print("OpenTimestamps client not installed: publish the hash above instead.")
