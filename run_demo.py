"""One command to run the whole SaKSI demo: log, 3 witnesses, 2 monitors, 5 departments, dashboard.

  python run_demo.py                       only this computer; data is kept in saksi-data/
  python run_demo.py --reset               start again with fresh data and new keys
  python run_demo.py --lan                 HTTPS on the local network, so a phone can scan (demo Wi-Fi only)
  python run_demo.py --separate-witnesses  run each witness as its own process
"""
from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import uvicorn

DATA = Path("saksi-data")
MARK = DATA / ".saksi-demo"


def lan_ip() -> str:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("192.0.2.1", 9))              # picks the network card; nothing is sent
        return s.getsockname()[0]


def make_cert(ip: str) -> tuple[str, str]:
    """Self-signed certificate: phone cameras only work on HTTPS pages."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "SaKSI demo")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
            .not_valid_after(now + dt.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ip)),
                                                        x509.DNSName("localhost")]), critical=False)
            .sign(key, hashes.SHA256()))
    c, k = DATA / "cert.pem", DATA / "cert-key.pem"
    c.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    k.touch(mode=0o600)
    k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption()))
    return str(c), str(k)


def start_witnesses() -> list[subprocess.Popen]:
    """Needs the log's public key first, so create the log key before the witnesses start."""
    from saksi.keys import KeyPair
    keyfile = DATA / "log-key.txt"
    if not keyfile.exists():
        keyfile.touch(mode=0o600)
        keyfile.write_text(KeyPair("log").private_b64())
    pub = KeyPair.from_private_b64("log", keyfile.read_text()).public_b64
    procs, env = [], []
    for name, port in (("Court", 9001), ("CAG", 9002), ("State-B", 9003)):
        procs.append(subprocess.Popen([sys.executable, "-m", "saksi.remote_witness", "--name", name, "--port",
                                       str(port), "--log-key", pub, "--data", str(DATA)]))
        env.append(f"{name}=http://127.0.0.1:{port}")
    for e in env:
        url = e.split("=", 1)[1] + "/key"
        for _ in range(50):
            try:
                urllib.request.urlopen(url, timeout=1).close()
                break
            except OSError:
                time.sleep(0.2)
        else:
            raise SystemExit(f"witness did not start: {url}")
    os.environ["SAKSI_WITNESSES"] = ",".join(env)
    os.environ["SAKSI_LOG_KEY"] = str(keyfile)
    return procs


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--reset", action="store_true")
    p.add_argument("--lan", action="store_true")
    p.add_argument("--separate-witnesses", action="store_true")
    p.add_argument("--port", type=int, default=8000)
    a = p.parse_args()
    if a.separate_witnesses:
        DATA = Path("saksi-data-separate")           # different witness keys, so a different log
        MARK = DATA / ".saksi-demo"
    if a.reset and MARK.exists():                    # only ever deletes a folder this script made
        shutil.rmtree(DATA)
    DATA.mkdir(exist_ok=True)
    MARK.touch()
    os.environ["SAKSI_DATA"] = str(DATA)
    procs = start_witnesses() if a.separate_witnesses else []
    host, tls, base = "127.0.0.1", {}, f"http://127.0.0.1:{a.port}"
    if a.lan:
        ip = lan_ip()
        cert, key = make_cert(ip)
        host, tls, base = "0.0.0.0", {"ssl_certfile": cert, "ssl_keyfile": key}, f"https://{ip}:{a.port}"
        print("LAN mode: anyone on this Wi-Fi can open the demo, including the attack buttons.")
    print(f"SaKSI running ->  dashboard: {base}   console: {base}/console.html   phone verifier: {base}/verify.html")
    try:
        uvicorn.run("server:app", host=host, port=a.port, **tls)
    finally:
        for pr in procs:
            pr.terminate()
