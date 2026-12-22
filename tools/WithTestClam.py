"""Run the given local test command with a private ClamAV fixture and a harmless test-only marker."""
import hashlib
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

if len(sys.argv) < 2:
    raise SystemExit("Supply the test command as arguments.")
with tempfile.TemporaryDirectory(prefix="aade-clam-") as folder:
    root = Path(folder)
    db = root / "db"
    db.mkdir()
    (root / "certs").mkdir()
    sample = b"AADE harmless scanner integration marker 2026"
    (db / "fixture.hsb").write_text(f"{hashlib.sha256(sample).hexdigest()}:{len(sample)}:AADE.Harmless.Test\n")
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    conf = root / "clamd.conf"
    conf.write_text(f"""Foreground yes
DatabaseDirectory {db}
CVDCertsDirectory {root / "certs"}
TCPAddr 127.0.0.1
TCPSocket {port}
TemporaryDirectory {root}
AlertExceedsMax yes
MaxFileSize 8M
MaxScanSize 32M
StreamMaxLength 8M
""")
    daemon = subprocess.Popen([os.environ.get("CLAMD", "clamd"), "--config-file=" + str(conf)])
    try:
        for _ in range(100):
            if daemon.poll() is not None:
                raise RuntimeError("Test daemon exited during startup")
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1) as sock:
                    sock.sendall(b"zPING\0")
                    if sock.makefile("rb").read(5) == b"PONG\0":
                        break
            except OSError:
                pass
            time.sleep(.1)
        else:
            raise RuntimeError("Test daemon did not become ready")
        env = dict(os.environ, AADE_TEST_CLAMD_PORT=str(port))
        subprocess.run(sys.argv[1:], env=env, check=True)
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=10)
        except subprocess.TimeoutExpired:
            daemon.kill()
            daemon.wait()
