#!/usr/bin/env python3
"""Downloads Ubiquiti's UniFi OS Server installers (850 MB each), checks them,
and gives the container image inside each to `docker load`: uosserver:0.0.54
is 5.0.6, uosserver:0.0.56 is 5.0.8. The installers aren't run."""
import hashlib, shutil, subprocess, tempfile, urllib.request, zipfile

BASE = "https://fw-download.ubnt.com/data/unifi-os-server/"
INSTALLERS = [  # for arm64; the amd64 ones, and other versions, are on https://ui.com/download/releases/unifi-os-server
    ("uosserver:0.0.54", "df5b-linux-arm64-5.0.6-f35e944c-f4b6-4190-93a8-be61b96c58f4.6-arm64",
     "68a0a283a835b528fe40791aadfd5ccd518e051907566923757f6c5b2febcd08"),
    ("uosserver:0.0.56", "5bdb-linux-arm64-5.0.8-a217d9c7-425d-4d05-847d-4122ff8edb2f.8-arm64",
     "defe1e14bf84bd573ebbe2c96f015a9aed203e421df468705efcf42df8799a94"),
]
for image, name, want in INSTALLERS:
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode == 0:
        print(image, "is loaded")
        continue
    with tempfile.TemporaryFile() as f:
        digest = hashlib.sha256()
        with urllib.request.urlopen(BASE + name) as r:
            while block := r.read(1 << 20):
                digest.update(block)
                f.write(block)
        if digest.hexdigest() != want:
            raise SystemExit(f"{name}: not the file expected (SHA-256 {digest.hexdigest()})")
        load = subprocess.Popen(["docker", "load"], stdin=subprocess.PIPE)
        with zipfile.ZipFile(f).open("image.tar") as tar:  # a zip, after the installer's own program
            shutil.copyfileobj(tar, load.stdin, 1 << 20)
        load.stdin.close()
        if load.wait():
            raise SystemExit(f"docker load failed for {image}")
