"""Sign Windows PE files on the Fedora host. Also used by NSIS !uninstfinalize."""

import getpass
import hashlib
import os
from pathlib import Path
import re
import subprocess
import sys
import warnings

# https://github.com/ebourg/jsign/releases/download/7.6/jsign-7.6.jar
JSIGN_SHA256 = "6cf58aa080e7ff82656f320cff8d4a3bff30408df8766806dcba3740dd839fa5"


def required(name):
    value = os.getenv(name)
    if not value:
        raise SystemExit(f"Set {name} as described in docs/windows-release.md")
    return value


def fingerprint():
    value = required("HARICA_SHA256").replace(":", "")
    if not re.fullmatch("[0-9a-fA-F]{64}", value):
        raise SystemExit("HARICA_SHA256 must be the certificate SHA-256 fingerprint")
    return value


def verify(file):
    args = ["osslsigncode", "verify", "-require-leaf-hash", "sha256:" + fingerprint()]
    for var, option in (("AUTHENTICODE_CA", "-CAfile"), ("TSA_CA", "-TSA-CAfile")):
        if os.getenv(var):
            args.extend([option, os.environ[var]])
    result = subprocess.run(args + ["-in", file], stdout=subprocess.PIPE, text=True)
    lines = result.stdout.splitlines()
    if (
        result.returncode
        or "Timestamp Server Signature verification: ok" not in lines
        or "Number of verified signatures: 1" not in lines
    ):
        raise SystemExit(f"{result.stdout}\nSignature or timestamp check failed for {file}")
    print(f"Verified signature and timestamp for {file}", flush=True)


def sign(files):
    jar = Path(required("JSIGN_JAR"))
    if hashlib.sha256(jar.read_bytes()).hexdigest() != JSIGN_SHA256:
        raise SystemExit("Expected the pinned Jsign 7.6 JAR")
    fingerprint()
    args = ["java", "-jar", jar]
    if os.getenv("HARICA_PKCS11"):
        args.extend(["--storetype", "PKCS11", "--keystore", os.environ["HARICA_PKCS11"]])
    else:
        args.extend(["--storetype", "ETOKEN"])
    if os.getenv("HARICA_CHAIN"):
        args.extend(["--certfile", os.environ["HARICA_CHAIN"]])
    args.extend([
        "--alias", required("HARICA_ALIAS"), "--storepass", "env:HARICA_PIN",
        "--alg", "SHA-256", "--tsmode", "RFC3161", "--tsaurl", required("TSA_URL"),
        "--name", "ManualBox", "--url", "https://github.com/kushaldas/manualbox",
    ])
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        pin = getpass.getpass(f"Token PIN for {', '.join(map(str, files))}: ")
    if not pin:
        raise SystemExit("Empty PIN")
    try:
        subprocess.run(args + list(files), env=dict(os.environ, HARICA_PIN=pin), check=True)
    finally:
        del pin
    for file in files:
        verify(file)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit("Usage: sign.py FILE [FILE ...]")
    sign([Path(arg).resolve(strict=True) for arg in sys.argv[1:]])
