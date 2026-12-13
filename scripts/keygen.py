#!/usr/bin/env python3
"""Hold to Park: make a pairing key (32 random bytes, hex) shared by the phone and the car's verifier.
Keep it outside the repository.  Usage: keygen.py PATH"""
import hashlib
import os
import secrets
import sys

if len(sys.argv) != 2:
    sys.exit(__doc__)
path = sys.argv[1]
if os.path.exists(path):
    sys.exit("refusing to overwrite " + path)
key = secrets.token_bytes(32)
with open(path, "w") as f:
    f.write(key.hex() + "\n")
print("pairing key written to %s, fingerprint %s" % (path, hashlib.sha256(key).hexdigest()[:8]))
