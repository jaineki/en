#!/usr/bin/env python3
"""
Code Vault - backend (server.py). No pip install needed, plain Python 3.

  python server.py          then open  http://127.0.0.1:8000
  python server.py 9000     use another port

Encrypts / decrypts HTML and JS with AES-256-GCM using a random secret key
saved in secret.key (created on first run, stays on YOUR computer only).
No password: only whoever holds secret.key can decrypt. The server listens on
127.0.0.1 only, so it is not reachable from other devices.
"""
import base64
import hmac
import json
import os
import struct
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# ---------- AES-256-GCM (pure Python fallback; uses 'cryptography' if present) ----------
def _xtime(a):
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def _make_sbox():
    sbox = [0] * 256
    p = q = 1
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= (q << 1) & 0xFF
        q ^= (q << 2) & 0xFF
        q ^= (q << 4) & 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q
        for k in range(1, 5):
            x ^= ((q << k) | (q >> (8 - k))) & 0xFF
        sbox[p] = x ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return sbox


_S = _make_sbox()
_T0, = ([],)
for _s in _S:
    _s2 = _xtime(_s)
    _T0.append((_s2 << 24) | (_s << 16) | (_s << 8) | (_s2 ^ _s))
_T1 = [((w >> 8) | ((w & 0xFF) << 24)) for w in _T0]
_T2 = [((w >> 16) | ((w & 0xFFFF) << 16)) for w in _T0]
_T3 = [((w >> 24) | ((w & 0xFFFFFF) << 8)) for w in _T0]


def _subword(t):
    return (_S[t >> 24] << 24) | (_S[(t >> 16) & 255] << 16) | (_S[(t >> 8) & 255] << 8) | _S[t & 255]


def _expand_key(key):
    w = list(struct.unpack(">8I", key))
    rcon = 1
    for i in range(8, 60):
        t = w[i - 1]
        if i % 8 == 0:
            t = _subword(((t << 8) | (t >> 24)) & 0xFFFFFFFF) ^ (rcon << 24)
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            t = _subword(t)
        w.append(w[i - 8] ^ t)
    return w


class _AES256:
    def __init__(self, key):
        self.rk = _expand_key(key)

    def enc(self, s0, s1, s2, s3):
        rk, S, T0, T1, T2, T3 = self.rk, _S, _T0, _T1, _T2, _T3
        s0 ^= rk[0]; s1 ^= rk[1]; s2 ^= rk[2]; s3 ^= rk[3]
        for k in range(4, 56, 4):
            t0 = T0[s0 >> 24] ^ T1[(s1 >> 16) & 255] ^ T2[(s2 >> 8) & 255] ^ T3[s3 & 255] ^ rk[k]
            t1 = T0[s1 >> 24] ^ T1[(s2 >> 16) & 255] ^ T2[(s3 >> 8) & 255] ^ T3[s0 & 255] ^ rk[k + 1]
            t2 = T0[s2 >> 24] ^ T1[(s3 >> 16) & 255] ^ T2[(s0 >> 8) & 255] ^ T3[s1 & 255] ^ rk[k + 2]
            t3 = T0[s3 >> 24] ^ T1[(s0 >> 16) & 255] ^ T2[(s1 >> 8) & 255] ^ T3[s2 & 255] ^ rk[k + 3]
            s0, s1, s2, s3 = t0, t1, t2, t3
        return (
            ((S[s0 >> 24] << 24) | (S[(s1 >> 16) & 255] << 16) | (S[(s2 >> 8) & 255] << 8) | S[s3 & 255]) ^ rk[56],
            ((S[s1 >> 24] << 24) | (S[(s2 >> 16) & 255] << 16) | (S[(s3 >> 8) & 255] << 8) | S[s0 & 255]) ^ rk[57],
            ((S[s2 >> 24] << 24) | (S[(s3 >> 16) & 255] << 16) | (S[(s0 >> 8) & 255] << 8) | S[s1 & 255]) ^ rk[58],
            ((S[s3 >> 24] << 24) | (S[(s0 >> 16) & 255] << 16) | (S[(s1 >> 8) & 255] << 8) | S[s2 & 255]) ^ rk[59],
        )


_R = 0xE1 << 120


def _mulx(v):
    return ((v >> 1) ^ _R) if (v & 1) else (v >> 1)


def _ghash(h_bytes, data):
    """GHASH of `data` (ciphertext, no AAD) incl. length block, 4-bit tables."""
    H = int.from_bytes(h_bytes, "big")
    t = [0] * 16
    t[8] = H
    t[4] = _mulx(t[8]); t[2] = _mulx(t[4]); t[1] = _mulx(t[2])
    for n in range(1, 16):
        acc = 0
        for bit in (8, 4, 2, 1):
            if n & bit:
                acc ^= t[bit]
        t[n] = acc
    red = []
    for r in range(16):
        v = r
        for _ in range(4):
            v = _mulx(v)
        red.append(v)

    y = 0
    blocks = [data[i:i + 16].ljust(16, b"\0") for i in range(0, len(data), 16)]
    blocks.append(struct.pack(">QQ", 0, len(data) * 8))
    for b in blocks:
        y ^= int.from_bytes(b, "big")
        z = 0
        for shift in range(0, 128, 4):
            z = (z >> 4) ^ red[z & 15] ^ t[(y >> shift) & 15]
        y = z
    return y.to_bytes(16, "big")


def _ctr_xor(aes, iv, data):
    w0, w1, w2 = struct.unpack(">3I", iv)
    n = len(data)
    ks = [struct.pack(">4I", *aes.enc(w0, w1, w2, (2 + i) & 0xFFFFFFFF)) for i in range((n + 15) // 16)]
    stream = b"".join(ks)[:n]
    return (int.from_bytes(data, "big") ^ int.from_bytes(stream, "big")).to_bytes(n, "big")


def _tag(aes, iv, ct):
    h = struct.pack(">4I", *aes.enc(0, 0, 0, 0))
    w0, w1, w2 = struct.unpack(">3I", iv)
    mask = struct.pack(">4I", *aes.enc(w0, w1, w2, 1))
    return bytes(a ^ b for a, b in zip(_ghash(h, ct), mask))


def _py_gcm_encrypt(key, iv, data):
    aes = _AES256(key)
    ct = _ctr_xor(aes, iv, data)
    return ct + _tag(aes, iv, ct)


def _py_gcm_decrypt(key, iv, blob):
    aes = _AES256(key)
    ct, tag = blob[:-16], blob[-16:]
    if not hmac.compare_digest(tag, _tag(aes, iv, ct)):
        raise ValueError("bad password or corrupted data")
    return _ctr_xor(aes, iv, ct)


try:  # faster path if the package happens to be installed
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM

    def _gcm_encrypt(key, iv, data):
        return _AESGCM(key).encrypt(iv, data, None)

    def _gcm_decrypt(key, iv, blob):
        return _AESGCM(key).decrypt(iv, blob, None)
except ImportError:
    _gcm_encrypt, _gcm_decrypt = _py_gcm_encrypt, _py_gcm_decrypt


# =====================================================================
#  Key handling: one random secret key, stored only on YOUR machine
# =====================================================================
HERE = Path(__file__).resolve().parent
KEY_FILE = HERE / "secret.key"
HOST = "127.0.0.1"  # local only: nobody else on the network can reach it
PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
MAGIC = {"html": "HTMLCRYPT1:", "js": "JSCRYPT1:"}
MAX_BYTES = 10 * 1024 * 1024


def load_key() -> bytes:
    if KEY_FILE.exists():
        key = KEY_FILE.read_bytes()
        if len(key) != 32:
            sys.exit("secret.key is damaged (must be exactly 32 bytes).")
        return key
    key = os.urandom(32)
    fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    print("Created a new secret.key. BACK IT UP and never upload it anywhere.")
    print("Lose it = encrypted text can never be opened again.\n")
    return key


KEY = load_key()


def encrypt(kind: str, text: str) -> str:
    iv = os.urandom(12)
    blob = _gcm_encrypt(KEY, iv, text.encode("utf-8"))
    return MAGIC[kind] + base64.b64encode(iv + blob).decode()


def decrypt(kind: str, token: str) -> str:
    token = "".join(token.split())
    if not token.startswith(MAGIC[kind]):
        raise ValueError(f"This is not encrypted {kind.upper()} text.")
    try:
        raw = base64.b64decode(token[len(MAGIC[kind]):], validate=True)
        return _gcm_decrypt(KEY, raw[:12], raw[12:]).decode("utf-8")
    except Exception:
        raise ValueError("Cannot decrypt: text is damaged or was made with a different secret.key.")


# =====================================================================
#  Tiny local web server (standard library only)
# =====================================================================
class Handler(BaseHTTPRequestHandler):
    server_version = "CodeVault"

    def _allowed(self) -> bool:
        # Blocks other websites / DNS-rebinding from talking to this local server.
        ok_hosts = {f"127.0.0.1:{PORT}", f"localhost:{PORT}"}
        if self.headers.get("Host", "") not in ok_hosts:
            return False
        origin = self.headers.get("Origin")
        return origin is None or origin in {f"http://{h}" for h in ok_hosts}

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj))

    def do_GET(self):
        if not self._allowed():
            return self._json(403, {"error": "Forbidden"})
        if self.path in ("/", "/index.html"):
            page = HERE / "index.html"
            if not page.is_file():
                return self._json(500, {"error": "index.html is missing next to server.py"})
            return self._send(200, page.read_bytes(), "text/html; charset=utf-8")
        self._json(404, {"error": "Not found"})

    def do_POST(self):
        if not self._allowed():
            return self._json(403, {"error": "Forbidden"})
        if self.path not in ("/api/encrypt", "/api/decrypt"):
            return self._json(404, {"error": "Not found"})
        try:
            length = int(self.headers.get("Content-Length", 0))
            if length > MAX_BYTES:
                return self._json(413, {"error": "Too large (max 10 MB)"})
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            kind, text = payload.get("kind"), payload.get("text", "")
            if kind not in MAGIC or not isinstance(text, str):
                return self._json(400, {"error": "Bad request"})
            fn = encrypt if self.path == "/api/encrypt" else decrypt
            return self._json(200, {"result": fn(kind, text)})
        except ValueError as e:
            return self._json(400, {"error": str(e)})
        except Exception:
            return self._json(500, {"error": "Server error"})

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Code Vault running ->  http://127.0.0.1:{PORT}   (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
