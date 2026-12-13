"""Independent cross-check of tests/golden/kw-protocol/v1.json and v2.json.

Re-implements the protocol v1 encodings (docs/design/team-sync.md) from the design
document with *different* libraries: `cryptography` (Ed25519, X25519, HKDF,
ChaCha20-Poly1305), PyNaCl/libsodium (XChaCha20-Poly1305 envelopes) and a from-scratch
RFC 9180 HPKE (base mode, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305).

Usage (in a throwaway virtualenv):
    pip install cryptography pynacl
    python tools/crosscheck/verify_protocol_golden.py        # protocol 2
    python tools/crosscheck/verify_protocol_golden.py 1      # protocol 1

Protocol 2 (security audit 2026-11) adds the log head (`head`, hash of entry `atSeq`)
to the signed bytes of grants and records (domains `keyway/v2/...`) and the genesis
anchor (first 16 bytes of entry 0's hash) to `KWI2` invite codes.
"""

import hashlib
import json
import struct
import sys
from pathlib import Path

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt

VERSION = int(sys.argv[1]) if len(sys.argv) > 1 else 2
GOLDEN = Path(__file__).resolve().parents[2] / f"tests/golden/kw-protocol/v{VERSION}.json"
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
ROLE = {"viewer": 1, "editor": 2, "organiser": 3, "admin": 4}
h = bytes.fromhex


# ------------------------------------------------------------------ helpers (spec)

def ad(purpose: str, *components: bytes) -> bytes:
    out = b""
    for part in (purpose.encode(), *components):
        out += struct.pack("<I", len(part)) + part
    return out


def hkdf(ikm: bytes, info: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info.encode()).derive(ikm)


def open_envelope(key: bytes, assoc: bytes, env: bytes) -> bytes:
    assert env[0] == 1 and env[1] == 1, "unexpected envelope header"
    return crypto_aead_xchacha20poly1305_ietf_decrypt(env[26:], env[:2] + assoc, env[2:26], key)


def raw(public) -> bytes:
    return public.public_bytes(Encoding.Raw, PublicFormat.Raw)


# ------------------------------------------------------------------ RFC 9180 HPKE

def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    mac = hmac.HMAC(salt or b"\x00" * 32, hashes.SHA256())
    mac.update(ikm)
    return mac.finalize()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out, block, i = b"", b"", 1
    while len(out) < length:
        mac = hmac.HMAC(prk, hashes.SHA256())
        mac.update(block + info + bytes([i]))
        block = mac.finalize()
        out += block
        i += 1
    return out[:length]


KEM_SUITE = b"KEM" + struct.pack(">H", 0x0020)
HPKE_SUITE = b"HPKE" + struct.pack(">HHH", 0x0020, 0x0001, 0x0003)


def labeled_extract(suite: bytes, salt: bytes, label: str, ikm: bytes) -> bytes:
    return hkdf_extract(salt, b"HPKE-v1" + suite + label.encode() + ikm)


def labeled_expand(suite: bytes, prk: bytes, label: str, info: bytes, length: int) -> bytes:
    return hkdf_expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite + label.encode() + info, length)


def derive_keypair(ikm: bytes):
    prk = labeled_extract(KEM_SUITE, b"", "dkp_prk", ikm)
    sk = X25519PrivateKey.from_private_bytes(labeled_expand(KEM_SUITE, prk, "sk", b"", 32))
    return sk, raw(sk.public_key())


def hpke_open(sk, pk_r: bytes, sealed: bytes, info: bytes, aad: bytes) -> bytes:
    enc, ct = sealed[:32], sealed[32:]
    dh = sk.exchange(X25519PublicKey.from_public_bytes(enc))
    prk = labeled_extract(KEM_SUITE, b"", "eae_prk", dh)
    shared = labeled_expand(KEM_SUITE, prk, "shared_secret", enc + pk_r, 32)
    psk_id_hash = labeled_extract(HPKE_SUITE, b"", "psk_id_hash", b"")
    info_hash = labeled_extract(HPKE_SUITE, b"", "info_hash", info)
    context = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(HPKE_SUITE, shared, "secret", b"")
    key = labeled_expand(HPKE_SUITE, secret, "key", context, 32)
    nonce = labeled_expand(HPKE_SUITE, secret, "base_nonce", context, 12)
    return ChaCha20Poly1305(key).decrypt(nonce, ct, aad)


# ------------------------------------------------------------------ protocol encodings

def user_id(sign_pk: bytes) -> bytes:
    return hashlib.sha256(ad("keyway/v1/user-id", sign_pk)).digest()[:16]


def identity(sign_seed: bytes, enc_seed: bytes):
    sign = Ed25519PrivateKey.from_private_bytes(sign_seed)
    enc_sk, enc_pk = derive_keypair(enc_seed)
    return raw(sign.public_key()), enc_sk, enc_pk


def keys_canon(k: dict) -> bytes:
    return h(k["sign"]) + h(k["enc"])


def scope_canon(s: dict) -> bytes:
    tag = {"all": 1, "allExcept": 2, "only": 3}[s["kind"]]
    return bytes([tag]) + b"".join(sorted(h(u) for u in s.get("units", [])))


def op_canon(op: dict) -> bytes:
    kind = op["op"]
    if kind == "genesis":
        # Protocol 2 (R1-3) appends the key commitment; v1 entries have none.
        extra = [h(op["commitment"])] if "commitment" in op else []
        return ad("genesis", keys_canon(op["creator"]), *extra)
    if kind == "addUnit":
        extra = [h(op["commitment"])] if "commitment" in op else []
        return ad("add-unit", h(op["unit"]), *extra)
    if kind == "invite":
        return ad("invite", h(op["invite"]), keys_canon(op["keys"]), __import__("base64").b64decode(op["label"]),
                  bytes([ROLE[op["role"]]]), scope_canon(op["scope"]), struct.pack("<q", op["expires"]))
    if kind == "join":
        return ad("join", h(op["invite"]), keys_canon(op["member"]))
    raise ValueError(f"op not covered by the vectors: {kind}")


def verify(pk: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except Exception:  # noqa: BLE001 - any failure is a failed check
        return False


def b32decode(text: str) -> bytes:
    bits = "".join(f"{ALPHABET.index(c):05b}" for c in text)
    usable = len(bits) - len(bits) % 8
    return bytes(int(bits[i:i + 8], 2) for i in range(0, usable, 8))


def main() -> int:
    from base64 import b64decode

    v = json.loads(GOLDEN.read_text(encoding="utf-8"))
    checks = []

    ids = {}
    for name in ("admin", "member"):
        iv = v[name]
        sign_pk, enc_sk, enc_pk = identity(h(iv["signSeed"]), h(iv["encSeed"]))
        checks.append((f"{name} signing key", sign_pk.hex() == iv["signPk"]))
        checks.append((f"{name} HPKE key (DeriveKeyPair)", enc_pk.hex() == iv["encPk"]))
        checks.append((f"{name} user id", user_id(sign_pk).hex() == iv["userId"]))
        ids[name] = (sign_pk, enc_sk, enc_pk)

    secret = h(v["inviteSecret"])
    inv_sign = raw(Ed25519PrivateKey.from_private_bytes(hkdf(secret, "keyway/v1/invite/sign")).public_key())
    _, inv_enc = derive_keypair(hkdf(secret, "keyway/v1/invite/enc"))
    checks.append(("invite keys from code secret",
                   (inv_sign.hex(), inv_enc.hex()) == (v["inviteKeys"]["signPk"], v["inviteKeys"]["encPk"])))

    vault = h(v["vault"])
    prev = b"\x00" * 32
    for i, e in enumerate(v["entries"]):
        signed = ad("keyway/v1/log/entry", vault, struct.pack("<Q", e["seq"]), h(e["prev"]), h(e["author"]),
                    op_canon(e["op"]))
        checks.append((f"entry {i} canonical bytes", signed.hex() == v["entrySignedBytes"][i]))
        checks.append((f"entry {i} chained", h(e["prev"]) == prev))
        signer = ids["member"][0] if e["op"]["op"] == "join" else ids["admin"][0]
        checks.append((f"entry {i} signature", verify(signer, signed, h(e["signature"]))))
        if e["op"]["op"] == "join":
            checks.append(("join co-signed by invite key", verify(inv_sign, signed, h(e["coSignature"]))))
        co = h(e["coSignature"]) if e.get("coSignature") else b""
        digest = hashlib.sha256(ad("keyway/v1/log/hash", signed, struct.pack("<q", e["time"]),
                                   h(e["signature"]), co)).digest()
        checks.append((f"entry {i} hash", digest.hex() == v["entryHashes"][i]))
        prev = digest

    g = v["grant"]
    recipient = b"\x01" + h(g["recipient"]["id"])
    info = ad("keyway/v1/grant", vault, h(g["unit"]), struct.pack("<I", g["epoch"]), recipient)
    sealed = b64decode(g["sealed"])
    key = hpke_open(ids["member"][1], ids["member"][2], sealed, info, h(g["granter"]))
    checks.append(("grant opens (HPKE)", key.hex() == v["unitKey"]))
    if VERSION >= 2:
        def commitment(unit: bytes, epoch: int, k: bytes) -> str:
            return hashlib.sha256(ad("keyway/v2/unit-key-commitment", vault, unit, struct.pack("<I", epoch), k)).hexdigest()
        ops = {e["op"]["op"]: e["op"] for e in v["entries"]}
        checks.append(("genesis commits to the General key",
                       ops["genesis"]["commitment"] == commitment(bytes(16), 0, h(v["generalKey"]))))
        checks.append(("addUnit commits to the granted unit key",
                       ops["addUnit"]["commitment"] == commitment(h(g["unit"]), g["epoch"], key)))
    head = [h(g["head"])] if VERSION >= 2 else []
    gsigned = ad(f"keyway/v{min(VERSION, 2)}/grant/signed", vault, h(g["unit"]), struct.pack("<I", g["epoch"]),
                 struct.pack("<Q", g["atSeq"]), *head, recipient, h(g["granter"]), sealed)
    if VERSION >= 2:
        checks.append(("grant head = hash of entry atSeq", g["head"] == v["entryHashes"][g["atSeq"]]))
    checks.append(("grant signature", verify(ids["admin"][0], gsigned, h(g["signature"]))))

    r = v["record"]
    def ctx(purpose):
        return ad(purpose, vault, h(r["item"]), h(r["unit"]), struct.pack("<Q", r["revision"]),
                  struct.pack("<I", r["epoch"]))
    item_key = open_envelope(key, ctx("keyway/v1/shared/item-key"), b64decode(r["wrappedKey"]))
    payload = open_envelope(item_key, ctx("keyway/v1/shared/payload"), b64decode(r["payload"]))
    secrets = open_envelope(item_key, ctx("keyway/v1/shared/secrets"), b64decode(r["secrets"]))
    checks.append(("record payload", payload.decode() == v["recordPayload"]))
    checks.append(("record secrets", secrets.decode() == v["recordSecrets"]))
    rhead = [h(r["head"])] if VERSION >= 2 else []
    rsigned = ad(f"keyway/v{min(VERSION, 2)}/shared/record", vault, h(r["item"]), h(r["unit"]),
                 struct.pack("<Q", r["revision"]), struct.pack("<I", r["epoch"]), struct.pack("<Q", r["atSeq"]),
                 *rhead, b64decode(r["wrappedKey"]),
                 b64decode(r["payload"]), b64decode(r["secrets"]), bytes([1 if r.get("deleted") else 0]),
                 h(r["author"]))
    checks.append(("record signature", verify(ids["member"][0], rsigned, h(r["signature"]))))

    text = v["codeText"].replace("-", "")
    prefix = f"KWI{VERSION}"
    assert text.startswith(prefix)
    data = b32decode(text[4:])
    body, checksum = data[:-4], data[-4:]
    checks.append(("code checksum", hashlib.sha256(b"keyway/v1/code-checksum" + prefix.encode() + body).digest()[:4] == checksum))
    n = body[1]
    checks.append(("code fields", body[0] == VERSION and body[2:2 + n].decode() == v["codeServer"]
                   and body[2 + n:18 + n] == vault and body[34 + n:66 + n] == secret))
    if VERSION >= 2:
        checks.append(("code genesis anchor", body[66 + n:82 + n] == h(v["entryHashes"][0])[:16]
                       and len(body) == 82 + n))

    for name, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
