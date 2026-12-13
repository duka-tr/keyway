"""Independent cross-check of tests/golden/kw-crypto/suite1.json.

Re-implements crypto suite 1 (docs/spec/vault-format.md) with *different* libraries
(argon2-cffi, cryptography, PyNaCl/libsodium) and checks every value in the golden file.
If this script and the Rust tests both pass, the spec, the Rust implementation and the
golden vectors agree.

Usage (in a throwaway virtualenv):
    pip install argon2-cffi cryptography pynacl
    python tools/crosscheck/verify_crypto_golden.py
"""

import hashlib
import json
import struct
import sys
import unicodedata
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt

GOLDEN = Path(__file__).resolve().parents[2] / "tests/golden/kw-crypto/suite1.json"
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def hkdf(ikm: bytes, info: str) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info.encode()).derive(ikm)


def ad(purpose: str, *components: bytes) -> bytes:
    out = b""
    for part in (purpose.encode(), *components):
        out += struct.pack("<I", len(part)) + part
    return out


def open_envelope(key: bytes, assoc: bytes, env: bytes) -> bytes:
    assert env[0] == 1 and env[1] == 1, "unexpected envelope header"
    nonce, ct = env[2:26], env[26:]
    return crypto_aead_xchacha20poly1305_ietf_decrypt(ct, env[:2] + assoc, nonce, key)


def recovery_text(key: bytes) -> str:
    data = key + hashlib.sha256(b"keyway/v1/recovery-checksum" + key).digest()[:3]
    bits = "".join(f"{b:08b}" for b in data)
    chars = "".join(ALPHABET[int(bits[i : i + 5], 2)] for i in range(0, len(bits), 5))
    return "KW1-" + "-".join(chars[i : i + 7] for i in range(0, len(chars), 7))


def main() -> int:
    v = json.loads(GOLDEN.read_text(encoding="utf-8"))
    h = bytes.fromhex
    checks = []

    pw = unicodedata.normalize("NFC", v["password_nfd"]).encode()
    master = hash_secret_raw(pw, h(v["salt"]), time_cost=v["kdf_iterations"],
                             memory_cost=v["kdf_memory_kib"], parallelism=v["kdf_parallelism"],
                             hash_len=32, type=Type.ID, version=0x13)
    checks.append(("argon2id master key", master.hex() == v["master_key"]))
    pw_kek = hkdf(master, "keyway/v1/kek/password")
    checks.append(("password KEK", pw_kek.hex() == v["password_kek"]))

    rk = h(v["recovery_key"])
    checks.append(("recovery text", recovery_text(rk) == v["recovery_text"]))
    rk_kek = hkdf(rk, "keyway/v1/kek/recovery")
    checks.append(("recovery KEK", rk_kek.hex() == v["recovery_kek"]))

    vid, iid = h(v["vault_id"]), h(v["item_id"])
    vk = open_envelope(pw_kek, ad("keyway/v1/wrap/vault-key", vid, b"\x01"), h(v["password_slot"]))
    checks.append(("vault key via password slot", vk.hex() == v["vault_key"]))
    vk2 = open_envelope(rk_kek, ad("keyway/v1/wrap/vault-key", vid, b"\x02"), h(v["recovery_slot"]))
    checks.append(("vault key via recovery slot", vk2 == vk))
    ik = open_envelope(vk, ad("keyway/v1/wrap/item-key", vid, iid), h(v["wrapped_item_key"]))
    checks.append(("item key", ik.hex() == v["item_key"]))
    plain = open_envelope(ik, ad("keyway/v1/item/payload", vid, iid, struct.pack("<Q", v["revision"])),
                          h(v["payload"]))
    checks.append(("payload", plain.decode() == v["payload_plaintext"]))

    for name, ok in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name}")
    return 0 if all(ok for _, ok in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
