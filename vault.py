#!/usr/bin/env python3
import argparse
import getpass
import hashlib
import io
import json
import os
import secrets
import struct
import sys
import tarfile
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

try:
    from argon2.low_level import Type, hash_secret_raw
    HAVE_ARGON2 = True
except ImportError:
    HAVE_ARGON2 = False

SLOT_SIZE = 1024
SLOT_COUNT = 2
HEADER_SIZE = SLOT_SIZE * SLOT_COUNT
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
PARAMS_SIZE = 128
SLOT_PLAIN = SLOT_SIZE - SALT_SIZE - NONCE_SIZE - PARAMS_SIZE - TAG_SIZE

DEFAULTS = {
    "chunk_size": 1048576,
    "kdf": "argon2id",
    "argon2_time": 3,
    "argon2_memory_kib": 65536,
    "argon2_parallelism": 2,
    "scrypt_n": 131072,
    "scrypt_r": 8,
    "scrypt_p": 1,
    "container_padding_bytes": 16777216,
    "shred_passes": 3,
    "min_password_score": 2,
    "common_passwords": ["password", "123456", "12345678", "qwerty", "letmein", "admin", "parola", "killsis"],
    "container_extension": ".ksv",
}


class VaultError(Exception):
    pass


def load_cfg(path):
    cfg = dict(DEFAULTS)
    if path:
        with open(path, "r", encoding="utf-8") as fh:
            user = json.load(fh)
        if not isinstance(user, dict):
            raise VaultError("config must be a JSON object")
        unknown = sorted(set(user) - set(DEFAULTS))
        if unknown:
            raise VaultError("unknown config keys: " + ", ".join(unknown))
        cfg.update(user)
    if cfg["chunk_size"] < 4096:
        raise VaultError("chunk_size too small")
    if cfg["kdf"] not in ("argon2id", "scrypt"):
        raise VaultError("kdf must be argon2id or scrypt")
    if cfg["container_padding_bytes"] < 0 or cfg["shred_passes"] < 0:
        raise VaultError("padding and shred_passes cannot be negative")
    return cfg


def password_score(pw, cfg):
    score = 0
    if len(pw) >= 10:
        score += 1
    if len(pw) >= 16:
        score += 1
    classes = sum([
        any(c.islower() for c in pw),
        any(c.isupper() for c in pw),
        any(c.isdigit() for c in pw),
        any(not c.isalnum() for c in pw),
    ])
    if classes >= 3:
        score += 1
    if classes == 4 and len(set(pw)) >= 10:
        score += 1
    if pw.lower() in [c.lower() for c in cfg["common_passwords"]]:
        score = 0
    return score


def check_strength(pw, cfg, force):
    score = password_score(pw, cfg)
    if score < cfg["min_password_score"]:
        msg = "weak password (score %d/4), use a longer passphrase" % score
        if not force:
            raise VaultError(msg + "; rerun with --force-weak to use it anyway")
        print("warning: " + msg, file=sys.stderr)
    return score


def keyfile_digest(path):
    if not path:
        return None
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(1048576)
            if not block:
                break
            h.update(block)
    return h.digest()


def derive(pw, kf_digest, salt, cfg, kdf=None, params=None):
    material = pw.encode("utf-8")
    if kf_digest:
        material = material + b"\x00" + kf_digest
    kdf = kdf or cfg["kdf"]
    params = params or {}
    if kdf == "argon2id":
        if not HAVE_ARGON2:
            raise VaultError("this container needs argon2-cffi, install requirements.txt")
        return hash_secret_raw(
            secret=material,
            salt=salt,
            time_cost=params.get("time", cfg["argon2_time"]),
            memory_cost=params.get("memory_kib", cfg["argon2_memory_kib"]),
            parallelism=params.get("parallelism", cfg["argon2_parallelism"]),
            hash_len=32,
            type=Type.ID,
        )
    return hashlib.scrypt(
        material,
        salt=salt,
        n=params.get("n", cfg["scrypt_n"]),
        r=params.get("r", cfg["scrypt_r"]),
        p=params.get("p", cfg["scrypt_p"]),
        dklen=32,
        maxmem=0,
    )


def kdf_params(cfg):
    if cfg["kdf"] == "argon2id":
        return {"time": cfg["argon2_time"], "memory_kib": cfg["argon2_memory_kib"],
                "parallelism": cfg["argon2_parallelism"]}
    return {"n": cfg["scrypt_n"], "r": cfg["scrypt_r"], "p": cfg["scrypt_p"]}


def seal_slot(meta, pw, kf_digest, cfg):
    salt = secrets.token_bytes(SALT_SIZE)
    nonce = secrets.token_bytes(NONCE_SIZE)
    key = derive(pw, kf_digest, salt, cfg)
    plain = json.dumps(meta, separators=(",", ":")).encode("utf-8")
    if len(plain) > SLOT_PLAIN:
        raise VaultError("slot metadata too large")
    plain = plain + b" " * (SLOT_PLAIN - len(plain))
    ct = AESGCM(key).encrypt(nonce, plain, b"killsis-vault-slot")
    head = json.dumps({"kdf": meta["kdf"], "p": meta["kdf_params"]}, separators=(",", ":")).encode()
    head = head + b" " * (PARAMS_SIZE - len(head))
    return salt + nonce + head + ct


def open_slot(raw, pw, kf_digest, cfg):
    salt = raw[:SALT_SIZE]
    nonce = raw[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    head = raw[SALT_SIZE + NONCE_SIZE:SALT_SIZE + NONCE_SIZE + PARAMS_SIZE]
    ct = raw[SALT_SIZE + NONCE_SIZE + PARAMS_SIZE:]
    try:
        info = json.loads(head.decode("utf-8").strip())
        kdf, params = info["kdf"], info["p"]
    except Exception:
        return None, None
    try:
        key = derive(pw, kf_digest, salt, cfg, kdf=kdf, params=params)
    except VaultError:
        return None, None
    try:
        plain = AESGCM(key).decrypt(nonce, ct, b"killsis-vault-slot")
    except InvalidTag:
        return None, None
    return json.loads(plain.decode("utf-8").strip()), key


def fake_slot(cfg):
    head = json.dumps({"kdf": cfg["kdf"], "p": kdf_params(cfg)}, separators=(",", ":")).encode()
    head = head + b" " * (PARAMS_SIZE - len(head))
    return secrets.token_bytes(SALT_SIZE + NONCE_SIZE) + head + secrets.token_bytes(SLOT_PLAIN + TAG_SIZE)


def chunk_nonce(base, counter):
    return bytes(a ^ b for a, b in zip(base, counter.to_bytes(NONCE_SIZE, "big")))


class EncryptWriter(io.RawIOBase):
    def __init__(self, fh, key, base_nonce, chunk_size):
        self.fh = fh
        self.aes = AESGCM(key)
        self.base = base_nonce
        self.chunk_size = chunk_size
        self.buf = bytearray()
        self.counter = 0
        self.plain_hash = hashlib.sha256()
        self.written = 0

    def writable(self):
        return True

    def write(self, data):
        data = bytes(data)
        self.plain_hash.update(data)
        self.buf += data
        while len(self.buf) >= self.chunk_size:
            self._flush(bytes(self.buf[:self.chunk_size]))
            del self.buf[:self.chunk_size]
        return len(data)

    def _flush(self, block):
        ct = self.aes.encrypt(chunk_nonce(self.base, self.counter), block, b"killsis-vault-data")
        self.counter += 1
        self.fh.write(struct.pack(">I", len(ct)))
        self.fh.write(ct)
        self.written += 4 + len(ct)

    def finish(self):
        if self.buf or self.counter == 0:
            self._flush(bytes(self.buf))
            self.buf.clear()
        return self.written


def decrypt_stream(fh, offset, length, key, base_nonce):
    fh.seek(offset)
    end = offset + length
    counter = 0
    aes = AESGCM(key)
    while fh.tell() < end:
        head = fh.read(4)
        if len(head) != 4:
            raise VaultError("container truncated")
        size = struct.unpack(">I", head)[0]
        if size <= TAG_SIZE or fh.tell() + size > end:
            raise VaultError("container corrupted")
        ct = fh.read(size)
        if len(ct) != size:
            raise VaultError("container truncated")
        try:
            block = aes.decrypt(chunk_nonce(base_nonce, counter), ct, b"killsis-vault-data")
        except InvalidTag:
            raise VaultError("integrity check failed, data was tampered with or corrupted")
        counter += 1
        yield block


def collect_manifest(src):
    entries = []
    if os.path.isfile(src):
        entries.append({"name": os.path.basename(src), "size": os.path.getsize(src), "kind": "file"})
        return entries, "file"
    for root, dirs, files in os.walk(src):
        dirs.sort()
        for name in sorted(files):
            full = os.path.join(root, name)
            rel = os.path.relpath(full, src)
            entries.append({"name": rel.replace(os.sep, "/"), "size": os.path.getsize(full), "kind": "file"})
    return entries, "folder"


def write_payload(fh, src, kind, manifest, key, base_nonce, cfg):
    writer = EncryptWriter(fh, key, base_nonce, cfg["chunk_size"])
    mjson = json.dumps(manifest).encode("utf-8")
    writer.write(struct.pack(">Q", len(mjson)))
    writer.write(mjson)
    if kind == "file":
        with open(src, "rb") as inp:
            while True:
                block = inp.read(cfg["chunk_size"])
                if not block:
                    break
                writer.write(block)
    else:
        with tarfile.open(fileobj=writer, mode="w|") as tar:
            for entry in manifest:
                tar.add(os.path.join(src, entry["name"]), arcname=entry["name"], recursive=False)
    total = writer.finish()
    return total, writer.plain_hash.hexdigest()


def read_manifest(blocks):
    buf = bytearray()
    it = iter(blocks)
    while len(buf) < 8:
        try:
            buf += next(it)
        except StopIteration:
            raise VaultError("container corrupted")
    mlen = struct.unpack(">Q", bytes(buf[:8]))[0]
    while len(buf) < 8 + mlen:
        try:
            buf += next(it)
        except StopIteration:
            raise VaultError("container corrupted")
    manifest = json.loads(bytes(buf[8:8 + mlen]).decode("utf-8"))
    rest = bytes(buf[8 + mlen:])
    return manifest, rest, it


def unlock(path, pw, kf_digest, cfg):
    with open(path, "rb") as fh:
        header = fh.read(HEADER_SIZE)
    if len(header) != HEADER_SIZE:
        raise VaultError("not a vault container")
    for idx in range(SLOT_COUNT):
        raw = header[idx * SLOT_SIZE:(idx + 1) * SLOT_SIZE]
        meta, _ = open_slot(raw, pw, kf_digest, cfg)
        if meta:
            salt = raw[:SALT_SIZE]
            key = derive(pw, kf_digest, salt, cfg, kdf=meta["kdf"], params=meta["kdf_params"])
            data_key = bytes.fromhex(meta["data_key"])
            return idx, meta, data_key
    raise VaultError("wrong password or missing keyfile")


def make_meta(kind, name, offset, length, plain_hash, cfg, kf_digest):
    return {
        "v": 1,
        "kdf": cfg["kdf"] if (cfg["kdf"] != "argon2id" or HAVE_ARGON2) else "scrypt",
        "kdf_params": kdf_params(cfg) if (cfg["kdf"] != "argon2id" or HAVE_ARGON2) else
                      {"n": cfg["scrypt_n"], "r": cfg["scrypt_r"], "p": cfg["scrypt_p"]},
        "data_key": secrets.token_bytes(32).hex(),
        "base_nonce": secrets.token_bytes(NONCE_SIZE).hex(),
        "offset": offset,
        "length": length,
        "sha256": plain_hash,
        "kind": kind,
        "name": name,
        "keyfile": bool(kf_digest),
        "created": int(time.time()),
    }


def atomic_path(path):
    return path + ".tmp-" + secrets.token_hex(4)


def create_container(src, out, pw, kf_digest, cfg, hidden_src=None, hidden_pw=None, hidden_kf=None):
    if os.path.exists(out):
        raise VaultError("output exists: " + out)
    manifest, kind = collect_manifest(src)
    if kind == "folder" and not manifest:
        raise VaultError("folder is empty")
    tmp = atomic_path(out)
    try:
        with open(tmp, "wb") as fh:
            fh.write(secrets.token_bytes(SLOT_SIZE))
            fh.write(fake_slot(cfg))
            meta = make_meta(kind, os.path.basename(os.path.abspath(src)), HEADER_SIZE, 0, "", cfg, kf_digest)
            length, plain_hash = write_payload(
                fh, src, kind, manifest, bytes.fromhex(meta["data_key"]),
                bytes.fromhex(meta["base_nonce"]), cfg)
            meta["length"] = length
            meta["sha256"] = plain_hash
            outer_end = HEADER_SIZE + length
            pad = cfg["container_padding_bytes"]
            hidden_meta = None
            if hidden_src:
                h_manifest, h_kind = collect_manifest(hidden_src)
                gap = secrets.randbelow(65536) if pad > 131072 else 0
                fh.write(secrets.token_bytes(gap))
                h_offset = outer_end + gap
                hidden_meta = make_meta(h_kind, os.path.basename(os.path.abspath(hidden_src)),
                                        h_offset, 0, "", cfg, hidden_kf)
                h_len, h_hash = write_payload(
                    fh, hidden_src, h_kind, h_manifest, bytes.fromhex(hidden_meta["data_key"]),
                    bytes.fromhex(hidden_meta["base_nonce"]), cfg)
                hidden_meta["length"] = h_len
                hidden_meta["sha256"] = h_hash
                used = gap + h_len
                if pad > used:
                    fh.write(secrets.token_bytes(pad - used))
            elif pad:
                fh.write(secrets.token_bytes(pad))
            fh.seek(0)
            fh.write(seal_slot(meta, pw, kf_digest, cfg))
            if hidden_meta:
                fh.write(seal_slot(hidden_meta, hidden_pw, hidden_kf, cfg))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, out)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    return out


def add_hidden(container, src, outer_pw, outer_kf, hidden_pw, hidden_kf, cfg):
    idx, meta, _ = unlock(container, outer_pw, outer_kf, cfg)
    if idx != 0:
        raise VaultError("that password opens the hidden volume, use the outer password")
    manifest, kind = collect_manifest(src)
    outer_end = meta["offset"] + meta["length"]
    total = os.path.getsize(container)
    free = total - outer_end
    est = sum(e["size"] for e in manifest) + 1048576
    if free < est:
        raise VaultError("not enough padding space in container for hidden volume (%d free)" % free)
    gap = secrets.randbelow(min(65536, max(1, free - est))) if free - est > 1 else 0
    h_offset = outer_end + gap
    h_meta = make_meta(kind, os.path.basename(os.path.abspath(src)), h_offset, 0, "", cfg, hidden_kf)
    with open(container, "r+b") as fh:
        fh.seek(h_offset)
        h_len, h_hash = write_payload(
            fh, src, kind, manifest, bytes.fromhex(h_meta["data_key"]),
            bytes.fromhex(h_meta["base_nonce"]), cfg)
        h_meta["length"] = h_len
        h_meta["sha256"] = h_hash
        fh.seek(SLOT_SIZE)
        fh.write(seal_slot(h_meta, hidden_pw, hidden_kf, cfg))
        fh.flush()
        os.fsync(fh.fileno())


def safe_join(base, name):
    dest = os.path.abspath(os.path.join(base, name))
    if not dest.startswith(os.path.abspath(base) + os.sep):
        raise VaultError("unsafe path in container: " + name)
    return dest


def extract(container, pw, kf_digest, cfg, out=None):
    idx, meta, data_key = unlock(container, pw, kf_digest, cfg)
    base_nonce = bytes.fromhex(meta["base_nonce"])
    with open(container, "rb") as fh:
        blocks = decrypt_stream(fh, meta["offset"], meta["length"], data_key, base_nonce)
        manifest, rest, it = read_manifest(blocks)
        plain_hash = hashlib.sha256()
        mjson = json.dumps(manifest).encode("utf-8")
        plain_hash.update(struct.pack(">Q", len(mjson)))
        plain_hash.update(mjson)
        if meta["kind"] == "file":
            dest = out or manifest[0]["name"]
            if os.path.isdir(dest):
                dest = os.path.join(dest, manifest[0]["name"])
            if os.path.exists(dest):
                raise VaultError("output exists: " + dest)
            tmp = atomic_path(dest)
            try:
                with open(tmp, "wb") as out_fh:
                    if rest:
                        plain_hash.update(rest)
                        out_fh.write(rest)
                    for block in it:
                        plain_hash.update(block)
                        out_fh.write(block)
                if plain_hash.hexdigest() != meta["sha256"]:
                    raise VaultError("final hash mismatch, container corrupted")
                os.replace(tmp, dest)
            except BaseException:
                if os.path.exists(tmp):
                    os.unlink(tmp)
                raise
            return dest, manifest
        dest_dir = out or meta["name"]
        if os.path.exists(dest_dir) and os.listdir(dest_dir):
            raise VaultError("output folder exists and is not empty: " + dest_dir)
        os.makedirs(dest_dir, exist_ok=True)
        created = []
        try:
            class Reader(io.RawIOBase):
                def __init__(self):
                    self.pending = bytearray(rest)
                    self.done = False
                    self.unhashed = len(rest)

                def readable(self):
                    return True

                def readinto(self, b):
                    while not self.pending and not self.done:
                        try:
                            block = next(it)
                            plain_hash.update(block)
                            self.pending += block
                        except StopIteration:
                            self.done = True
                    n = min(len(b), len(self.pending))
                    if self.unhashed:
                        plain_hash.update(bytes(self.pending[:min(n, self.unhashed)]))
                        self.unhashed -= min(n, self.unhashed)
                    b[:n] = self.pending[:n]
                    del self.pending[:n]
                    return n

            reader = Reader()
            with tarfile.open(fileobj=reader, mode="r|") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    dest = safe_join(dest_dir, member.name)
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    src_fh = tar.extractfile(member)
                    with open(dest, "wb") as out_fh:
                        while True:
                            block = src_fh.read(cfg["chunk_size"])
                            if not block:
                                break
                            out_fh.write(block)
                    created.append(dest)
            drain = bytearray(65536)
            while reader.readinto(drain):
                pass
            if plain_hash.hexdigest() != meta["sha256"]:
                raise VaultError("final hash mismatch, container corrupted")
        except BaseException:
            for path in created:
                if os.path.exists(path):
                    os.unlink(path)
            raise
        return dest_dir, manifest


def list_container(container, pw, kf_digest, cfg):
    idx, meta, data_key = unlock(container, pw, kf_digest, cfg)
    with open(container, "rb") as fh:
        blocks = decrypt_stream(fh, meta["offset"], meta["length"], data_key,
                                bytes.fromhex(meta["base_nonce"]))
        manifest, _, _ = read_manifest(blocks)
    return meta, manifest


def verify(container, pw, kf_digest, cfg):
    idx, meta, data_key = unlock(container, pw, kf_digest, cfg)
    plain_hash = hashlib.sha256()
    with open(container, "rb") as fh:
        for block in decrypt_stream(fh, meta["offset"], meta["length"], data_key,
                                    bytes.fromhex(meta["base_nonce"])):
            plain_hash.update(block)
    if plain_hash.hexdigest() != meta["sha256"]:
        raise VaultError("final hash mismatch, container corrupted")
    return meta


def change_password(container, pw, kf_digest, new_pw, new_kf, cfg):
    idx, meta, _ = unlock(container, pw, kf_digest, cfg)
    meta["kdf"] = cfg["kdf"] if (cfg["kdf"] != "argon2id" or HAVE_ARGON2) else "scrypt"
    meta["kdf_params"] = kdf_params(cfg) if meta["kdf"] == cfg["kdf"] else \
        {"n": cfg["scrypt_n"], "r": cfg["scrypt_r"], "p": cfg["scrypt_p"]}
    meta["keyfile"] = bool(new_kf)
    with open(container, "r+b") as fh:
        fh.seek(idx * SLOT_SIZE)
        fh.write(seal_slot(meta, new_pw, new_kf, cfg))
        fh.flush()
        os.fsync(fh.fileno())
    return idx


def shred(path, cfg):
    if os.path.isdir(path):
        for root, dirs, files in os.walk(path, topdown=False):
            for name in files:
                shred(os.path.join(root, name), cfg)
            os.rmdir(root)
        return
    size = os.path.getsize(path)
    with open(path, "r+b") as fh:
        for p in range(max(1, cfg["shred_passes"])):
            fh.seek(0)
            left = size
            while left > 0:
                block = secrets.token_bytes(min(left, 1048576)) if p % 2 == 0 else b"\x00" * min(left, 1048576)
                fh.write(block)
                left -= len(block)
            fh.flush()
            os.fsync(fh.fileno())
    renamed = path + ".gone-" + secrets.token_hex(4)
    os.replace(path, renamed)
    os.unlink(renamed)


def get_pw(args, env_name, prompt, confirm=False):
    val = os.environ.get(env_name)
    if val:
        return val
    pw = getpass.getpass(prompt)
    if confirm and pw != getpass.getpass("repeat: "):
        raise VaultError("passwords do not match")
    return pw


def main(argv=None):
    ap = argparse.ArgumentParser(prog="killsis-vault")
    ap.add_argument("--config", default=os.environ.get("KILLSIS_VAULT_CONFIG"))
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("create")
    p.add_argument("source")
    p.add_argument("-o", "--out")
    p.add_argument("--keyfile")
    p.add_argument("--hidden-source")
    p.add_argument("--hidden-keyfile")
    p.add_argument("--shred-original", action="store_true")
    p.add_argument("--force-weak", action="store_true")

    p = sub.add_parser("open")
    p.add_argument("container")
    p.add_argument("-o", "--out")
    p.add_argument("--keyfile")

    p = sub.add_parser("add-hidden")
    p.add_argument("container")
    p.add_argument("source")
    p.add_argument("--keyfile")
    p.add_argument("--hidden-keyfile")
    p.add_argument("--force-weak", action="store_true")

    for name in ("list", "verify"):
        p = sub.add_parser(name)
        p.add_argument("container")
        p.add_argument("--keyfile")

    p = sub.add_parser("passwd")
    p.add_argument("container")
    p.add_argument("--keyfile")
    p.add_argument("--new-keyfile")
    p.add_argument("--force-weak", action="store_true")

    p = sub.add_parser("shred")
    p.add_argument("path")

    args = ap.parse_args(argv)
    try:
        cfg = load_cfg(args.config)
        if args.cmd == "create":
            out = args.out or (os.path.basename(os.path.abspath(args.source)) + cfg["container_extension"])
            pw = get_pw(args, "KILLSIS_VAULT_PASSWORD", "password: ", confirm=True)
            check_strength(pw, cfg, args.force_weak)
            hidden_pw = None
            if args.hidden_source:
                hidden_pw = get_pw(args, "KILLSIS_VAULT_HIDDEN_PASSWORD", "hidden password: ", confirm=True)
                check_strength(hidden_pw, cfg, args.force_weak)
                if hidden_pw == pw:
                    raise VaultError("hidden password must differ from outer password")
            create_container(args.source, out, pw, keyfile_digest(args.keyfile), cfg,
                             hidden_src=args.hidden_source, hidden_pw=hidden_pw,
                             hidden_kf=keyfile_digest(args.hidden_keyfile))
            print("created " + out)
            if args.shred_original:
                shred(args.source, cfg)
                print("original shredded")
        elif args.cmd == "open":
            pw = get_pw(args, "KILLSIS_VAULT_PASSWORD", "password: ")
            dest, manifest = extract(args.container, pw, keyfile_digest(args.keyfile), cfg, out=args.out)
            print("extracted %d file(s) to %s" % (len(manifest), dest))
        elif args.cmd == "add-hidden":
            outer_pw = get_pw(args, "KILLSIS_VAULT_PASSWORD", "outer password: ")
            hidden_pw = get_pw(args, "KILLSIS_VAULT_HIDDEN_PASSWORD", "hidden password: ", confirm=True)
            check_strength(hidden_pw, cfg, args.force_weak)
            if hidden_pw == outer_pw:
                raise VaultError("hidden password must differ from outer password")
            add_hidden(args.container, args.source, outer_pw, keyfile_digest(args.keyfile),
                       hidden_pw, keyfile_digest(args.hidden_keyfile), cfg)
            print("hidden volume added")
        elif args.cmd == "list":
            pw = get_pw(args, "KILLSIS_VAULT_PASSWORD", "password: ")
            meta, manifest = list_container(args.container, pw, keyfile_digest(args.keyfile), cfg)
            for entry in manifest:
                print("%12d  %s" % (entry["size"], entry["name"]))
            print("%d file(s), %s" % (len(manifest), meta["kind"]))
        elif args.cmd == "verify":
            pw = get_pw(args, "KILLSIS_VAULT_PASSWORD", "password: ")
            meta = verify(args.container, pw, keyfile_digest(args.keyfile), cfg)
            print("ok: %s (%s), integrity verified" % (meta["name"], meta["kind"]))
        elif args.cmd == "passwd":
            pw = get_pw(args, "KILLSIS_VAULT_PASSWORD", "current password: ")
            new_pw = get_pw(args, "KILLSIS_VAULT_NEW_PASSWORD", "new password: ", confirm=True)
            check_strength(new_pw, cfg, args.force_weak)
            change_password(args.container, pw, keyfile_digest(args.keyfile), new_pw,
                            keyfile_digest(args.new_keyfile), cfg)
            print("password changed")
        elif args.cmd == "shred":
            shred(args.path, cfg)
            print("shredded " + args.path)
    except VaultError as e:
        print("error: " + str(e), file=sys.stderr)
        return 1
    except FileNotFoundError as e:
        print("error: " + str(e), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
