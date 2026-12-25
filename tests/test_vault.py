#!/usr/bin/env python3
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import vault

CFG = dict(vault.DEFAULTS)
CFG.update({"chunk_size": 16384, "argon2_time": 1, "argon2_memory_kib": 8192,
            "container_padding_bytes": 2097152, "shred_passes": 1})
PW = "correct horse battery staple 42!"
HPW = "hidden volume passphrase 99?"


def expect_error(fn):
    try:
        fn()
    except vault.VaultError:
        return True
    return False


def main():
    passed = 0
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "secret.txt")
        with open(src, "wb") as fh:
            fh.write(b"top secret data\n" * 500)
        box = os.path.join(td, "box.ksv")
        vault.create_container(src, box, PW, None, CFG)
        meta, manifest = vault.list_container(box, PW, None, CFG)
        assert manifest[0]["name"] == "secret.txt" and meta["kind"] == "file"
        passed += 1
        out = os.path.join(td, "out.txt")
        vault.extract(box, PW, None, CFG, out=out)
        assert open(out, "rb").read() == open(src, "rb").read()
        passed += 1
        assert expect_error(lambda: vault.extract(box, "wrong password here!!", None, CFG,
                                                  out=os.path.join(td, "nope.txt")))
        assert not os.path.exists(os.path.join(td, "nope.txt"))
        passed += 1
        vault.verify(box, PW, None, CFG)
        passed += 1
        raw = bytearray(open(box, "rb").read())
        raw[vault.HEADER_SIZE + 100] ^= 0xFF
        tampered = os.path.join(td, "tampered.ksv")
        open(tampered, "wb").write(raw)
        assert expect_error(lambda: vault.verify(tampered, PW, None, CFG))
        passed += 1
        folder = os.path.join(td, "docs")
        os.makedirs(os.path.join(folder, "sub"))
        open(os.path.join(folder, "a.txt"), "w").write("alpha")
        open(os.path.join(folder, "sub", "b.bin"), "wb").write(os.urandom(70000))
        fbox = os.path.join(td, "docs.ksv")
        vault.create_container(folder, fbox, PW, None, CFG)
        meta, manifest = vault.list_container(fbox, PW, None, CFG)
        assert len(manifest) == 2
        dest = os.path.join(td, "restored")
        vault.extract(fbox, PW, None, CFG, out=dest)
        assert open(os.path.join(dest, "a.txt")).read() == "alpha"
        assert open(os.path.join(dest, "sub", "b.bin"), "rb").read() == \
            open(os.path.join(folder, "sub", "b.bin"), "rb").read()
        passed += 1
        decoy = os.path.join(td, "decoy.txt")
        open(decoy, "w").write("nothing to see here")
        real = os.path.join(td, "real.txt")
        open(real, "w").write("the actual secret")
        hbox = os.path.join(td, "hidden.ksv")
        vault.create_container(decoy, hbox, PW, None, CFG, hidden_src=real, hidden_pw=HPW)
        o1 = os.path.join(td, "o1.txt")
        o2 = os.path.join(td, "o2.txt")
        vault.extract(hbox, PW, None, CFG, out=o1)
        vault.extract(hbox, HPW, None, CFG, out=o2)
        assert open(o1).read() == "nothing to see here"
        assert open(o2).read() == "the actual secret"
        passed += 1
        abox = os.path.join(td, "later.ksv")
        vault.create_container(decoy, abox, PW, None, CFG)
        vault.add_hidden(abox, real, PW, None, HPW, None, CFG)
        o3 = os.path.join(td, "o3.txt")
        vault.extract(abox, HPW, None, CFG, out=o3)
        assert open(o3).read() == "the actual secret"
        vault.verify(abox, PW, None, CFG)
        passed += 1
        keyfile = os.path.join(td, "key.bin")
        open(keyfile, "wb").write(os.urandom(64))
        kbox = os.path.join(td, "key.ksv")
        vault.create_container(src, kbox, PW, vault.keyfile_digest(keyfile), CFG)
        assert expect_error(lambda: vault.verify(kbox, PW, None, CFG))
        vault.verify(kbox, PW, vault.keyfile_digest(keyfile), CFG)
        passed += 1
        big = os.path.join(td, "big.bin")
        with open(big, "wb") as fh:
            fh.write(os.urandom(3 * 1024 * 1024))
        bbox = os.path.join(td, "big.ksv")
        vault.create_container(big, bbox, PW, None, CFG)
        bout = os.path.join(td, "big.out")
        vault.extract(bbox, PW, None, CFG, out=bout)
        assert open(bout, "rb").read() == open(big, "rb").read()
        passed += 1
        vault.change_password(box, PW, None, "brand new passphrase 123!", None, CFG)
        assert expect_error(lambda: vault.verify(box, PW, None, CFG))
        vault.verify(box, "brand new passphrase 123!", None, CFG)
        passed += 1
        assert vault.password_score("password", CFG) == 0
        assert vault.password_score(PW, CFG) >= 2
        passed += 1
        shredme = os.path.join(td, "shred.txt")
        open(shredme, "w").write("burn after reading")
        vault.shred(shredme, CFG)
        assert not os.path.exists(shredme)
        passed += 1
        cfgfile = os.path.join(td, "cfg.json")
        json.dump({"chunk_size": 10}, open(cfgfile, "w"))
        assert expect_error(lambda: vault.load_cfg(cfgfile))
        passed += 1
    print("%d/%d passed" % (passed, passed))


if __name__ == "__main__":
    main()
