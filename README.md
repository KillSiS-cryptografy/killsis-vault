# killsis-vault

Encrypted file vault. One container file, AES-256-GCM, Argon2id key derivation, optional keyfile, optional hidden volume with a second password. Files or whole folders, streamed in chunks so a 4 GB archive does not need 4 GB of RAM.

## Get the exe

Grab `killsis-vault-windows` from the Actions artifacts or a Release. No Python needed on Windows. From source:

```
pip install -r requirements.txt
python vault.py --help
```

To build the exe yourself on Windows, run `build.bat`.

## Use

```
killsis-vault create secret.txt
killsis-vault create docs\ -o docs.ksv --shred-original
killsis-vault list docs.ksv
killsis-vault verify docs.ksv
killsis-vault open docs.ksv -o restored\
killsis-vault passwd docs.ksv
killsis-vault shred old-file.txt
```

Keyfile, both password and file required:

```
killsis-vault create secret.txt --keyfile key.bin
killsis-vault open secret.txt.ksv --keyfile key.bin
```

Hidden volume. The outer password opens decoy content, the hidden password opens the real content, same container:

```
killsis-vault create decoy.txt --hidden-source real.txt
killsis-vault add-hidden decoy.txt.ksv real.txt
```

`add-hidden` needs free padding space in the container. Containers are created with random padding (`container_padding_bytes` in config, 16 MB default) exactly so a hidden volume can be added later and so the file size does not give away the payload size.

Passwords come from a prompt, or from `KILLSIS_VAULT_PASSWORD` / `KILLSIS_VAULT_HIDDEN_PASSWORD` env vars for scripting. Weak passwords get rejected unless you pass `--force-weak`. There is no recovery. Forget the password, lose the data. That is the point.

## How it works

Container layout: two fixed 1 KB slots, then encrypted payload, then random padding.

Each slot holds the volume metadata (data key, nonce base, payload offset and length, plaintext SHA-256, kind, name) encrypted with a key derived from the password and optional keyfile. KDF is Argon2id (64 MB, 3 passes by default) with a per-slot random salt; scrypt is available in config and used as fallback if argon2-cffi is missing. The KDF parameters sit in cleartext in the slot header, everything else is ciphertext. An unused second slot is filled with random bytes shaped exactly like a real slot, so a container with a hidden volume looks the same as one without.

Payload is a stream of AES-256-GCM chunks, 1 MB each, nonce derived from a random base plus chunk counter. Every chunk has its own auth tag, and the full plaintext hash is checked at the end, so flipping any byte anywhere fails loudly instead of producing garbage. The first bytes of the plaintext are an encrypted manifest, which is how `list` works without extracting. Folders go in as a tar stream. Writes are atomic: temp file, fsync, rename. Wrong password produces a clean error and no partial output.

Config lives in JSON, see `config.example.json`: chunk size, KDF parameters, padding size, shred passes, password policy. Point `--config` or `KILLSIS_VAULT_CONFIG` at it.

## Threat model and limits

This protects data at rest against someone who gets the container file: stolen laptop, copied USB stick, cloud storage you do not trust. It does not protect against malware on the machine while the vault is open, a keylogger, or someone watching you type. The hidden volume gives plausible deniability against being forced to open the container, as long as the decoy content is believable and you actually use the outer volume sometimes.

Secure delete overwrites the file several times before unlinking. On SSDs wear leveling means overwritten blocks may not be the physical blocks that held the data, so shredding is best-effort there, not a guarantee. Full-disk encryption plus this is the sane combo.

Not audited by anyone. The crypto primitives are standard and the construction is deliberately boring, but if your life depends on it, use VeraCrypt. If you want a small vault you can read end to end in one file, this is that.

## Tests

```
python tests/test_vault.py
```

Roundtrip file and folder, wrong password, tamper detection, hidden volume both ways, keyfile required, 3 MB streaming, password change, shred, config validation.
