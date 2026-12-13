# Security design

Built entirely on the Go standard library's crypto:

- Key derivation: PBKDF2-SHA256, 600,000 iterations (OWASP recommendation), 16-byte random salt per vault. PBKDF2 is not memory-hard (the stdlib has no scrypt or Argon2), so GPU-assisted guessing is cheaper than against memory-hard KDFs: pick a long passphrase.
- Encryption: AES-256-GCM with a fresh random 12-byte nonce per write. One shot per file, far below GCM nonce-collision bounds.
- Integrity: the header (magic, iteration count, salt) is bound as AEAD additional data, so KDF parameter tampering fails decryption. Any bit flip anywhere in the file is rejected.
- Files written 0600 via temp file + rename (no partial writes).
- `schain exec` and the subshell use `execve`, replacing the schain process. No parent process holds decrypted secrets.
- Iteration counts outside 100,000–10,000,000 are refused before key derivation. Vaults, including encrypted history, are limited to 16 MiB on read and write to bound unauthenticated resource consumption.
- Key material is zeroed after use, best effort (Go's GC can copy memory).
- Non-interactive input is opt-in and stays out of argv and the environment: a helper's answer arrives over a pipe, a passphrase file has to be `0600`, and there is no passphrase environment variable to inherit.
- Replaced values are kept in the vault (see [History](history.md)), so a value survives `unset` until it ages out or you `purge`. Everything stays inside the same encrypted file.
- Values are never rewritten on the way out unless a key opts in, and then only for three names inside braces. Expanding whatever looked like a variable would corrupt the secrets a vault exists to hold, quietly (see [Why it is opt-in](expand.md#why-it-is-opt-in)).

Committing `.schain` to git: it is ciphertext, so it only exposes what any encrypted blob exposes (size, and it invites offline passphrase guessing). With a strong passphrase that is fine; with a weak one, add it to `.gitignore`.

What it does not protect against: anything running as your user while secrets are in a live process environment (`/proc/<pid>/environ` on Linux is readable by the owner), swap without encryption, or a compromised machine.

Directory names are rendered as prompt data, not shell code. Vault saves use exclusively created random 0600 temporary files rather than a reusable `.schain.tmp` name. Passphrase files reject first lines longer than 4096 bytes rather than silently truncating them. Failed Linux cache configuration attempts revoke and unlink the inserted key; cleanup errors are reported rather than hidden.
