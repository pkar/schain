# Security

Report a hole privately: on GitHub, this repository's Security tab, then
"Report a vulnerability". Not in a public issue.

You get an answer within a week, and a fix or the reason there won't be
one before anything is made public. Only the latest release is fixed.

## What isn't a hole

`docs/security.md` has the design. These limits are known:

- Anything running as you can read a secret once it's in a process's
  environment (`/proc/<pid>/environ` on Linux), and a child that's
  already running keeps its copy after `unset` or `reload`.
- `schain remember` trades the prompt for reach. On Linux, while a key
  is cached any process running as your uid can open that vault, until
  `forget` or the TTL. On macOS it's whatever can read your login
  keychain.
- A committed `.schain` invites offline guessing, and PBKDF2 isn't
  memory-hard. A weak passphrase is the hole.
- History keeps replaced values in the vault until they age out or
  `schain history purge` drops them.
- `checksums.txt` is in the same release as the binaries. It catches a
  bad download, not a tampered release.
