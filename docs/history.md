# History

Every `set` and `unset` keeps the value it replaced, three per key, inside the vault. A rotation that breaks something is one command to undo:

```sh
$ schain history
KEY          KEPT  LAST CHANGE          BY
API_TOKEN    3     2026-08-09 17:10:38  you@laptop
DB_PASSWORD  1     2026-08-09 17:10:35  you@laptop

$ schain history API_TOKEN
current  since 2026-08-09 17:10:38  you@laptop
1 back   until 2026-08-09 17:10:38  you@laptop
2 back   until 2026-08-09 17:10:37  you@laptop
3 back   until 2026-08-09 17:10:35  you@laptop  absent: reverting removes the key

$ schain history revert API_TOKEN      # or: revert API_TOKEN 2
schain: API_TOKEN restored to the value from 2026-08-09 17:10:38
schain: undo with: schain history revert API_TOKEN
```

**Old values are never printed.** `history` shows what changed and when, never a value; `revert` puts one back without displaying it. That keeps the property that no schain command writes a secret to your terminal.

Reverting is an ordinary change, so it is kept too and can be reverted in turn. That also means the step count shifts after a revert: read `schain history KEY` again before stepping back further. Creating a key is recorded as well, so `revert` on a freshly added key removes it, and a key you `unset` by mistake comes back.

```sh
schain history off             # stop recording in this vault
schain history on [N]          # record again, keeping N (default 3)
schain history purge [KEY...]  # drop what is stored
```

Two things worth knowing before you rely on it:

- **History weakens deletion.** After `unset`, the old value is still in the file until it ages out or you `purge`. If you put a real secret somewhere by mistake, `schain unset KEY` then `schain history purge KEY`. (If you commit your vault, git already keeps every old ciphertext, so this changes nothing there.)
- **A vault holding history is written in a newer on-disk format** (`schain2`), which schain older than 0.0.6 reports as "not a schain vault". A vault switched off with `history off` and purged goes back to the original format, so it stays readable by older builds. Nothing else about the format changed: same crypto, same header, same per-vault salt.

History belongs to one vault file, so these commands act on the nearest vault, never the merged chain.

## Concurrent writes

A vault is one file that several shells, and now several worktrees, can reach. schain refuses to overwrite a vault that changed since it opened it:

```
$ schain set API_TOKEN
passphrase for ~/work: API_TOKEN:
schain: /Users/you/work/.schain changed on disk since it was opened (revision 5, yours is 4); nothing written
(re-run your command to apply it on top, or SCHAIN_FORCE=1 to overwrite)
```

Nothing is written and the other change stands, so re-running is always safe. The window that matters is between opening the vault and saving it, which includes any passphrase or value prompt, so it can be minutes wide.

Vaults holding history carry a revision counter, bumped on every save, shown by `schain history` and named in the message above. Vaults without history have no counter, and are protected by comparing the file's contents instead, which also catches writes by schain older than 0.0.7. `SCHAIN_FORCE=1` writes anyway and drops whatever the other writer did.

This narrows the window rather than closing it: schain takes no lock, so another writer can still land between the check and the rename.
