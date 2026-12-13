# Nested vaults

Every `.schain` from the current directory up to the root is merged, root-most first, nearest wins. A child vault holds only its overrides, so shared credentials live in one place and rotating them is one edit.

```
~/work/.schain              DB_PASSWORD=hunter2  API_TOKEN=prod-tok  SIGNING_KEY=abc
~/work/proj/dev/.schain     API_TOKEN=dev-tok
```

In `~/work/proj/dev`: `DB_PASSWORD=hunter2` and `SIGNING_KEY=abc` are inherited, `API_TOKEN=dev-tok` wins.

With more than one vault in the chain, `schain ls` on a terminal tags each key with the vault it comes from, since that is what you need before rotating one:

```sh
$ schain ls
API_TOKEN     ~/work/proj/dev
DB_PASSWORD   ~/work
SIGNING_KEY   ~/work
```

Piped or redirected output stays bare key names, so `schain ls | ...` keeps working. `-v` forces the tags on, `--plain` forces them off, `--local` lists the nearest vault alone.

`set` writes to the nearest vault, which may be an ancestor; it says so on stderr. `--here` creates a vault in the current directory instead:

```sh
schain set --here API_TOKEN     # creates ./.schain even with a parent vault
```

Each vault keeps its own passphrase and salt. schain unlocks the chain bottom-up and reuses a passphrase that works, so vaults created with the same passphrase prompt once; `schain remember` caches the whole chain (`--local` for the nearest vault only, `--all` for every vault below this directory too), and so does `schain forget`.

Scope of the other commands: `unset` and `passwd` act on the nearest vault only; `ls`, `exec`, the subshell, and `reload` see the merged chain. `$SCHAIN_ACTIVE` holds the chain, `:`-separated, nearest last.

Stopping the walk:

- `SCHAIN_ROOT=1` stored in a vault (`schain set SCHAIN_ROOT=1`) makes it the top of the chain: nothing above it is read. The key itself is never exported.
- `SCHAIN_NO_INHERIT=1` in the environment turns inheritance off entirely, nearest vault only.

A child can override an inherited key but cannot remove one; an empty value means an empty value, not "unset". Unset it in the vault that defines it (`schain ls -v` names that vault).

## Upgrading, deleting, the wrong place

Upgrading from 0.0.1: a nested vault used to hide its ancestors. Now they contribute keys, so variables you did not see before can appear. `SCHAIN_NO_INHERIT=1`, or `SCHAIN_ROOT=1` inside the vault, restores the old scope.

There is no delete command: a vault is just the file, so `rm .schain` (plus `schain forget` if you cached its key). That also takes its history with it.

Running schain commands in the "wrong" place is caught: with no vault in reach it says so, adding where the current shell's env came from if you are inside a schain shell; and operating on a different project's vault than the one your shell came from prints a warning first.
