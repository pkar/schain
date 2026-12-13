# schain

Encrypted per-directory environment variables. Each project keeps its secrets in an encrypted `.schain` file in its own directory. No shell hooks, no daemon, no dependencies. Go stdlib only. macOS and Linux.

## Install

One-liner (uses the prebuilt binary from the latest [release](https://github.com/pkar/schain/releases); needs Go only if none fits your platform):

```sh
curl -fsSL https://raw.githubusercontent.com/pkar/schain/main/install.sh | sh
```

Prebuilt targets: linux amd64/arm64, macOS arm64. Anything else builds from source. The installer resolves one release tag, verifies prebuilt binaries against that release's SHA-256 checksums, and uses the same tag for source builds. This still trusts GitHub and the release publisher; checksums are not independent signatures. Source builds require Go 1.26.8 or newer.

Or with the Go toolchain directly:

```sh
go install github.com/pkar/schain@latest
```

Or from a clone:

```sh
make install
```

`make install` defaults to `~/.local/bin` (created if missing). The installer picks the first user-writable of `/opt/homebrew/bin`, `/usr/local/bin`, `~/.local/bin`; `go install` uses `$GOBIN` or `~/go/bin`. Override the Makefile location with `make install PREFIX=/some/prefix` or `BINDIR=/some/bin`. Warns if the target dir is not on PATH.

## Use

In your project directory, store secrets (values prompted with echo off). First `set` creates the vault and asks for a passphrase:

```sh
$ cd ~/work/infra
$ schain set API_TOKEN DB_PASSWORD
new passphrase for ~/work/infra:
repeat:
creating /Users/you/work/infra/.schain
API_TOKEN:
DB_PASSWORD:
saved 2 key(s)
```

`KEY=value` also works (`schain set DEPLOY_ENV=staging`) and mixes with prompted keys. Careful: inline values land in shell history, use the prompt form for real secrets.

A program storing a secret it made uses `schain set --stdin KEY...`: one line of stdin per key, never echoed and never in argv. The passphrase still comes from the terminal, the cache or `SCHAIN_ASKPASS`.

Then run bare `schain` to get a subshell with the vars set:

```sh
$ schain
passphrase for ~/work/infra:
schain: entering shell with env from ~/work/infra (3 keys), exit to leave
$ ./deploy.sh
$ exit          # secrets gone
```

After `schain set` or `schain unset` inside the subshell, the shell swaps itself for a fresh one with the updated vault (no nesting, one `exit` still leaves); [docs/shell.md](docs/shell.md) has how.

Or wrap a single command:

```sh
$ schain exec make migrate
```

The `.schain` vault is found in the current directory or any parent (like `.git`), so everything works from subdirectories too. It is encrypted; whether to commit it is your call (see [docs/security.md](docs/security.md)).

Other commands:

```sh
schain ls           # list key names
schain ls --local   # only the nearest vault's keys
schain unset KEY    # removes from the nearest vault
schain set --expand KEY='${SCHAIN_DIR}/f'   # value resolved on the way out
schain passwd       # change passphrase (rotates salt)
schain reload       # refresh a schain shell's env (automatic in bash/zsh/fish)
schain worktree     # which vaults a git worktree uses, and from where
schain history      # what changed in this vault, and when
schain help
```

## Docs

| Doc | What's in it |
| --- | --- |
| [docs/vaults.md](docs/vaults.md) | nested vaults, which one a command acts on, stopping the walk, deleting one |
| [docs/shell.md](docs/shell.md) | the subshell, `reload`, why there's no shell hook |
| [docs/expand.md](docs/expand.md) | `set --expand` and `${SCHAIN_DIR}`, and why it's opt-in |
| [docs/history.md](docs/history.md) | `history`, `revert`, `purge`, and two writers on one vault |
| [docs/worktrees.md](docs/worktrees.md) | a linked git worktree borrowing the main checkout's vaults |
| [docs/passphrase.md](docs/passphrase.md) | `remember` and `forget`, the OS caches, `SCHAIN_ASKPASS` and passphrase files |
| [docs/security.md](docs/security.md) | the crypto, the file format's guarantees, what it doesn't protect against |
| [docs/development.md](docs/development.md) | the tests and releasing |

## Security

Report a hole privately, as `SECURITY.md` says. [docs/security.md](docs/security.md) has the design and its limits.

## License

MIT (`LICENSE`), Copyright (c) 2026 pkar. It's Go's standard library and nothing else, so there's no `NOTICE`.
