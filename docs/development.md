# Development

```sh
make vet
make test
```

Covers roundtrip, wrong passphrase, per-byte tamper rejection, rekey, truncation, cache payload parsing, file permissions, chain composition (inherit, override, depth, prompt counts, caching, `set --here`, inherited `unset`, walk stops), bulk `--all` (recursive discovery, passphrase reuse across scattered vaults, skipping vaults that will not open), and git worktrees (borrowing, local override, writes reaching the main checkout, submodules excluded, unreachable-ancestor warning, plus one test against a real `git worktree add`), and history (format round trip, cap and ordering, creation and deletion, revert including to-absent and undo-the-undo, off/purge returning the file to the old format, and that no value reaches stdout), and concurrent writes (a stale copy is refused with both formats, the counter advances once per save, `SCHAIN_FORCE` overrides, and a vault that vanished or appeared underneath is not written), and non-interactive input (the helper is asked once per vault and told which one, `remember --all` over vaults with different passphrases, a refusal skipping one vault while an unrunnable helper stops the run, creating a vault without a confirmation, a wrong answer not falling back to the terminal, passphrase files refused over their mode, output handling down to CRLF and a helper that never stops writing, and that with neither mechanism set the prompts are unchanged), and value expansion (bare dollars and unknown names left alone, the defining vault's directory rather than the nearest or the current one, a borrowed vault resolving into the worktree, opt-in refused for names schain does not expand, the mark surviving a later plain `set`, and `unset` clearing it).

## Releasing

Push a `v*` tag from a clean, tested `main`:

```sh
git tag -a vX.Y.Z -m 'what changed'
git push origin vX.Y.Z
```

`.github/workflows/release.yml` runs the tests on Linux and macOS, then
cross-builds stripped `CGO_ENABLED=0` binaries for linux amd64/arm64 and
macOS arm64, writes `checksums.txt` and publishes a GitHub release with
generated notes and `LICENSE`. `install.sh` reads that release.
