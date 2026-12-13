# Git worktrees

A linked worktree is a second checkout at another path. Vault files are untracked, so a fresh worktree has none of the repo's per-directory vaults, and every key that a child vault existed to override would quietly resolve to whatever an ancestor holds. schain closes that gap at lookup time: inside a linked worktree, a directory with no vault of its own uses the **main checkout's** vault at the same repo-relative path.

```sh
$ cd ~/work/repo/.worktrees/feature/prod
$ schain ls -v
API_TOKEN    ~/work/repo/prod (main checkout)
DB_PASSWORD  ~/work
```

Nothing is copied, so there is nothing to re-sync after rotating a key and nothing to prune after deleting a vault. The main checkout's file is used at its own path, which also means `schain remember` run there covers every worktree, with no second prompt.

```sh
schain worktree     # which vaults this worktree uses, and from where (alias: wt)
```

The rest of the rules:

- **A vault in the worktree wins.** `schain set --here KEY` creates one, for a worktree that should deliberately differ.
- **Writes go to the main checkout.** `set`, `unset`, and `passwd` acting on a borrowed vault change that one file, so a rotation from a worktree is visible everywhere at once. schain names the file on stderr when it does this.
- **`${SCHAIN_DIR}` points here, not there.** A key expanded out of a borrowed vault resolves to the directory in this checkout, so one vault file gives each worktree its own paths (see [Paths that follow the vault](expand.md)).
- **A worktree outside the vault root gets a warning**, naming the vaults the main checkout composes with that this worktree cannot reach.
- Detection reads git's own files (`.git` → `commondir`), so no `git` binary is needed. Borrowing requires a canonical registration inside the main checkout's `.git/worktrees` and a matching `gitdir` backlink. Unregistered or forged metadata does not authorize borrowing. Submodules never borrow. `SCHAIN_NO_WORKTREE=1` turns the whole thing off.
