# The subshell

Changing secrets from inside the subshell just works: after `schain set` or `schain unset`, the shell swaps itself for a fresh one with the updated vault (no nesting, one `exit` still leaves). A shell's environment is fixed at start, so schain defines a `schain` wrapper function inside its own subshells that runs `exec schain reload` after env-changing commands. Bare `schain` and `schain reload` inside a subshell also refresh. In shells other than bash/zsh/fish, refresh manually with `exec schain reload`.

Reload removes all previously injected keys before adding the current ones, including keys deleted from the vault. `$SCHAIN_KEYS` records key names only for this purpose; do not edit it. Shells entered with an older schain lack this inventory and must be exited and re-entered after upgrading. Pre-existing values shadowed by vault keys are not restored on reload. Already-running children retain their old environment; revoking a credential at its issuer is still necessary when it must stop working everywhere.

## Why no shell hook

A child process cannot modify its parent shell's environment. Tools that appear to do that install a hook into your shell rc. schain instead either `exec`s your command directly, or `exec`s a fresh shell with the secrets in its environment. Exit the shell and the secrets are gone.

The subshell is the same shell you invoked schain from (detected from the parent process, `$SHELL` as fallback) and starts as a login shell on macOS, matching terminal behavior, so your usual config loads. Its prompt is prefixed with `(schain ~/path/to/project) ` so it is obvious which shell holds which vault's secrets, wherever you cd. That works without touching your rc files: schain writes a throwaway init file that sources your normal startup files, prepends the marker, and deletes itself (bash, zsh, and fish; other shells get no marker). `$SCHAIN_ACTIVE` holds the vault chain (`:`-separated, nearest last) inside the subshell and guards against nesting.
