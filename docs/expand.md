# Paths that follow the vault

Values are stored literally and handed to a child literally. There is one exception, and you ask for it per key:

```sh
$ schain set --expand KUBECONFIG='${SCHAIN_DIR}/kube.yaml'
```

`${SCHAIN_DIR}` is the directory of the vault that defines the key. It is resolved every time the value is injected, and the stored value never changes:

```sh
$ schain ls -v
KUBECONFIG  ~/work/repo/prod  expands ${SCHAIN_DIR}
$ schain exec sh -c 'echo $KUBECONFIG'
/Users/you/work/repo/prod/kube.yaml
```

Three names mean anything, and braces are required:

- `${SCHAIN_DIR}` the directory of the vault the key is defined in
- `${HOME}` your home directory
- `${USER}` your login name

`${SCHAIN_DIR}` is the point of the feature. A path with `$HOME` in it survives moving between machines and is still wrong between two checkouts of one repo, which is how a worktree ends up reading the main checkout's kubeconfig. `${SCHAIN_DIR}` follows the vault, so a checkout with its own vault gets its own paths. It means the vault's directory rather than the current one, so a key defined three levels up expands to that level wherever you run from; bound to the current directory it would just be relative paths with extra steps.

In a linked git worktree the borrowed vault lives in the main checkout, and `${SCHAIN_DIR}` is the directory in **this** checkout that borrowed it. One vault file, and each worktree gets its own path out of it.

## Why it is opt-in

A store built to hold secrets cannot expand every value that looks like it has a variable in it. A bcrypt hash starts `$2y$05$`, and the usual expander reads that as three variables named `2y`, `05` and whatever follows. None of them are set, so what comes back is a hash with holes in it, no error, and the first symptom is a 401 from a registry weeks later.

So: nothing expands unless the key is marked, a bare `$` never starts a reference, and a name outside those three is left exactly as written. `$2y$05$...` is never a candidate, in a marked key or any other.

Two more edges:

- `schain set --expand K=${PWD}/x` is refused at the keyboard, naming what schain does expand. A typo is a complaint now instead of a `${PWD}` found in production later.
- A name schain does expand that resolves to nothing stops the command, naming the key and the vault. `${HOME}/kube.yaml` turning into `/kube.yaml` is not a better outcome than failing.

The mark belongs to the key, not to the one command that set it, so a later `schain set KUBECONFIG=...` keeps expanding rather than silently going literal. `schain set --no-expand KEY=...` takes it back, and `schain unset KEY` takes it with the key.

The list of expanded keys lives in a reserved `SCHAIN_EXPAND` key inside the vault, so this needs no change to the file format and it is never exported. An older schain opens such a vault fine and exports the value with the `${...}` still in it, which is wrong in a way you can see.
