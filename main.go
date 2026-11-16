package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"
)

const vaultName = ".schain"

// version is stamped by the release build via -ldflags.
var version = "dev"

const usageText = `schain - encrypted per-directory environment variables

The encrypted vault is a ` + vaultName + ` file in your project directory.
Every ` + vaultName + ` from the current directory up to the root is merged,
nearest wins, so a child vault holds only its overrides.

usage:
  schain                   spawn subshell with the chain's env
  schain exec <cmd> ...    run one command with the chain's env
  schain set KEY...        store secrets (values prompted, hidden)
  schain set KEY=value     store secret inline (lands in shell history!)
  schain set --stdin KEY.. read the values from stdin, one line per key,
                           for programs storing what they made
  schain set --here KEY    store in a vault in this directory, creating
                           it even when a parent vault exists
  schain set --expand KEY  resolve ${SCHAIN_DIR}, ${HOME} or ${USER} in
                           this key's value every time it is injected
                           (--no-expand goes back to a literal value)
  schain unset KEY...      remove keys from the nearest vault
  schain ls [--local] [-v] list key names; on a terminal each key is
                           tagged with the vault it comes from (-v forces
                           that, --plain never, --local nearest only)
  schain passwd            change the nearest vault's passphrase
  schain remember [dur]    cache keys for the chain in an OS store; skip
                           passphrase prompts (--local: nearest vault,
                           --all: also every vault below this directory)
                           (macOS: login keychain; linux: kernel keyring)
                           dur: 30m, 8h, 1h30m; bare number = minutes;
                           omitted = no expiry
  schain forget            drop cached keys (--local / --all as above)
  schain reload            refresh a schain shell's env (automatic after
                           set/unset in bash/zsh/fish; elsewhere run as:
                           exec schain reload)
  schain worktree          show which vaults this git worktree uses and
                           which checkout each one lives in (alias: wt)
  schain history [KEY]     what changed in the nearest vault, and when
                           (revert/on/off/purge: schain history --help)

first "schain set" creates ` + vaultName + ` in the current directory.
` + rootKey + ` set in a vault stops the walk there; SCHAIN_NO_INHERIT=1
disables inheritance entirely.
in a linked git worktree, a directory with no vault of its own uses the
main checkout's vault at the same repo-relative path; SCHAIN_NO_WORKTREE=1
turns that off.
set and unset keep the value they replace (3 per key, never printed);
"schain history off" stops that for a vault.
values are stored and injected literally unless "set --expand" says
otherwise for a key. then, and only then, ${SCHAIN_DIR} (the directory of
the vault defining the key), ${HOME} and ${USER} are substituted on the
way into a child; braces are required and no other name means anything,
so a value like $2y$05$... is never touched. "schain ls -v" marks the
keys whose stored value is not what a child sees.
a write is refused if the vault changed since it was opened, so two shells
cannot drop each other's edits; SCHAIN_FORCE=1 writes anyway.
inside a schain subshell, $SCHAIN_ACTIVE holds the chain, nearest last.

with no terminal to type at, a passphrase can come from elsewhere. both
are off unless set, and with neither set schain prompts as it always has:
  SCHAIN_ASKPASS=prog    preferred. runs prog per vault, argv is
                         <prompt> <vault path> open|new, and takes the
                         first line of its stdout. a non-zero exit gives
                         up on that vault. being told the vault is what
                         lets vaults with different passphrases work.
  SCHAIN_PASSPHRASE_FILE=file
                         first line of file, which must be mode 0600.
                         one passphrase for every vault, so reach for
                         SCHAIN_ASKPASS when they differ.
there is no SCHAIN_PASSPHRASE: env vars are inherited by every child of
"schain exec" and readable from /proc/<pid>/environ. secret values for
"schain set KEY" are still typed; pass KEY=value without a terminal.`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "schain:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return cmdSubshell()
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Println(usageText)
		return nil
	case "-v", "--version", "version":
		fmt.Println("schain " + version)
		return nil
	case "exec":
		if len(args) < 2 {
			return fmt.Errorf("usage: schain exec <cmd> [args...]")
		}
		return cmdExec(args[1:])
	case "set":
		return cmdSet(args[1:])
	case "unset":
		return cmdUnset(args[1:])
	case "ls", "list":
		return cmdLs(args[1:])
	case "passwd":
		return cmdPasswd()
	case "remember":
		return cmdRemember(args[1:])
	case "forget":
		return cmdForget(args[1:])
	case "reload":
		return cmdReload()
	case "worktree", "wt":
		return cmdWorktree(args[1:])
	case "history":
		return cmdHistory(args[1:])
	default:
		return fmt.Errorf("unknown command %q (see schain --help)", args[0])
	}
}

// mustFindVault resolves the nearest vault, for commands that write to
// exactly one vault (set, unset, passwd).
func mustFindVault() (string, error) {
	path, err := findVault()
	if err != nil {
		return "", err
	}
	if path == "" {
		return "", noVaultErr()
	}
	warnForeign(path)
	return path, nil
}

func noVaultErr() error {
	if active := activeChain(); len(active) > 0 {
		return fmt.Errorf("no %s here or in any parent\n(this shell's env came from %s; cd there to manage it)",
			vaultName, display(active[len(active)-1]))
	}
	return fmt.Errorf("no %s here or in any parent (create with: schain set KEY)", vaultName)
}

// warnForeign notes when the vault in reach is not part of the chain this
// shell's env came from.
func warnForeign(path string) {
	active := activeChain()
	if len(active) == 0 {
		return
	}
	for _, p := range active {
		if p == path {
			return
		}
	}
	fmt.Fprintf(os.Stderr, "schain: warning: operating on %s, but this shell's env came from %s\n",
		display(path), display(active[len(active)-1]))
}

// noteTarget warns when a write lands in the main checkout of a linked
// worktree: it is one file, so the change is visible from every checkout,
// not just this one. Reports whether it said anything.
func noteTarget(path string) bool {
	if !isBorrowed(path) {
		return false
	}
	fmt.Fprintf(os.Stderr, "schain: writing to %s in the main checkout (shared with every worktree; use --here for a local one)\n", path)
	return true
}

// display shortens a path for prompts: /Users/x/work/app/.schain -> ~/work/app
func display(path string) string {
	return displayDir(filepath.Dir(path))
}

func displayDir(dir string) string {
	if home, err := os.UserHomeDir(); err == nil {
		if rel, err := filepath.Rel(home, dir); err == nil && !strings.HasPrefix(rel, "..") {
			return filepath.Join("~", rel)
		}
	}
	return dir
}

// unlock opens one vault, trying the OS key cache before prompting.
func unlock(path string) (*vault, error) {
	if v := openCached(path); v != nil {
		return v, nil
	}
	pass, err := askPassphrase(path, askOpen)
	if err != nil {
		return nil, err
	}
	defer wipe(pass)
	return openVault(path, pass)
}

func newPassphrase(path string) ([]byte, error) {
	p1, err := askPassphrase(path, askNew)
	if err != nil {
		return nil, err
	}
	if len(p1) == 0 {
		return nil, fmt.Errorf("empty passphrase not allowed")
	}
	// The repeat catches a typo at the keyboard. Asking a program the
	// same question twice proves nothing, so it is not asked.
	if passphraseSource() != "" {
		return p1, nil
	}
	p2, err := promptSecret("repeat: ")
	if err != nil {
		return nil, err
	}
	defer wipe(p2)
	if !bytes.Equal(p1, p2) {
		wipe(p1)
		return nil, fmt.Errorf("passphrases do not match")
	}
	return p1, nil
}

const setUsage = "usage: schain set [--here] [--expand|--no-expand] [--stdin] KEY... | KEY=value..."

// setInput is where set --stdin reads values. Tests swap it.
var setInput io.Reader = os.Stdin

func cmdSet(args []string) error {
	here, expand, literal, stdin := false, false, false, false
	for len(args) > 0 && strings.HasPrefix(args[0], "--") {
		switch args[0] {
		case "--stdin":
			stdin = true
			stdinIsValues = true
		case "--here", "--local":
			here = true
		case "--expand":
			expand = true
		case "--no-expand":
			literal = true
		default:
			return fmt.Errorf("%s", setUsage)
		}
		args = args[1:]
	}
	if expand && literal {
		return fmt.Errorf("--expand and --no-expand contradict each other")
	}
	if len(args) == 0 {
		return fmt.Errorf("%s", setUsage)
	}
	// Vet every key before unlocking anything, so a typo cannot come to
	// light halfway through a run of prompts. Values given inline are
	// vetted here too; the ones still to be typed have to wait.
	for _, arg := range args {
		k, inline, hasInline := strings.Cut(arg, "=")
		if k == "" || strings.ContainsAny(k, "\x00") {
			return fmt.Errorf("invalid key %q", k)
		}
		if strings.HasPrefix(k, "-") {
			return fmt.Errorf("invalid key %q (flags must come before keys)", k)
		}
		if !expand {
			continue
		}
		if reserved[k] {
			return fmt.Errorf("%s configures the vault and is never exported; --expand would do nothing", k)
		}
		if strings.Contains(k, ",") {
			return fmt.Errorf("cannot --expand %q: the list of expanded keys is comma-separated", k)
		}
		if hasInline {
			if err := checkExpand(k, inline); err != nil {
				return err
			}
		}
	}
	path, err := findVault()
	if err != nil {
		return err
	}
	cwd, err := workDir()
	if err != nil {
		return err
	}
	local := filepath.Join(cwd, vaultName)
	if here && path != local {
		path = "" // ignore ancestors, create one here
	}
	var v *vault
	if path == "" {
		path = local
		pass, err := newPassphrase(path)
		if err != nil {
			return err
		}
		v, err = newVault(pass)
		wipe(pass)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "creating %s\n", path)
		// A running schain shell keeps the chain it started with.
		if len(activeChain()) > 0 {
			fmt.Fprintf(os.Stderr, "schain: this shell's env predates %s; exit and re-enter to pick it up\n", path)
		}
	} else {
		// Writing somewhere other than here changes a broader scope than
		// the directory the user is standing in; say so.
		if !noteTarget(path) && filepath.Dir(path) != cwd {
			fmt.Fprintf(os.Stderr, "schain: writing to %s (no vault here; use --here to create one)\n", path)
		}
		v, err = unlock(path)
		if err != nil {
			return err
		}
	}
	defer v.close()
	for _, arg := range args {
		k, val, hasInline := strings.Cut(arg, "=")
		if !hasInline {
			var typed []byte
			if stdin {
				// One line per key, never echoed: for a program handing
				// over a value it made, while the passphrase still comes
				// from the terminal.
				typed, err = readLine(setInput)
				if err != nil || len(typed) == 0 {
					return fmt.Errorf("--stdin: no value for %s", k)
				}
			} else if typed, err = promptSecret(k + ": "); err != nil {
				return err
			}
			val = string(typed)
			wipe(typed)
			if expand {
				if err := checkExpand(k, val); err != nil {
					return err
				}
			}
		}
		v.put(k, val)
		// Expansion is a property of the key, so it survives later writes
		// to it: "set K=..." on an expanded key would otherwise turn it
		// literal without saying so, and the path would quietly go wrong.
		if expand || literal {
			v.setExpand(k, expand)
		}
	}
	if err := v.save(path); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "saved %d key(s)\n", len(args))
	return nil
}

func cmdUnset(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: schain unset KEY...")
	}
	path, err := mustFindVault()
	if err != nil {
		return err
	}
	noteTarget(path)
	v, err := unlock(path)
	if err != nil {
		return err
	}
	defer v.close()
	for _, k := range args {
		if _, ok := v.Secrets[k]; !ok {
			if owner := inheritedFrom(k); owner != "" {
				return fmt.Errorf("%q is inherited from %s; unset it there", k, owner)
			}
			if paths, _ := findVaults(); len(paths) > 1 {
				return fmt.Errorf("no key %q in %s\n(inherited keys must be unset in the vault that defines them; see: schain ls -v)", k, path)
			}
			return fmt.Errorf("no key %q", k)
		}
		v.drop(k)
	}
	return v.save(path)
}

func cmdLs(args []string) error {
	local, verbose, plain := false, false, false
	for _, a := range args {
		switch a {
		case "--local":
			local = true
		case "-v", "--verbose":
			verbose = true
		case "--plain":
			plain = true
		default:
			return fmt.Errorf("usage: schain ls [--local] [-v] [--plain]")
		}
	}
	if local {
		path, err := mustFindVault()
		if err != nil {
			return err
		}
		v, err := unlock(path)
		if err != nil {
			return err
		}
		defer v.close()
		label := func(k string) (string, string) { return display(path), expandNote(v, k) }
		return printKeys(v.keys(), label, verbose, plain)
	}
	c, err := openChain()
	if err != nil {
		return err
	}
	defer c.close()
	secrets := c.secrets()
	defer wipeMap(secrets)
	// With more than one vault in play, which vault owns a key is the
	// thing you need before rotating it: show it unless the output is
	// being piped somewhere that expects bare key names.
	if len(c.vaults) > 1 && !plain {
		verbose = verbose || isTerminal(os.Stdout)
	}
	_, borrowed, err := resolveVaults()
	if err != nil {
		return err
	}
	label := func(k string) (string, string) {
		def, p := c.definerOf(k)
		if borrowed[p] != "" {
			return display(p) + " (main checkout)", expandNote(def, k)
		}
		return display(p), expandNote(def, k)
	}
	return printKeys(sortedKeys(secrets), label, verbose, plain)
}

// printKeys lists keys, and with -v the vault each comes from plus a note
// for anything about that key a plain listing would hide.
func printKeys(keys []string, label func(string) (string, string), verbose, plain bool) error {
	if plain || !verbose {
		for _, k := range keys {
			fmt.Println(k)
		}
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	for _, k := range keys {
		src, note := label(k)
		if note == "" {
			fmt.Fprintf(w, "%s\t%s\n", k, src)
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", k, src, note)
	}
	return w.Flush()
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func cmdPasswd() error {
	path, err := mustFindVault()
	if err != nil {
		return err
	}
	noteTarget(path)
	v, err := unlock(path)
	if err != nil {
		return err
	}
	defer v.close()
	pass, err := newPassphrase(path)
	if err != nil {
		return err
	}
	defer wipe(pass)
	if err := v.rekey(pass); err != nil {
		return err
	}
	forgetCache(path) // stale after rekey; best effort
	return v.save(path)
}

func cmdRemember(args []string) error {
	scope, args, err := scopeFlag(args, "remember", "[duration]")
	if err != nil {
		return err
	}
	if len(args) > 1 {
		return fmt.Errorf("usage: schain remember [--local|--all] [duration]")
	}
	ttl := 0
	if len(args) == 1 {
		d, err := parseTTL(args[0])
		if err != nil {
			return err
		}
		ttl = d
	}
	if scope == scopeAll {
		paths, err := allVaults()
		if err != nil {
			return err
		}
		done, _, err := eachVault(paths, func(p string, v *vault) error {
			return rememberVault(p, v, ttl)
		})
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "schain: cached %d of %d vault(s); no passphrase until forget\n", done, len(paths))
		return nil
	}
	if scope == scopeLocal {
		path, err := mustFindVault()
		if err != nil {
			return err
		}
		v, err := unlock(path)
		if err != nil {
			return err
		}
		defer v.close()
		return rememberOne(path, v, ttl)
	}
	c, err := openChain()
	if err != nil {
		return err
	}
	defer c.close()
	for i, v := range c.vaults {
		if err := rememberOne(c.paths[i], v, ttl); err != nil {
			return err
		}
	}
	return nil
}

func rememberVault(path string, v *vault, ttl int) error {
	payload := cachePayload(v.salt, v.key)
	defer wipe(payload)
	return storeCache(path, payload, ttl)
}

func rememberOne(path string, v *vault, ttl int) error {
	if err := rememberVault(path, v, ttl); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "schain: key for %s cached; no passphrase until forget\n", display(path))
	return nil
}

// Which vaults remember/forget act on.
type scope int

const (
	scopeChain scope = iota // the chain for cwd (default)
	scopeLocal              // nearest vault only
	scopeAll                // the chain plus every vault underneath cwd
)

// scopeFlag pulls a leading --local/--all off the arguments.
func scopeFlag(args []string, cmd, tail string) (scope, []string, error) {
	if len(args) == 0 {
		return scopeChain, args, nil
	}
	switch args[0] {
	case "--local":
		return scopeLocal, args[1:], nil
	case "--all", "-a":
		return scopeAll, args[1:], nil
	}
	if strings.HasPrefix(args[0], "-") {
		return 0, nil, fmt.Errorf("usage: schain %s [--local|--all] %s", cmd, tail)
	}
	return scopeChain, args, nil
}

// parseTTL accepts Go durations ("30m", "8h", "1h30m", "90s"); a bare
// number means minutes.
func parseTTL(s string) (int, error) {
	// Bound before multiplication/conversion, including on 32-bit hosts and
	// before the kernel's seconds field could truncate a large duration.
	const maxTTLSeconds = 1<<31 - 1
	if n, err := strconv.Atoi(s); err == nil {
		if n <= 0 || n > maxTTLSeconds/60 {
			return 0, fmt.Errorf("bad duration %q", s)
		}
		return n * 60, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < time.Second || d/time.Second > maxTTLSeconds {
		return 0, fmt.Errorf("bad duration %q (use 30m, 8h, 1h30m, or minutes as a bare number)", s)
	}
	return int(d / time.Second), nil
}

func cmdForget(args []string) error {
	scope, args, err := scopeFlag(args, "forget", "")
	if err != nil {
		return err
	}
	if len(args) > 0 {
		return fmt.Errorf("usage: schain forget [--local|--all]")
	}
	var paths []string
	if scope == scopeAll {
		if paths, err = allVaults(); err != nil {
			return err
		}
	} else {
		if paths, err = findVaults(); err != nil {
			return err
		}
		if len(paths) == 0 {
			return noVaultErr()
		}
		warnForeign(paths[0])
		if scope == scopeLocal {
			paths = paths[:1]
		}
	}
	// --all can be hundreds of vaults, and on macOS each one is its own
	// `security` process, so they go at once.
	n := 0
	var failures []error
	for i, err := range forEach(paths, forgetCache) {
		if err != nil {
			if !errors.Is(err, errNoCache) {
				failures = append(failures, fmt.Errorf("forget %s: %w", display(paths[i]), err))
			}
			continue
		}
		n++
		if scope != scopeAll {
			fmt.Fprintf(os.Stderr, "schain: forgot cached key for %s\n", display(paths[i]))
		}
	}
	if scope == scopeAll {
		fmt.Fprintf(os.Stderr, "schain: forgot %d cached key(s) across %d vault(s)\n", n, len(paths))
	}
	if len(failures) > 0 {
		return errors.Join(failures...)
	}
	if scope == scopeAll {
		return nil
	}
	if n == 0 {
		return fmt.Errorf("nothing cached for %s", display(paths[0]))
	}
	return nil
}

// secretEnviron builds the child environment: current env minus any keys
// being (re)set, plus the merged secrets and schain markers. Stripping
// first matters on reload: getenv returns the first match, so a stale
// duplicate would shadow the fresh value. SCHAIN_ACTIVE holds the whole
// chain, nearest last.
func secretEnviron(secrets map[string]string, paths []string, shell string) ([]string, error) {
	skip := map[string]bool{"SCHAIN_ACTIVE": true, "SCHAIN_SHELL": true, "SCHAIN_KEYS": true}
	if os.Getenv("SCHAIN_ACTIVE") != "" {
		var previous []string
		if err := json.Unmarshal([]byte(os.Getenv("SCHAIN_KEYS")), &previous); err != nil || previous == nil {
			return nil, fmt.Errorf("missing or invalid schain key inventory; exit this shell and re-enter schain")
		}
		for _, k := range previous {
			if k == "" || strings.ContainsAny(k, "=\x00") {
				return nil, fmt.Errorf("invalid schain key inventory; exit this shell and re-enter schain")
			}
			skip[k] = true
		}
	}
	for k, val := range secrets {
		if k == "" || strings.ContainsAny(k, "=\x00") || strings.ContainsRune(val, '\x00') {
			return nil, fmt.Errorf("vault contains an invalid environment entry")
		}
		skip[k] = true
	}
	var env []string
	for _, kv := range os.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if !skip[k] {
			env = append(env, kv)
		}
	}
	keys := make([]string, 0, len(secrets))
	for _, k := range sortedKeys(secrets) {
		// Internal markers must never be shadowed by vault entries.
		if k == "SCHAIN_ACTIVE" || k == "SCHAIN_SHELL" || k == "SCHAIN_KEYS" {
			continue
		}
		env = append(env, k+"="+secrets[k])
		keys = append(keys, k)
	}
	inventory, _ := json.Marshal(keys) // a string slice cannot fail to marshal
	env = append(env, "SCHAIN_KEYS="+string(inventory))
	env = append(env, "SCHAIN_ACTIVE="+strings.Join(paths, string(os.PathListSeparator)))
	if shell != "" {
		env = append(env, "SCHAIN_SHELL="+shell)
	}
	return env, nil
}

// chainLabel describes where the env came from, e.g. "~/work/app +1 inherited".
func chainLabel(c *chain) string {
	_, near := c.nearest()
	label := display(near)
	if n := len(c.vaults) - 1; n > 0 {
		label += fmt.Sprintf(" +%d inherited", n)
	}
	return label
}

func enterShell(c *chain) error {
	// Prefer the shell recorded at first entry: on `exec schain reload`
	// the parent process is the terminal, not the shell, so parent
	// detection would misfire.
	shell := os.Getenv("SCHAIN_SHELL")
	if shell == "" {
		shell = currentShell()
	}
	_, near := c.nearest()
	secrets, err := c.env()
	if err != nil {
		c.close()
		return err
	}
	setMarker(display(near))
	env, err := secretEnviron(secrets, c.paths, shell)
	if err != nil {
		wipeMap(secrets)
		c.close()
		return err
	}
	argv, env := subshellLaunch(shell, env)
	fmt.Fprintf(os.Stderr, "schain: entering shell with env from %s (%d keys), exit to leave\n",
		chainLabel(c), len(secrets))
	wipeMap(secrets)
	c.close()
	return execReplace(shell, argv, env)
}

func cmdSubshell() error {
	if active := activeChain(); len(active) > 0 {
		return fmt.Errorf("already inside a schain shell for %s\n(exit first, or refresh env with: exec schain reload)", display(active[len(active)-1]))
	}
	c, err := openChain()
	if err != nil {
		return err
	}
	return enterShell(c)
}

// cmdReload re-enters the subshell for the vault this shell came from,
// picking up changes made since. Run as `exec schain reload` so the new
// shell replaces the current one instead of nesting inside it.
func cmdReload() error {
	active := activeChain() // root-most first
	if len(active) == 0 {
		return fmt.Errorf("not inside a schain shell (enter one with: schain)")
	}
	for _, p := range active {
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("vault %s no longer exists", display(p))
		}
	}
	c, err := loadChain(reversed(active))
	if err != nil {
		return err
	}
	return enterShell(c)
}

// currentShell returns the shell schain was invoked from (its parent
// process), so the subshell matches what the user is actually typing in,
// even when $SHELL disagrees. Falls back to $SHELL, then /bin/sh.
func currentShell() string {
	if p := parentShellPath(); p != "" {
		return p
	}
	if s := os.Getenv("SHELL"); s != "" {
		return s
	}
	return "/bin/sh"
}

var shellNames = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "fish": true,
	"ksh": true, "tcsh": true, "csh": true, "dash": true,
}

func parentShellPath() string {
	ppid := strconv.Itoa(os.Getppid())
	name := ""
	if p, err := os.Readlink("/proc/" + ppid + "/exe"); err == nil {
		name = p // linux
	} else if out, err := exec.Command("ps", "-p", ppid, "-o", "comm=").Output(); err == nil {
		name = strings.TrimSpace(string(out))
	}
	name = strings.TrimPrefix(name, "-") // login shells have a leading dash
	if name == "" || !shellNames[filepath.Base(name)] {
		return "" // parent is not a shell (script, editor, ...)
	}
	if strings.Contains(name, "/") {
		return name
	}
	if lp, err := exec.LookPath(name); err == nil {
		return lp
	}
	return ""
}

func cmdExec(cmdline []string) error {
	c, err := openChain()
	if err != nil {
		return err
	}
	bin, err := exec.LookPath(cmdline[0])
	if err != nil {
		c.close()
		return err
	}
	secrets, err := c.env()
	if err != nil {
		c.close()
		return err
	}
	env, err := secretEnviron(secrets, c.paths, "")
	wipeMap(secrets)
	c.close()
	if err != nil {
		return err
	}
	return execReplace(bin, cmdline, env)
}

// execReplace replaces the schain process, so secrets never sit in a
// lingering parent process.
func execReplace(bin string, argv []string, env []string) error {
	return syscall.Exec(bin, argv, env)
}
