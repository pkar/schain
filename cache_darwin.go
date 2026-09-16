package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
)

// macOS: login keychain via the system /usr/bin/security tool. Items are
// created and read through the same tool, so no GUI permission prompt.
// The keychain has no native TTL, so expiry is enforced two ways: an
// expiry timestamp inside the payload (checked, and the entry deleted,
// on next use) plus a detached sleeper process that deletes the item on
// schedule. The sleeper dies on reboot/logout; the embedded timestamp
// still holds, so schain never honors an expired entry either way.

const securityBin = "/usr/bin/security"

func keychainService(vaultPath string) string { return "schain:" + vaultPath }

func account() string {
	if u := os.Getenv("USER"); u != "" {
		return u
	}
	return "schain"
}

// cacheStore writes the payload via `security -i` (commands on stdin) so
// the secret never appears in an argv visible to `ps`. The portable
// command builder validates the payload and quotes account/service names.
func cacheStore(vaultPath string, payload []byte, ttlSeconds int) error {
	payload, err := payloadWithExpiry(payload, ttlSeconds)
	if err != nil {
		return err
	}
	defer wipe(payload)
	cmd, err := securityStoreCommand(securityBin, account(), keychainService(vaultPath), payload)
	if err != nil {
		return err
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("keychain store failed: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if ttlSeconds > 0 {
		scheduleDelete(vaultPath, ttlSeconds)
	}
	return nil
}

// scheduleDelete spawns a detached sleeper that removes the keychain
// item when the TTL elapses. Best effort: it does not survive reboot,
// but the embedded expiry timestamp covers that case.
func scheduleDelete(vaultPath string, ttlSeconds int) {
	quoted := "'" + strings.ReplaceAll(keychainService(vaultPath), "'", `'\''`) + "'"
	script := fmt.Sprintf("sleep %d; %s delete-generic-password -s %s >/dev/null 2>&1",
		ttlSeconds, securityBin, quoted)
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err == nil {
		cmd.Process.Release()
	}
}

func cacheLoad(vaultPath string) ([]byte, error) {
	out, err := exec.Command(securityBin,
		"find-generic-password", "-s", keychainService(vaultPath), "-w").Output()
	if err != nil {
		return nil, errNoCache
	}
	return []byte(strings.TrimSpace(string(out))), nil
}

func cacheForget(vaultPath string) error {
	err := exec.Command(securityBin,
		"delete-generic-password", "-s", keychainService(vaultPath)).Run()
	return keychainForgetError(err)
}

func keychainForgetError(err error) error {
	if err != nil {
		// security returns the OSStatus as an exit code: errSecItemNotFound
		// (-25300) becomes 44. Other failures must reach the caller.
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 44 {
			return errNoCache
		}
		return fmt.Errorf("keychain delete failed: %w", err)
	}
	return nil
}
