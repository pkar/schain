package main

import (
	"errors"
	"os/exec"
	"testing"
)

func TestKeychainForgetErrors(t *testing.T) {
	for _, code := range []string{"0", "44", "1", "36"} {
		// Exercise exit status handling without touching the Keychain.
		original := exec.Command("/bin/sh", "-c", "exit "+code).Run()
		err := keychainForgetError(original)
		switch code {
		case "0":
			if err != nil {
				t.Fatal(err)
			}
		case "44":
			if !errors.Is(err, errNoCache) {
				t.Fatalf("missing item: %v", err)
			}
		default:
			if err == nil || errors.Is(err, errNoCache) || !errors.Is(err, original) {
				t.Fatalf("backend error lost: %v", err)
			}
		}
	}
	startErr := errors.New("cannot start security tool")
	if err := keychainForgetError(startErr); !errors.Is(err, startErr) || errors.Is(err, errNoCache) {
		t.Fatalf("start error lost: %v", err)
	}
}
