package main

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestForgetReportsFailures(t *testing.T) {
	denied := errors.New("synthetic permission denied")
	for _, tc := range []struct {
		name                string
		args                []string
		parentErr, childErr error
		wantErr             bool
	}{
		{"partial chain", nil, denied, nil, true},
		{"all failed", []string{"--all"}, denied, denied, true},
		{"local failed", []string{"--local"}, nil, denied, true},
		{"missing and failed", nil, errNoCache, denied, true},
		{"missing and removed", nil, errNoCache, nil, false},
		{"all missing", []string{"--all"}, errNoCache, errNoCache, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := tree(t, "child")
			parent := mkVault(t, d[0], "synthetic", nil)
			child := mkVault(t, d[1], "synthetic", nil)
			t.Chdir(d[1])
			t.Setenv("SCHAIN_ACTIVE", "")
			old := forgetCache
			t.Cleanup(func() { forgetCache = old })
			var mu sync.Mutex
			attempted := map[string]bool{}
			forgetCache = func(path string) error {
				mu.Lock()
				defer mu.Unlock()
				attempted[path] = true
				switch path {
				case parent:
					return tc.parentErr
				case child:
					return tc.childErr
				default:
					return errNoCache
				}
			}
			captureStderr(t)
			err := cmdForget(tc.args)
			if (err != nil) != tc.wantErr {
				t.Fatalf("forget error = %v, want error %v", err, tc.wantErr)
			}
			if tc.wantErr && !errors.Is(err, denied) {
				t.Fatalf("lost backend failure: %v", err)
			}
			for path, failure := range map[string]error{parent: tc.parentErr, child: tc.childErr} {
				if attempted[path] && failure == denied && !strings.Contains(err.Error(), display(path)) {
					t.Errorf("failure does not identify %s: %v", path, err)
				}
			}
			if !attempted[child] || (len(tc.args) == 0 || tc.args[0] == "--all") && !attempted[parent] {
				t.Fatal("did not attempt every selected vault")
			}
		})
	}
}

func TestSetInvalidKeyDoesNotLeakValue(t *testing.T) {
	const secret = "synthetic-secret-do-not-log"
	for _, key := range []string{"", "bad\x00key"} {
		err := run([]string{"set", key + "=" + secret})
		if err == nil || strings.Contains(err.Error(), secret) {
			t.Fatalf("invalid key error exposed value: %v", err)
		}
		if want := fmt.Sprintf("invalid key %q", key); err.Error() != want {
			t.Fatalf("error = %q, want %q", err, want)
		}
	}
}
