package main

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestWorktreeRejectsUnsafeMetadata(t *testing.T) {
	if dir := os.Getenv("SCHAIN_TEST_METADATA_DIR"); dir != "" {
		if got := findWorktree(dir); got != nil {
			t.Fatalf("accepted unsafe metadata: %+v", got)
		}
		return
	}
	for _, path := range []string{"wt/.git", "repo/.git/worktrees/wt/commondir", "repo/.git/worktrees/wt/gitdir"} {
		for _, kind := range []string{"fifo", "oversized", "device"} {
			t.Run(path+"/"+kind, func(t *testing.T) {
				at := layout(t, "repo", "wt")
				fakeWorktree(t, at("repo"), at("wt"), "wt")
				if err := os.Remove(at(path)); err != nil {
					t.Fatal(err)
				}
				var err error
				switch kind {
				case "fifo":
					err = syscall.Mkfifo(at(path), 0600)
				case "oversized":
					err = os.WriteFile(at(path), []byte(strings.Repeat("x", maxGitMetadataSize+1)), 0600)
				case "device":
					err = os.Symlink("/dev/zero", at(path))
				}
				if err != nil {
					t.Fatal(err)
				}
				// A regression must fail promptly rather than hang the test suite
				// or read an unlimited device stream in this process.
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestWorktreeRejectsUnsafeMetadata$")
				cmd.Env = append(os.Environ(), "SCHAIN_TEST_METADATA_DIR="+at("wt"))
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("unsafe metadata was not rejected promptly: %v (%v): %s", err, ctx.Err(), out)
				}
			})
		}
	}
}
