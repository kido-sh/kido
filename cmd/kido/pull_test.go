package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/kido-sh/kido/internal/runtime"
)

func TestCheckPullPolicy(t *testing.T) {
	for _, p := range []string{"missing", "never"} {
		if err := checkPullPolicy(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	for _, p := range []string{"always", "", "Missing"} {
		if err := checkPullPolicy(p); err == nil {
			t.Errorf("%q: accepted", p)
		}
	}
}

func privateTempDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatalf("chmod temp dir 0700: %v", err)
	}
	return dir
}

func TestImageOrPull(t *testing.T) {
	rt, err := runtime.New(privateTempDir(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := imageOrPull(ctx, rt, "nosuch", "never", nil); !errors.Is(err, runtime.ErrNoImage) {
		t.Errorf("never: %v, want ErrNoImage", err)
	}
	var out strings.Builder
	_, err = imageOrPull(ctx, rt, "127.0.0.1:1/nosuch", "missing", &out)
	if err == nil || !strings.HasPrefix(err.Error(), "pull 127.0.0.1:1/nosuch:latest: ") {
		t.Errorf("missing: %v, want a pull error", err)
	}
	if want := "Unable to find image '127.0.0.1:1/nosuch:latest' locally\n"; out.String() != want {
		t.Errorf("output %q, want %q", out.String(), want)
	}
}
