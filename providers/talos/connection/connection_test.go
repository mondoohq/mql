// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	clientconfig "github.com/siderolabs/talos/pkg/machinery/client/config"
	"go.mondoo.com/mql/llx"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestWrapRefusal(t *testing.T) {
	denied := status.Error(codes.PermissionDenied, "not authorized")
	if err := wrap(denied); !errors.Is(err, ErrNeedsAdmin) {
		t.Errorf("wrap(PermissionDenied) = %v, want ErrNeedsAdmin", err)
	}
	// The status code survives the wrapping, for callers that read it.
	if err := wrap(denied); status.Code(err) != codes.PermissionDenied {
		t.Errorf("wrap(PermissionDenied) lost the status: %v", err)
	}
	if err := wrap(fmt.Errorf("stream: %w", denied)); !errors.Is(err, ErrNeedsAdmin) {
		t.Errorf("wrap(wrapped PermissionDenied) = %v, want ErrNeedsAdmin", err)
	}

	var lerr *llx.Error
	if err := wrap(denied); !errors.As(err, &lerr) || lerr.Kind != llx.ErrorKind_ERROR_KIND_FORBIDDEN {
		t.Fatalf("wrap(PermissionDenied) = %v, want Forbidden", err)
	}
	if len(lerr.Permissions) != 1 || lerr.Permissions[0] != "os:admin" {
		t.Errorf("wrap(PermissionDenied) permissions = %v, want [os:admin]", lerr.Permissions)
	}
}

// Synthetic: the kinds of the other gRPC codes a node can answer with.
func TestWrapKinds(t *testing.T) {
	for code, want := range map[codes.Code]llx.ErrorKind{
		codes.Unauthenticated: llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED,
		codes.Unavailable:     llx.ErrorKind_ERROR_KIND_UNAVAILABLE,
		codes.Unimplemented:   llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE,
		codes.Internal:        llx.ErrorKind_ERROR_KIND_UNSPECIFIED,
	} {
		if got := llx.KindOf(wrap(status.Error(code, "x"))); got != want {
			t.Errorf("wrap(%s) kind = %s, want %s", code, got, want)
		}
	}
	if err := wrap(status.Error(codes.NotFound, "x")); !IsNotFound(err) {
		t.Errorf("wrap(NotFound) = %v, want IsNotFound", err)
	}
}

// A transport error is never a refusal, even when its message says so.
func TestWrapTransportError(t *testing.T) {
	for _, err := range []error{
		status.Error(codes.Unavailable, "connection error: PermissionDenied by proxy"),
		errors.New("dial tcp 10.5.0.2:50000: PermissionDenied"),
	} {
		if got := wrap(err); errors.Is(got, ErrNeedsAdmin) {
			t.Errorf("wrap(%v) = ErrNeedsAdmin, want a plain error", err)
		}
	}
}

func TestIsNotFound(t *testing.T) {
	if !IsNotFound(status.Error(codes.NotFound, "resource doesn't exist")) {
		t.Error("IsNotFound(NotFound status) = false")
	}
	if !IsNotFound(fmt.Errorf("get: %w", status.Error(codes.NotFound, "x"))) {
		t.Error("IsNotFound(wrapped NotFound status) = false")
	}
	for _, err := range []error{
		nil,
		errors.New("NotFound in the message only"),
		status.Error(codes.Unavailable, "resource doesn't exist"),
	} {
		if IsNotFound(err) {
			t.Errorf("IsNotFound(%v) = true", err)
		}
	}
}

func TestEndpointHost(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		// Synthetic: endpoint forms talosctl accepts; no target showed these.
		{"127.0.0.1:55952", "127.0.0.1"},
		{"10.5.0.2", "10.5.0.2"},
		{"talos.example.com:50000", "talos.example.com"},
		{"talos.example.com", "talos.example.com"},
		{"[fd00::2]:50000", "fd00::2"},
		{"[fd00::2]", "fd00::2"},
		{"fd00::2", "fd00::2"},
	} {
		if got := endpointHost(tc.in); got != tc.want {
			t.Errorf("endpointHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// Measured: Talos client library 1.14, 2026-12-23. Its Open creates the file it
// does not find, with an empty context.
func TestOpenTalosconfigWritesNothing(t *testing.T) {
	home := t.TempDir()
	t.Setenv("TALOS_HOME", home)
	missing := filepath.Join(home, "missing.yaml")

	if _, err := openTalosconfig(missing); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("openTalosconfig(missing) = %v, want a file that does not exist", err)
	}
	t.Setenv("TALOSCONFIG", missing)
	cfg, err := openTalosconfig("")
	if err != nil || len(cfg.Contexts) != 0 {
		t.Errorf("openTalosconfig without any file = %v, %v, want an empty talosconfig", cfg, err)
	}
	if left, _ := os.ReadDir(home); len(left) != 0 {
		t.Errorf("reading the talosconfig created %v", left)
	}

	// TALOSCONFIG names a file that is not there, and the default one is.
	if err := os.WriteFile(filepath.Join(home, "config"), []byte("context: a\ncontexts:\n  a:\n    endpoints: [192.0.2.1]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, err = openTalosconfig(""); err != nil || cfg.Context != "a" {
		t.Errorf("openTalosconfig with a default file = %v, %v, want its context a", cfg, err)
	}
}

func TestCheckContext(t *testing.T) {
	// Synthetic: talosconfig shapes; no target showed these.
	cfg := &clientconfig.Config{
		Context: "dev",
		Contexts: map[string]*clientconfig.Context{
			"dev":   {Endpoints: []string{"10.5.0.2"}},
			"stage": {Endpoints: []string{"10.6.0.2"}},
		},
	}
	if err := checkContext(cfg, "", false); err != nil {
		t.Errorf("current context: %v", err)
	}
	if err := checkContext(cfg, "stage", false); err != nil {
		t.Errorf("named context: %v", err)
	}

	err := checkContext(cfg, "prod", false)
	if err == nil || !strings.Contains(err.Error(), `context "prod" not found`) || !strings.Contains(err.Error(), "dev, stage") {
		t.Errorf("missing named context: %v", err)
	}
	// Endpoints never stand in for a context the user named.
	if err := checkContext(cfg, "prod", true); err == nil {
		t.Error("missing named context with endpoints: no error")
	}

	stale := &clientconfig.Config{Context: "old", Contexts: cfg.Contexts}
	if err := checkContext(stale, "", false); err == nil || !strings.Contains(err.Error(), `current context "old"`) {
		t.Errorf("missing current context: %v", err)
	}
	if err := checkContext(stale, "", true); err != nil {
		t.Errorf("missing current context with endpoints: %v", err)
	}

	if err := checkContext(&clientconfig.Config{}, "", false); err == nil || !strings.Contains(err.Error(), "no contexts") {
		t.Errorf("empty talosconfig: %v", err)
	}
}
