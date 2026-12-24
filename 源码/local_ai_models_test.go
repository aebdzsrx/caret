package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestRemoteModelEndpoints(t *testing.T) {
	for base, want := range map[string]string{
		"api.deepseek.com":                                        "https://api.deepseek.com/v1/models",
		"https://api.deepseek.com/v1/":                            "https://api.deepseek.com/v1/models",
		"https://api.deepseek.com/chat/completions":               "https://api.deepseek.com/models",
		"https://example.org/compatible-mode/v1/chat/completions": "https://example.org/compatible-mode/v1/models",
		"http://localhost:1111":                                   "http://localhost:1111/v1/models",
	} {
		if got, e := remoteModelsURL(base); e != nil || got != want {
			t.Fatalf("%s: %s %v", base, got, e)
		}
	}
	for _, base := range []string{"abc", "https://platform.deepseek.com/usage", "https://platform.deepseek.com/v1", "https://api.deepseek.com/usage", "https://example.org/v1/models", "https://example.org/\x1b[A", "https://example.org?key=x", "https://x@y.invalid"} {
		if _, err := remoteModelsURL(base); err == nil {
			t.Fatalf("accepted %q", base)
		}
	}
}

func modelInputs(t *testing.T, values ...string) modelPrompt {
	t.Helper()
	for _, k := range []string{"ASSIST_AI_BASE_URL", "ASSIST_AI_URL", "ASSIST_AI_MODEL", "ASSIST_AI_API_KEY", "ASSIST_AI_KEY"} {
		t.Setenv(k, "")
	}
	t.Cleanup(func() {
		if len(values) != 0 {
			t.Errorf("%d unconsumed inputs", len(values))
		}
	})
	return func(_ context.Context, label string) (string, error) {
		if len(values) == 0 {
			t.Fatalf("unexpected prompt %s", label)
		}
		v := values[0]
		values = values[1:]
		return v, nil
	}
}
func TestRemoteModelWizard(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/compat/v1/models" {
			t.Errorf("wrong endpoint %s %s", r.Method, r.URL.Path)
		}
		switch r.Header.Get("Authorization") {
		case "Bearer invalid":
			w.WriteHeader(401)
		case "Bearer test":
			fmt.Fprint(w, `{"data":[{"id":"one"},{"id":"one"},{"id":"bad\u001b[A"},{"id":""},{"id":"two"}]}`)
		default:
			t.Error("unexpected auth")
			w.WriteHeader(401)
		}
	}))
	defer srv.Close()
	dir := t.TempDir()
	base := srv.URL + "/compat/v1"
	ask := modelInputs(t, "https://platform.deepseek.com/v1", srv.URL, "back", base, "", "bad\x1b[A", "invalid", "test", "3", "\x1b[A", "1", "0", "0", "test", "r", "2", "", "y")
	cfg, ok, err := configureRemoteAI(context.Background(), dir, ask)
	if err != nil || !ok || cfg.Model != "two" || cfg.BaseURL != base || cfg.APIKey != "test" {
		t.Fatal("wrong selection", err)
	}
	saved, err := loadLocalAIConfig(dir)
	if err != nil || cfg != saved {
		t.Fatal("did not persist", err)
	}
}

func TestRemoteModelManualAndCancel(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	dir := t.TempDir()
	orig := localAIConfig{Provider: "remote", Model: "previous", BaseURL: srv.URL}
	if err := saveLocalAIConfig(dir, orig); err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"menu", "n"} {
		ask := modelInputs(t, srv.URL, "test", "m", "0", "url", srv.URL, "test", "m", "dee[^H^[[A", "bad\x1b[A", "manual-model", cmd)
		cfg, ok, e := configureRemoteAI(context.Background(), dir, ask)
		if e != nil || ok != (cmd == "n") || ok && cfg.Model != "manual-model" {
			t.Fatal(cmd, e)
		}
		if got, e := loadLocalAIConfig(dir); e != nil || got != orig {
			t.Fatal("overwrote previous config")
		}
	}
	ask := modelInputs(t, srv.URL, "", "m", "example", "y")
	t.Setenv("ASSIST_AI_API_KEY", "environment-only")
	got, ok, err := configureRemoteAI(context.Background(), dir, ask)
	raw, e := os.ReadFile(localAIConfigPath(dir))
	if err != nil || !ok || got.APIKey != "environment-only" || e != nil || strings.Contains(string(raw), "environment-only") {
		t.Fatal("environment handling")
	}
}

func TestRemoteModelsBadResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/unexpected", 302)
		case "/unexpected":
			t.Error("followed redirect")
		case "/forbidden":
			w.WriteHeader(403)
		case "/malformed":
			fmt.Fprint(w, "not json")
		case "/empty":
			fmt.Fprint(w, `{"data":[]}`)
		}
	}))
	defer srv.Close()
	for _, path := range []string{"/redirect", "/forbidden", "/malformed", "/empty"} {
		if _, err := fetchRemoteModels(context.Background(), srv.URL+path, "test"); err == nil {
			t.Fatal(path)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := fetchRemoteModels(ctx, srv.URL, "test"); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
