package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProjectPullThroughRestrictedSession(t *testing.T) {
	remoteRoot := t.TempDir()
	const remoteName = "'项目'"
	remote := filepath.Join(remoteRoot, remoteName)
	if err := os.MkdirAll(filepath.Join(remote, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"main.cpp": "int main() {}", ".git/config": "remote-only"} {
		if err := os.WriteFile(filepath.Join(remote, filepath.FromSlash(name)), []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx := t.Context()
	ctrl := NewEndpointController(ctx, nil, func(_ context.Context, _, _ string) (*FSBox, bool, error) {
		box, err := OpenFSBox(false, remoteRoot)
		return box, err == nil, err
	}, nil)
	defer ctrl.Close()
	client, server := makeConnectedSessionPair(t)
	ctrl.BindSession(server, nil)
	client.Start(nil, nil, nil)
	var grant AccessGrant
	if err := client.CallContext(ctx, "session.request_access", AccessRequest{
		Mode: "assist", ClientID: "project-test", AttemptSeq: 1, Capabilities: LocalCapabilities(),
	}, &grant, 5*time.Second, nil); err != nil || !grant.Approved {
		t.Fatalf("grant = %+v, err = %v", grant, err)
	}
	client.SetPeerCapabilities(grant.Capabilities)
	client.projectPeerID = projectPeerID(InviteKey{Raw: []byte("test")}, grant.Scope)
	if err := checkProjectSession(client, client.projectPeerID); err != nil {
		t.Fatal(err)
	}
	store := t.TempDir()
	result, err := pullProject(ctx, client, store, remoteName, nil)
	if err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Join(store, result.WorkspaceID)
	baseline, err := loadProjectSnapshot(workspace)
	if err != nil {
		t.Fatal(err)
	}
	if baseline.RemoteDir != remoteName || baseline.PeerID != client.projectPeerID || len(baseline.Files) != 1 || baseline.Files["main.cpp"] == "" {
		t.Fatalf("unexpected baseline: %+v", baseline)
	}
	if changes, err := baseline.changes(ctx, projectContentDir(workspace, remoteName)); err != nil || len(changes) != 0 {
		t.Fatalf("changes = %+v, err = %v", changes, err)
	}
	if _, err := pullProject(ctx, client, store, remoteName+"/main.cpp", nil); err == nil {
		t.Fatal("pull unexpectedly accepted a regular file")
	}
	if entries, err := os.ReadDir(store); err != nil || len(entries) != 1 {
		t.Fatalf("incomplete workspace left behind: %v, err = %v", entries, err)
	}

	ai := &AIServer{
		Addr:           "127.0.0.1:12345",
		Token:          "test-token",
		ref:            NewSessionRef(client, nil, nil),
		projectWorkDir: t.TempDir(),
	}
	post := func(route, body, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "http://"+ai.Addr+route, strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		req.Header.Set("Content-Type", "application/json")
		reply := httptest.NewRecorder()
		ai.handler().ServeHTTP(reply, req)
		return reply
	}
	const restRoute = "/v1/projects/pull"
	if reply := post(restRoute, `{"remote_dir":"'项目'"}`, ""); reply.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated REST pull got %d", reply.Code)
	}
	if reply := post(restRoute, `{}`, ai.Token); reply.Code != http.StatusBadRequest {
		t.Fatalf("REST pull without remote_dir got %d", reply.Code)
	}

	verifyWorkCopy := func(pull projectPullResult) {
		t.Helper()
		store := filepath.Join(ai.projectWorkDir, "projects", client.projectPeerID)
		workspace := filepath.Join(store, pull.WorkspaceID)
		if pull.RemoteDir != remoteName || pull.FileCount != 1 || pull.LocalDir != projectContentDir(workspace, remoteName) {
			t.Fatalf("unexpected AI pull result: %+v", pull)
		}
		snapshot, err := loadProjectSnapshot(workspace)
		if err != nil || snapshot.Files["main.cpp"] != baseline.Files["main.cpp"] {
			t.Fatalf("work copy cannot be used for terminal return: %+v, err=%v", snapshot, err)
		}
	}
	reply := post(restRoute, `{"remote_dir":"'项目'"}`, ai.Token)
	var restPull projectPullResult
	if err := json.Unmarshal(reply.Body.Bytes(), &restPull); reply.Code != http.StatusOK || err != nil {
		t.Fatalf("REST pull: %d %s", reply.Code, reply.Body.String())
	}
	verifyWorkCopy(restPull)

	reply = post("/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pull_project","arguments":{"remote_dir":"'项目'"}}}`, ai.Token)
	var envelope struct {
		Result mcpCallToolResult `json:"result"`
	}
	if err := json.Unmarshal(reply.Body.Bytes(), &envelope); reply.Code != http.StatusOK || err != nil ||
		envelope.Result.IsError || len(envelope.Result.Content) != 1 {
		t.Fatalf("MCP pull: %d %s", reply.Code, reply.Body.String())
	}
	var mcpPull projectPullResult
	if err := json.Unmarshal([]byte(envelope.Result.Content[0].Text), &mcpPull); err != nil {
		t.Fatal(err)
	}
	verifyWorkCopy(mcpPull)
	if mcpPull.WorkspaceID == restPull.WorkspaceID {
		t.Fatal("MCP pull reused and could overwrite the REST work copy")
	}
}
