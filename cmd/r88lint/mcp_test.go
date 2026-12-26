package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLI_MCP(t *testing.T) {
	jpm, err := os.ReadFile(filepath.Join("..", "..", "testdata", "01_bai2_jpm_valid.bai"))
	if err != nil {
		t.Fatal(err)
	}
	reqs := []map[string]any{
		{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{}},
		{"jsonrpc": "2.0", "method": "notifications/initialized"},
		{"jsonrpc": "2.0", "id": 2, "method": "ping"},
		{"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
		{"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": map[string]any{
			"name":      "r88_lint",
			"arguments": map[string]any{"content": string(jpm), "format": "bai2"},
		}},
		{"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": map[string]any{
			"name":      "r88_redact",
			"arguments": map[string]any{"content": string(jpm), "format": "bai2"},
		}},
		{"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": map[string]any{
			"name":      "r88_explain",
			"arguments": map[string]any{"code": "165"},
		}},
	}
	var inBuf bytes.Buffer
	for _, r := range reqs {
		b, _ := json.Marshal(r)
		inBuf.Write(b)
		inBuf.WriteByte('\n')
	}

	var out, errBuf bytes.Buffer
	if rc := run([]string{"mcp"}, &inBuf, &out, &errBuf); rc != 0 {
		t.Fatalf("mcp exit=%d stderr=%s", rc, errBuf.String())
	}

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 6 {
		t.Fatalf("expected 6 responses (notification ignored), got %d:\n%s", len(lines), out.String())
	}
	var initResp struct {
		Result struct {
			ProtocolVersion string `json:"protocolVersion"`
			ServerInfo      struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatal(err)
	}
	if initResp.Result.ProtocolVersion != "2024-11-05" || initResp.Result.ServerInfo.Name != "r88lint" {
		t.Fatalf("unexpected initialize result: %s", lines[0])
	}
	if !strings.Contains(lines[2], "r88_lint") || !strings.Contains(lines[2], "r88_redact") || !strings.Contains(lines[2], "r88_explain") {
		t.Fatalf("tools/list missing expected tools: %s", lines[2])
	}
	for idx, want := range map[int]string{
		3: `\"reconciled\": true`,
		4: `"isError":false`,
		5: "Preauthorized ACH Credit",
	} {
		if !strings.Contains(lines[idx], want) {
			t.Fatalf("response[%d] missing %q: %s", idx, want, lines[idx])
		}
	}
	if strings.Contains(lines[3], `"isError":true`) || strings.Contains(lines[5], `"isError":true`) {
		t.Fatalf("unexpected tool error: %s / %s", lines[3], lines[5])
	}
}

func TestCLI_MCP_ExplainDashPrefixCode(t *testing.T) {
	for _, code := range []string{"--list", "-h"} {
		res := handleMCPToolCall(json.RawMessage(`{"name":"r88_explain","arguments":{"code":"` + code + `"}}`))
		if isErr, _ := res["isError"].(bool); !isErr {
			t.Fatalf("expected unknown code error for %q (must not be parsed as flag), got %+v", code, res)
		}
		content, _ := res["content"].([]map[string]any)
		if len(content) == 0 {
			t.Fatalf("missing content for %q: %+v", code, res)
		}
		txt, _ := content[0]["text"].(string)
		if strings.Contains(txt, "Usage:") || strings.Contains(txt, "165") {
			t.Fatalf("dash-prefixed code %q was interpreted as CLI flag: %s", code, txt)
		}
	}
}
