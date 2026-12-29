package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

type failReader struct{}

func (failReader) Read([]byte) (int, error) { return 0, errors.New("simulated stdin read failure") }

func TestReadMCPLineEdgeCases(t *testing.T) {
	// Line spanning multiple bufio buffer reads (ErrBufferFull path).
	longValid := strings.Repeat("a", 70*1024) + "\n"
	br := bufio.NewReaderSize(strings.NewReader(longValid), 1024)
	got, tooLong, err := readMCPLine(br, 100*1024)
	if err != nil || tooLong || len(got) != len(longValid) {
		t.Fatalf("expected full multi-chunk line, len=%d tooLong=%v err=%v", len(got), tooLong, err)
	}

	// Line exceeding maxLen resets buffer and sets tooLong=true.
	over := strings.Repeat("b", 2048) + "\n"
	br2 := bufio.NewReaderSize(strings.NewReader(over), 256)
	got2, tooLong2, err2 := readMCPLine(br2, 512)
	if err2 != nil || !tooLong2 || len(got2) != 0 {
		t.Fatalf("expected tooLong=true and empty buf, len=%d tooLong=%v err=%v", len(got2), tooLong2, err2)
	}
}

func TestHandleMCPToolCallErrorPaths(t *testing.T) {
	// Malformed JSON arguments.
	res := handleMCPToolCall(json.RawMessage(`{invalid`))
	if isErr, _ := res["isError"].(bool); !isErr {
		t.Fatalf("expected isError=true for invalid JSON params: %+v", res)
	}

	// Unknown tool name.
	res = handleMCPToolCall(json.RawMessage(`{"name":"r88_does_not_exist","arguments":{}}`))
	if isErr, _ := res["isError"].(bool); !isErr {
		t.Fatalf("expected isError=true for unknown tool: %+v", res)
	}

	// r88_redact with unsupported format returns stderr-only error (text=="" fallback path).
	res = handleMCPToolCall(json.RawMessage(`{"name":"r88_redact","arguments":{"content":"garbage","format":"bogus"}}`))
	if isErr, _ := res["isError"].(bool); !isErr {
		t.Fatalf("expected isError=true for bogus redact format: %+v", res)
	}
	content, _ := res["content"].([]map[string]any)
	if len(content) == 0 || strings.TrimSpace(content[0]["text"].(string)) == "" {
		t.Fatalf("expected stderr message propagated in content text: %+v", res)
	}

	// r88_lint with bogus format hits error path too.
	res = handleMCPToolCall(json.RawMessage(`{"name":"r88_lint","arguments":{"content":"garbage","format":"bogus"}}`))
	if isErr, _ := res["isError"].(bool); !isErr {
		t.Fatalf("expected isError=true for bogus lint format: %+v", res)
	}

	// r88_explain falls back to ISO code lookup when not a BAI2 code.
	res = handleMCPToolCall(json.RawMessage(`{"name":"r88_explain","arguments":{"code":"AC01"}}`))
	if isErr, _ := res["isError"].(bool); isErr {
		t.Fatalf("expected ISO code fallback success for AC01: %+v", res)
	}
}

func TestRunMCPErrorAndOversizePaths(t *testing.T) {
	lines := []string{
		"{not-json",
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"no_such_method"}`,
		strings.Repeat("x", maxMCPLineBytes+16),
	}
	input := strings.Join(lines, "\n") + "\n"
	var out, errBuf bytes.Buffer
	if rc := runMCP(strings.NewReader(input), &out, &errBuf); rc != 0 {
		t.Fatalf("expected rc=0, got %d", rc)
	}
	respLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(respLines) != 4 {
		t.Fatalf("expected 4 error responses, got %d:\n%s", len(respLines), out.String())
	}
	wantCodes := []string{"-32700", "-32600", "-32601", "-32600"}
	for i, code := range wantCodes {
		if !strings.Contains(respLines[i], code) {
			t.Fatalf("response[%d] missing error code %s: %s", i, code, respLines[i])
		}
	}

	// Non-EOF stdin read failure returns exit code 1.
	if rc := runMCP(failReader{}, &bytes.Buffer{}, &bytes.Buffer{}); rc != 1 {
		t.Fatalf("expected rc=1 on read error, got %d", rc)
	}
}
