package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strings"
)

const maxMCPLineBytes = 8 * 1024 * 1024

type mcpReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func readMCPLine(br *bufio.Reader, maxLen int) ([]byte, bool, error) {
	var buf bytes.Buffer
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if buf.Len()+len(chunk) > maxLen {
				tooLong = true
				buf.Reset()
			} else {
				buf.Write(chunk)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		return buf.Bytes(), tooLong, err
	}
}

func mcpToolDefinitions() []map[string]any {
	return []map[string]any{
		{
			"name":        "r88_lint",
			"description": "Validate BAI2, MT940, or pain.001 bank statement files offline with exact integer checksum auditing.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"content"},
				"properties": map[string]any{
					"content": map[string]any{"type": "string", "description": "Raw BAI2, MT940, or pain.001 content."},
					"format":  map[string]any{"type": "string", "enum": []string{"auto", "bai2", "mt940", "pain.001"}},
				},
			},
		},
		{
			"name":        "r88_redact",
			"description": "Deterministically redact account numbers, IBANs, and PII from BAI2, MT940, or pain.001 content offline.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"content"},
				"properties": map[string]any{
					"content": map[string]any{"type": "string"},
					"format":  map[string]any{"type": "string", "enum": []string{"auto", "bai2", "mt940", "pain.001"}},
				},
			},
		},
		{
			"name":        "r88_explain",
			"description": "Explain a BAI2 type code or ISO 20022 code offline.",
			"inputSchema": map[string]any{
				"type":     "object",
				"required": []string{"code"},
				"properties": map[string]any{
					"code": map[string]any{"type": "string", "description": "BAI2 type code (e.g. 015, 165, 495)."},
				},
			},
		},
	}
}

func handleMCPToolCall(rawParams json.RawMessage) map[string]any {
	var p struct {
		Name      string `json:"name"`
		Arguments struct {
			Content string `json:"content"`
			Format  string `json:"format"`
			Code    string `json:"code"`
		} `json:"arguments"`
	}
	if err := json.Unmarshal(rawParams, &p); err != nil {
		return mcpTextResult("invalid arguments JSON: "+err.Error(), true)
	}
	var out, errBuf bytes.Buffer
	var rc int
	switch p.Name {
	case "r88_lint":
		args := []string{"--json"}
		if f := strings.TrimSpace(p.Arguments.Format); f != "" {
			args = append(args, "--format", f)
		}
		args = append(args, "-")
		rc = runCheck(args, strings.NewReader(p.Arguments.Content), &out, &errBuf)
	case "r88_redact":
		args := []string{}
		if f := strings.TrimSpace(p.Arguments.Format); f != "" {
			args = append(args, "--format", f)
		}
		args = append(args, "-")
		rc = runRedact(args, strings.NewReader(p.Arguments.Content), &out, &errBuf)
	case "r88_explain":
		code := strings.TrimSpace(p.Arguments.Code)
		rc = runExplain([]string{"--json", "--", code}, &out, &errBuf)
		if rc != 0 {
			out.Reset()
			errBuf.Reset()
			rc = runISOCode([]string{"--json", "--", code}, &out, &errBuf)
		}
	default:
		return mcpTextResult("unknown tool: "+p.Name, true)
	}
	text := strings.TrimSpace(out.String())
	if text == "" {
		text = strings.TrimSpace(errBuf.String())
	} else if errBuf.Len() > 0 && rc != 0 {
		text = text + "\n" + strings.TrimSpace(errBuf.String())
	}
	return mcpTextResult(text, rc != 0)
}

func mcpTextResult(text string, isErr bool) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": text}},
		"isError": isErr,
	}
}

func runMCP(stdin io.Reader, stdout, _ io.Writer) int {
	br := bufio.NewReaderSize(stdin, 64*1024)
	enc := json.NewEncoder(stdout)
	for {
		rawLine, tooLong, err := readMCPLine(br, maxMCPLineBytes)
		if tooLong {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32600, "message": "request exceeds maximum line size"}})
			if err == nil {
				continue
			}
		}
		if len(rawLine) > 0 {
			line := bytes.TrimSpace(rawLine)
			if len(line) > 0 {
				var req mcpReq
				if uErr := json.Unmarshal(line, &req); uErr != nil {
					_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32700, "message": "parse error"}})
				} else if req.JSONRPC != "2.0" {
					_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32600, "message": `jsonrpc must be "2.0"`}})
				} else if len(req.ID) > 0 && string(req.ID) != "null" {
					switch req.Method {
					case "initialize":
						_ = enc.Encode(map[string]any{
							"jsonrpc": "2.0",
							"id":      req.ID,
							"result": map[string]any{
								"protocolVersion": "2024-11-05",
								"serverInfo":      map[string]any{"name": "r88lint", "version": strings.TrimPrefix(version, "v")},
								"capabilities":    map[string]any{"tools": map[string]any{}},
							},
						})
					case "ping":
						_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{}})
					case "tools/list":
						_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": map[string]any{"tools": mcpToolDefinitions()}})
					case "tools/call":
						_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": handleMCPToolCall(req.Params)})
					default:
						_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
					}
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return 1
		}
	}
	return 0
}
