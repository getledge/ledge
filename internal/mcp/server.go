package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
)

var errLineTooLong = errors.New("message exceeds maximum size of 1048576 bytes")

// Config configures an MCP stdio Server.
type Config struct {
	Backend     Backend
	In          io.Reader
	Out         io.Writer
	Err         io.Writer
	Version     string
	AllowTriage bool
	Secret      string
}

// Server implements a pure-Go JSON-RPC 2.0 MCP stdio server.
// Only JSON-RPC responses are written to Out (stdout); any diagnostic output
// goes strictly to Err (stderr).
type Server struct {
	backend     Backend
	in          io.Reader
	out         io.Writer
	errOut      io.Writer
	version     string
	allowTriage bool
	secret      string

	writeMu sync.Mutex
}

// NewServer validates cfg and creates a ready-to-serve MCP stdio Server.
func NewServer(cfg Config) (*Server, error) {
	if cfg.Backend == nil {
		return nil, errors.New("mcp backend is required")
	}
	in := cfg.In
	if in == nil {
		in = bytes.NewReader(nil)
	}
	out := cfg.Out
	if out == nil {
		out = io.Discard
	}
	errOut := cfg.Err
	if errOut == nil {
		errOut = io.Discard
	}
	ver := strings.TrimSpace(cfg.Version)
	if ver == "" {
		ver = "dev"
	}
	return &Server{
		backend:     cfg.Backend,
		in:          in,
		out:         out,
		errOut:      errOut,
		version:     ver,
		allowTriage: cfg.AllowTriage,
		secret:      cfg.Secret,
	}, nil
}

type lineResult struct {
	line []byte
	err  error
}

// Serve runs the stdio JSON-RPC 2.0 loop until stdin reaches EOF or ctx is
// canceled. Both clean EOF and context cancellation return nil.
func (s *Server) Serve(ctx context.Context) error {
	if ctx.Err() != nil {
		return nil
	}

	br := bufio.NewReaderSize(s.in, 64*1024)
	lines := make(chan lineResult, 1)

	go func() {
		defer close(lines)
		for {
			line, err := readBoundedLine(br, MaxMessageBytes)
			select {
			case lines <- lineResult{line: line, err: err}:
			case <-ctx.Done():
				return
			}
			if err != nil && !errors.Is(err, errLineTooLong) {
				return
			}
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		case res, ok := <-lines:
			if !ok {
				return nil
			}
			if errors.Is(res.err, errLineTooLong) {
				if err := s.writeError(json.RawMessage("null"), CodeInvalidRequest, errLineTooLong.Error()); err != nil {
					return err
				}
				continue
			}
			if res.err != nil {
				if len(bytes.TrimSpace(res.line)) > 0 {
					if err := s.handleLine(ctx, res.line); err != nil {
						return err
					}
				}
				if errors.Is(res.err, io.EOF) {
					return nil
				}
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("read stdin: %s", s.redact(res.err.Error()))
			}
			if len(bytes.TrimSpace(res.line)) == 0 {
				continue
			}
			if err := s.handleLine(ctx, res.line); err != nil {
				return err
			}
		}
	}
}

// readBoundedLine reads one newline-delimited frame capped strictly at maxBytes
// (excluding the trailing \r\n). If a line exceeds maxBytes, the remaining
// bytes up to the next '\n' (or EOF) are drained and discarded without
// allocating unbounded memory, and errLineTooLong is returned.
func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	overflow := false

	for {
		frag, err := r.ReadSlice('\n')
		if err == nil {
			if overflow {
				return nil, errLineTooLong
			}
			trimmed := bytes.TrimSuffix(frag, []byte("\n"))
			trimmed = bytes.TrimSuffix(trimmed, []byte("\r"))
			if len(buf)+len(trimmed) > maxBytes {
				return nil, errLineTooLong
			}
			buf = append(buf, trimmed...)
			return buf, nil
		}

		if errors.Is(err, bufio.ErrBufferFull) {
			if !overflow {
				if len(buf)+len(frag) > maxBytes {
					overflow = true
					buf = nil
				} else {
					buf = append(buf, frag...)
				}
			}
			continue
		}

		// EOF or other I/O error.
		if overflow {
			if errors.Is(err, io.EOF) {
				return nil, errLineTooLong
			}
			return nil, err
		}
		trimmed := bytes.TrimSuffix(frag, []byte("\n"))
		trimmed = bytes.TrimSuffix(trimmed, []byte("\r"))
		if len(buf)+len(trimmed) > maxBytes {
			return nil, errLineTooLong
		}
		buf = append(buf, trimmed...)
		return buf, err
	}
}

func (s *Server) handleLine(ctx context.Context, line []byte) error {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return nil
	}
	resp, isNotification, err := s.HandleMessage(ctx, trimmed)
	if err != nil {
		return err
	}
	if isNotification || len(resp) == 0 {
		return nil
	}
	return s.writeRawLine(resp)
}

// HandleMessage processes a single JSON-RPC 2.0 request or notification frame.
// For valid JSON-RPC notifications (no "id" member), it returns (nil, true, nil)
// so callers can stay silent on stdio or reply 202 Accepted on Streamable HTTP.
// For requests and JSON-RPC error responses, it returns the marshaled JSON-RPC
// response payload with isNotification=false.
func (s *Server) HandleMessage(ctx context.Context, raw []byte) ([]byte, bool, error) {
	if len(raw) > MaxMessageBytes {
		b, err := s.marshalError(json.RawMessage("null"), CodeInvalidRequest, errLineTooLong.Error())
		return b, false, err
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		b, err := s.marshalError(json.RawMessage("null"), CodeParseError, "Parse error")
		return b, false, err
	}
	if trimmed[0] != '{' {
		b, err := s.marshalError(json.RawMessage("null"), CodeInvalidRequest, "Invalid Request: expected JSON-RPC object")
		return b, false, err
	}

	var req rpcRequest
	if err := json.Unmarshal(trimmed, &req); err != nil {
		b, merr := s.marshalError(json.RawMessage("null"), CodeInvalidRequest, "Invalid Request")
		return b, false, merr
	}

	// Notifications omit the "id" member completely and MUST NOT receive a response.
	isNotification := !req.ID.present

	var respID json.RawMessage
	if !isNotification {
		idBytes := bytes.TrimSpace(req.ID.raw)
		if !isValidRequestID(idBytes) {
			b, err := s.marshalError(json.RawMessage("null"), CodeInvalidRequest, "Invalid Request: id must be a string or number")
			return b, false, err
		}
		respID = idBytes
	}

	if req.JSONRPC != "2.0" || strings.TrimSpace(req.Method) == "" {
		if isNotification {
			b, err := s.marshalError(json.RawMessage("null"), CodeInvalidRequest, "Invalid Request: jsonrpc must be \"2.0\" and method is required")
			return b, false, err
		}
		b, err := s.marshalError(respID, CodeInvalidRequest, "Invalid Request: jsonrpc must be \"2.0\" and method is required")
		return b, false, err
	}

	// Handle notifications silently without emitting any JSON-RPC response.
	if isNotification {
		return nil, true, nil
	}

	result, rpcErr := s.dispatchMethod(ctx, req.Method, req.Params)
	if rpcErr != nil {
		b, err := s.marshalError(respID, rpcErr.Code, rpcErr.Message)
		return b, false, err
	}
	b, err := s.marshalResult(respID, result)
	return b, false, err
}

func isValidRequestID(raw []byte) bool {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return false
	}
	switch raw[0] {
	case '"':
		var s string
		return json.Unmarshal(raw, &s) == nil
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		var n json.Number
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&n); err != nil {
			return false
		}
		var extra any
		return errors.Is(dec.Decode(&extra), io.EOF)
	default:
		return false
	}
}

func (s *Server) dispatchMethod(ctx context.Context, method string, params json.RawMessage) (any, *rpcError) {
	switch method {
	case "initialize":
		return s.handleInitialize(params)
	case "ping":
		return map[string]any{}, nil
	case "tools/list":
		return s.handleToolsList(params)
	case "tools/call":
		return s.handleToolCall(ctx, params)
	default:
		return nil, &rpcError{
			Code:    CodeMethodNotFound,
			Message: fmt.Sprintf("Method not found: %s", s.redact(method)),
		}
	}
}

func (s *Server) handleInitialize(rawParams json.RawMessage) (any, *rpcError) {
	var p initializeParams
	trimmed := bytes.TrimSpace(rawParams)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if trimmed[0] != '{' {
			return nil, &rpcError{Code: CodeInvalidParams, Message: "initialize params must be a JSON object"}
		}
		if err := json.Unmarshal(trimmed, &p); err != nil {
			return nil, &rpcError{Code: CodeInvalidParams, Message: s.redact("invalid initialize params: " + err.Error())}
		}
	}

	proto := ProtocolVersionLatest
	switch p.ProtocolVersion {
	case ProtocolVersionLatest, ProtocolVersionCompat:
		proto = p.ProtocolVersion
	}

	return initializeResult{
		ProtocolVersion: proto,
		Capabilities: serverCapabilities{
			Tools: map[string]any{},
		},
		ServerInfo: serverInfo{
			Name:    ServerName,
			Version: s.version,
		},
	}, nil
}

func (s *Server) handleToolsList(rawParams json.RawMessage) (any, *rpcError) {
	trimmed := bytes.TrimSpace(rawParams)
	if len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null")) {
		if trimmed[0] != '{' {
			return nil, &rpcError{Code: CodeInvalidParams, Message: "tools/list params must be a JSON object"}
		}
		var obj map[string]any
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, &rpcError{Code: CodeInvalidParams, Message: "invalid tools/list params"}
		}
	}
	return toolsListResult{
		Tools: toolDefinitions(s.allowTriage),
	}, nil
}

func (s *Server) marshalResult(id json.RawMessage, result any) ([]byte, error) {
	return s.marshalResponse(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Result:  result,
	})
}

func (s *Server) marshalError(id json.RawMessage, code int, msg string) ([]byte, error) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return s.marshalResponse(rpcResponse{
		JSONRPC: "2.0",
		ID:      id,
		Error: &rpcError{
			Code:    code,
			Message: s.redact(msg),
		},
	})
}

func (s *Server) marshalResponse(resp rpcResponse) ([]byte, error) {
	raw, err := json.Marshal(resp)
	if err != nil {
		return nil, fmt.Errorf("marshal response: %s", s.redact(err.Error()))
	}
	return raw, nil
}

func (s *Server) writeError(id json.RawMessage, code int, msg string) error {
	raw, err := s.marshalError(id, code, msg)
	if err != nil {
		return err
	}
	return s.writeRawLine(raw)
}

func (s *Server) writeRawLine(raw []byte) error {
	line := make([]byte, len(raw)+1)
	copy(line, raw)
	line[len(raw)] = '\n'
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if _, err := s.out.Write(line); err != nil {
		return fmt.Errorf("write stdout: %s", s.redact(err.Error()))
	}
	return nil
}

func (s *Server) redact(msg string) string {
	if s.secret == "" || msg == "" {
		return msg
	}
	return strings.ReplaceAll(msg, s.secret, "[REDACTED]")
}
