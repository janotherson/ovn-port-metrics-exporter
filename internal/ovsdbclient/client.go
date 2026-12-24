// Package ovsdbclient implements a minimal RFC 7047 (OVSDB) JSON-RPC client
// over unix, tcp, or ssl sockets, sufficient for stateless SELECT queries and
// persistent monitor subscriptions.
//
// SPDX-License-Identifier: Apache-2.0
package ovsdbclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
	"unicode/utf8"
)

// maxOVSDBFrameBytes caps the size of a single decoded OVSDB JSON-RPC frame
// (or one-shot response stream) so a malformed or runaway peer cannot OOM the process.
const maxOVSDBFrameBytes = 512 << 20

func ctxOrErr(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return fmt.Errorf("scrape budget exceeded: %w", ctxErr)
	}
	return err
}

// Row is a decoded OVSDB row: column name -> raw JSON value (union-encoded).
type Row map[string]any

type request struct {
	Method string `json:"method"`
	Params []any  `json:"params"`
	ID     int    `json:"id"`
}

// dialContext connects to an OVSDB endpoint: "unix:<path>", "tcp:<host>:<port>",
// or "ssl:<host>:<port>" using default TLS settings.
func dialContext(ctx context.Context, endpoint string) (net.Conn, error) {
	return dialContextWithTLS(ctx, endpoint, nil)
}

// dialContextWithTLS connects to an OVSDB endpoint: "unix:<path>",
// "tcp:<host>:<port>", or "ssl:<host>:<port>". Any other scheme is rejected
// with an explicit error instead of being silently misinterpreted.
func dialContextWithTLS(ctx context.Context, endpoint string, tlsCfg *tls.Config) (net.Conn, error) {
	var network, addr string
	switch {
	case strings.HasPrefix(endpoint, "ssl:"):
		addr = strings.TrimPrefix(endpoint, "ssl:")
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid OVSDB ssl endpoint %q: %w", endpoint, err)
		}
		var cfg *tls.Config
		if tlsCfg != nil {
			cfg = tlsCfg.Clone()
		} else {
			cfg = &tls.Config{MinVersion: tls.VersionTLS12}
		}
		if cfg.MinVersion < tls.VersionTLS12 {
			cfg.MinVersion = tls.VersionTLS12
		}
		if cfg.ServerName == "" {
			cfg.ServerName = host
		}
		return (&tls.Dialer{
			NetDialer: &net.Dialer{Timeout: 5 * time.Second},
			Config:    cfg,
		}).DialContext(ctx, "tcp", addr)
	case strings.HasPrefix(endpoint, "tcp:"):
		network, addr = "tcp", strings.TrimPrefix(endpoint, "tcp:")
	case strings.HasPrefix(endpoint, "unix:"):
		network, addr = "unix", strings.TrimPrefix(endpoint, "unix:")
	default:
		return nil, fmt.Errorf("unsupported OVSDB endpoint %q: want unix:<path>, tcp:<host>:<port>, or ssl:<host>:<port>", endpoint)
	}
	return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
}

// SelectMultiContext performs several SELECT ops against the same database
// in one transaction, bounded additionally by ctx (the scrape budget). ops
// maps op-key -> table spec; results are returned per key. The one-shot
// path has no reply-wait select to hook into, so the budget is enforced by
// clamping the connection deadline to the earlier of the per-call 30s bound
// and the ctx deadline; a pre-canceled context fails before dialing.
func SelectMultiContext(ctx context.Context, endpoint, database string, ops map[string]map[string]any) (map[string][]Row, error) {
	return SelectMultiContextWithTLS(ctx, endpoint, nil, database, ops)
}

// SelectMultiContextWithTLS is SelectMultiContext with an optional TLS
// configuration used when endpoint uses the "ssl:" scheme.
func SelectMultiContextWithTLS(ctx context.Context, endpoint string, tlsCfg *tls.Config, database string, ops map[string]map[string]any) (map[string][]Row, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("scrape budget exceeded: %w", err)
	}
	conn, err := dialContextWithTLS(ctx, endpoint, tlsCfg)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("scrape budget exceeded: %w", ctxErr)
		}
		return nil, fmt.Errorf("dial %s: %w", endpoint, err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	// Without a deadline a wedged ovsdb-server would hang the scrape until
	// the HTTP client gives up. Leave ctx expiration to context.AfterFunc above:
	// clamping SetDeadline to the identical ctx.Deadline() would race the context
	// timer and can surface a raw i/o timeout before ctx.Err() is populated.
	if err := conn.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return nil, ctxOrErr(ctx, fmt.Errorf("deadline %s: %w", endpoint, err))
	}

	keys := make([]string, 0, len(ops))
	params := []any{database}
	for k, op := range ops {
		keys = append(keys, k)
		params = append(params, op)
	}
	req := request{Method: "transact", Params: params, ID: 1}
	payload, _ := json.Marshal(req)
	if _, err := conn.Write(payload); err != nil {
		return nil, ctxOrErr(ctx, err)
	}
	var resp json.RawMessage
	dec := json.NewDecoder(io.LimitReader(conn, maxOVSDBFrameBytes))
	// Read frames until the reply to our request arrives. ovsdb-server may
	// interleave its own requests ("echo") and notifications before the
	// answer; replies with a different id are unrelated and skipped too.
	for {
		var frame struct {
			Method string          `json:"method"`
			ID     json.RawMessage `json:"id"`
			Params json.RawMessage `json:"params"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if err := dec.Decode(&frame); err != nil {
			return nil, ctxOrErr(ctx, err)
		}
		if frame.Method == "echo" {
			reply, _ := json.Marshal(map[string]any{"result": echoReplyParams(frame.Params), "id": frame.ID})
			if _, werr := conn.Write(reply); werr != nil {
				return nil, ctxOrErr(ctx, werr)
			}
			continue
		}
		if frame.Method != "" {
			continue // notification or unknown server request
		}
		if string(frame.ID) != "1" {
			continue // reply to an unknown request
		}
		if msg := formatRPCError(frame.Error); msg != "" {
			return nil, fmt.Errorf("ovsdb error: %s", msg)
		}
		resp = frame.Result
		break
	}
	return unmarshalOps(keys, resp)
}

func echoReplyParams(raw json.RawMessage) any {
	if b := bytes.TrimSpace(raw); len(b) > 0 && !bytes.Equal(b, []byte("null")) {
		return raw
	}
	return []any{}
}

func formatRPCError(raw json.RawMessage) string {
	b := bytes.TrimSpace(raw)
	if len(b) == 0 || bytes.Equal(b, []byte("null")) || bytes.Equal(b, []byte(`""`)) {
		return ""
	}
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		return s
	}
	var obj struct {
		Error   string `json:"error"`
		Details string `json:"details"`
	}
	if err := json.Unmarshal(b, &obj); err == nil && obj.Error != "" {
		if obj.Details != "" {
			return obj.Error + ": " + obj.Details
		}
		return obj.Error
	}
	return string(b)
}

// SchemaVersionContext returns the "version" field of the database schema
// served at the endpoint (RFC 7047 get_schema), bounded by ctx.
// Best-effort diagnostics only.
func SchemaVersionContext(ctx context.Context, endpoint, database string) (string, error) {
	return SchemaVersionContextWithTLS(ctx, endpoint, nil, database)
}

// SchemaVersionContextWithTLS is SchemaVersionContext with an optional TLS
// configuration used when endpoint uses the "ssl:" scheme.
func SchemaVersionContextWithTLS(ctx context.Context, endpoint string, tlsCfg *tls.Config, database string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("scrape budget exceeded: %w", err)
	}
	conn, err := dialContextWithTLS(ctx, endpoint, tlsCfg)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", fmt.Errorf("scrape budget exceeded: %w", ctxErr)
		}
		return "", fmt.Errorf("dial %s: %w", endpoint, err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	// Leave ctx expiration to context.AfterFunc above so ctx.Err() is already set
	// when conn.Close() unblocks I/O (avoids racing conn.SetDeadline against ctx.Deadline()).
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return "", ctxOrErr(ctx, fmt.Errorf("deadline %s: %w", endpoint, err))
	}
	payload, _ := json.Marshal(request{Method: "get_schema", Params: []any{database}, ID: 1})
	if _, err := conn.Write(payload); err != nil {
		return "", ctxOrErr(ctx, err)
	}
	dec := json.NewDecoder(io.LimitReader(conn, maxOVSDBFrameBytes))
	for {
		var frame struct {
			Method string          `json:"method"`
			ID     json.RawMessage `json:"id"`
			Result struct {
				Version string `json:"version"`
			} `json:"result"`
			Error json.RawMessage `json:"error"`
		}
		if err := dec.Decode(&frame); err != nil {
			return "", ctxOrErr(ctx, err)
		}
		if frame.Method != "" || string(frame.ID) != "1" {
			continue
		}
		if msg := formatRPCError(frame.Error); msg != "" {
			return "", fmt.Errorf("ovsdb error: %s", msg)
		}
		if frame.Result.Version == "" {
			return "", fmt.Errorf("ovsdb: get_schema returned no version")
		}
		return frame.Result.Version, nil
	}
}

// --- RFC 7047 union-decoding helpers -------------------------------------

// sanitizeString makes a DB-sourced string safe for Prometheus label
// values: valid UTF-8 (label values must be valid UTF-8; a damaged value
// would otherwise panic MustNewConstMetric and kill the whole scrape).
func sanitizeString(s string) string {
	// Fast path: nearly all DB strings are valid UTF-8, and utf8.ValidString
	// scans with a SIMD-friendly chunked loop (~an order of magnitude faster
	// than strings.ToValidUTF8's per-rune walk). Invalid input still falls
	// back to replacement-char substitution (see comment above).
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

// AsString decodes a string column (plain or single-element set). Both
// paths are sanitized: label values must be valid UTF-8 (a damaged value
// would otherwise panic MustNewConstMetric and kill the whole scrape).
func AsString(v any) string {
	if s, ok := v.(string); ok {
		return sanitizeString(s)
	}
	if arr, ok := v.([]any); ok && len(arr) == 2 && arr[0] == "set" {
		if elems, ok := arr[1].([]any); ok && len(elems) == 1 {
			if s, ok := elems[0].(string); ok {
				return sanitizeString(s)
			}
		}
	}
	return ""
}

// AsInt decodes an integer column (plain or single-element set).
func AsInt(v any) (int64, bool) {
	switch x := v.(type) {
	case float64:
		return int64(x), true
	case []any:
		if len(x) == 2 && x[0] == "set" {
			if elems, ok := x[1].([]any); ok && len(elems) == 1 {
				if n, ok := elems[0].(float64); ok {
					return int64(n), true
				}
			}
		}
	}
	return 0, false
}

// AsStringMap decodes a map<string,string> column (neutron external_ids).
func AsStringMap(v any) map[string]string {
	out := map[string]string{}
	if arr, ok := v.([]any); ok && len(arr) == 2 && arr[0] == "map" {
		if pairs, ok := arr[1].([]any); ok {
			for _, p := range pairs {
				if kv, ok := p.([]any); ok && len(kv) == 2 {
					k, _ := kv[0].(string)
					val, _ := kv[1].(string)
					out[sanitizeString(k)] = sanitizeString(val)
				}
			}
		}
	}
	return out
}

// AsIntMap decodes a map<string,int> column (OVSDB Interface.statistics).
// Counter values arrive as JSON numbers (float64): they lose exactness
// above 2^53, which no realistic packet/byte counter reaches between
// ovs-vswitchd restarts.
func AsIntMap(v any) map[string]uint64 {
	out := map[string]uint64{}
	if arr, ok := v.([]any); ok && len(arr) == 2 && arr[0] == "map" {
		if pairs, ok := arr[1].([]any); ok {
			for _, p := range pairs {
				if kv, ok := p.([]any); ok && len(kv) == 2 {
					k, _ := kv[0].(string)
					if n, ok := kv[1].(float64); ok && n >= 0 {
						out[sanitizeString(k)] = uint64(n)
					}
				}
			}
		}
	}
	return out
}

// AsUUIDSet decodes a set-of-uuid column (SB Chassis.encaps) or a
// single-uuid column, returning the raw uuid strings.
func AsUUIDSet(v any) []string {
	if arr, ok := v.([]any); ok {
		switch {
		case len(arr) == 2 && arr[0] == "uuid":
			if s, ok := arr[1].(string); ok {
				return []string{s}
			}
		case len(arr) == 2 && arr[0] == "set":
			if elems, ok := arr[1].([]any); ok {
				out := make([]string, 0, len(elems))
				for _, e := range elems {
					if kv, ok := e.([]any); ok && len(kv) == 2 && kv[0] == "uuid" {
						if s, ok := kv[1].(string); ok {
							out = append(out, s)
						}
					}
				}
				return out
			}
		}
	}
	return nil
}

// AsUUID decodes a single-uuid column or _uuid (["uuid", "<id>"] union or
// single-element set ["set", [["uuid", "<id>"]]]).
// Sanitized like AsString: uuids reach label values (e.g. fallback labels).
func AsUUID(v any) string {
	if s, ok := v.(string); ok {
		return sanitizeString(s)
	}
	if arr, ok := v.([]any); ok && len(arr) == 2 {
		switch arr[0] {
		case "uuid":
			if s, ok := arr[1].(string); ok {
				return sanitizeString(s)
			}
		case "set":
			if elems, ok := arr[1].([]any); ok && len(elems) == 1 {
				if kv, ok := elems[0].([]any); ok && len(kv) == 2 && kv[0] == "uuid" {
					if s, ok := kv[1].(string); ok {
						return sanitizeString(s)
					}
				}
			}
		}
	}
	return ""
}
