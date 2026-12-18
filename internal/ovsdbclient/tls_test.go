// SPDX-License-Identifier: Apache-2.0

package ovsdbclient

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type testPKI struct {
	caPool     *x509.CertPool
	caPEM      []byte
	serverCert tls.Certificate
	clientCert tls.Certificate
	clientPEM  []byte
	clientKey  []byte
}

func newTestPKI(t *testing.T, commonName string) *testPKI {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to append CA cert to pool")
	}

	makeLeaf := func(serial int64, cn string, eku x509.ExtKeyUsage, dns []string, ips []net.IP) (tls.Certificate, []byte, []byte) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate leaf key: %v", err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     dns,
			IPAddresses:  ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatalf("create leaf cert: %v", err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatalf("marshal leaf key: %v", err)
		}
		certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
		tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatalf("load leaf key pair: %v", err)
		}
		return tlsCert, certPEM, keyPEM
	}

	srvCert, _, _ := makeLeaf(2, "ovsdb-server", x509.ExtKeyUsageServerAuth,
		[]string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")})
	cliCert, cliPEM, cliKey := makeLeaf(3, "ovsdb-client", x509.ExtKeyUsageClientAuth, nil, nil)

	return &testPKI{
		caPool:     caPool,
		caPEM:      caPEM,
		serverCert: srvCert,
		clientCert: cliCert,
		clientPEM:  cliPEM,
		clientKey:  cliKey,
	}
}

type fakeTLSServer struct {
	ln   net.Listener
	addr string

	mu            sync.Mutex
	writeMu       sync.Mutex
	monConn       net.Conn
	monReady      chan struct{}
	monOnce       sync.Once
	schemaVersion string
	selectRows    []map[string]any
	initialDump   map[string]any
	initialTxnID  string
}

func startFakeTLSServer(t *testing.T, network, bindAddr string, serverTLS *tls.Config) *fakeTLSServer {
	t.Helper()
	ln, err := tls.Listen(network, bindAddr, serverTLS)
	if err != nil {
		if network == "tcp6" {
			t.Skipf("IPv6 loopback bind unavailable: %v", err)
		}
		t.Fatalf("tls.Listen(%s, %s): %v", network, bindAddr, err)
	}
	s := &fakeTLSServer{
		ln:            ln,
		addr:          ln.Addr().String(),
		monReady:      make(chan struct{}),
		schemaVersion: "20.30.0",
		selectRows:    []map[string]any{{"name": "port-1"}},
		initialDump: map[string]any{
			"Port_Binding": map[string]any{
				"u1": map[string]any{"initial": map[string]any{"logical_port": "lp-1"}},
			},
		},
		initialTxnID: "11111111-1111-1111-1111-111111111111",
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.serve()
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		s.mu.Lock()
		c := s.monConn
		s.mu.Unlock()
		if c != nil {
			_ = c.Close()
		}
		wg.Wait()
	})
	return s
}

func (s *fakeTLSServer) endpoint() string { return "ssl:" + s.addr }

func (s *fakeTLSServer) serve() {
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			s.handle(c)
		}(conn)
	}
}

func (s *fakeTLSServer) handle(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	dec := json.NewDecoder(conn)
	for {
		var f rpcFrame
		if err := dec.Decode(&f); err != nil {
			return
		}
		var reply map[string]any
		switch f.Method {
		case "transact":
			var params []json.RawMessage
			_ = json.Unmarshal(f.Params, &params)
			nOps := len(params) - 1
			if nOps < 0 {
				nOps = 0
			}
			results := make([]any, nOps)
			for i := range results {
				results[i] = map[string]any{"rows": s.selectRows}
			}
			reply = map[string]any{"result": results, "id": f.ID}
		case "get_schema":
			reply = map[string]any{"result": map[string]any{"version": s.schemaVersion}, "id": f.ID}
		case "monitor_cond_since":
			reply = map[string]any{"result": []any{false, s.initialTxnID, s.initialDump}, "id": f.ID}
			s.writeJSON(conn, reply)
			s.mu.Lock()
			s.monConn = conn
			s.mu.Unlock()
			s.monOnce.Do(func() { close(s.monReady) })
			continue
		case "echo":
			reply = map[string]any{"result": echoReplyParams(f.Params), "id": f.ID}
		default:
			reply = map[string]any{"error": "unknown method", "id": f.ID}
		}
		s.writeJSON(conn, reply)
	}
}

func (s *fakeTLSServer) writeJSON(conn net.Conn, v any) {
	b, _ := json.Marshal(v)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, _ = conn.Write(b)
}

func (s *fakeTLSServer) pushUpdate3(t *testing.T, txnID string, payload map[string]any) {
	t.Helper()
	select {
	case <-s.monReady:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for monitor connection")
	}
	s.mu.Lock()
	conn := s.monConn
	s.mu.Unlock()
	s.writeJSON(conn, map[string]any{
		"method": "update3",
		"params": []any{"1", txnID, payload},
		"id":     nil,
	})
}

func (s *fakeTLSServer) pushRaw(t *testing.T, frame []byte) {
	t.Helper()
	select {
	case <-s.monReady:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for monitor connection")
	}
	s.mu.Lock()
	conn := s.monConn
	s.mu.Unlock()
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	_, _ = conn.Write(frame)
}

func TestLoadTLSConfig(t *testing.T) {
	dir := t.TempDir()
	pki := newTestPKI(t, "test-ca")

	caPath := filepath.Join(dir, "ca.pem")
	certPath := filepath.Join(dir, "client.pem")
	keyPath := filepath.Join(dir, "client.key")
	badCAPath := filepath.Join(dir, "bad-ca.pem")

	if err := os.WriteFile(caPath, pki.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, pki.clientPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pki.clientKey, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badCAPath, []byte("not valid pem"), 0o600); err != nil {
		t.Fatal(err)
	}

	if cfg, err := LoadTLSConfig("", "", ""); err != nil || cfg != nil {
		t.Fatalf("all empty: got (%v, %v), want (nil, nil)", cfg, err)
	}
	if _, err := LoadTLSConfig("", certPath, ""); err == nil {
		t.Fatal("cert without key: expected error")
	}
	if _, err := LoadTLSConfig("", "", keyPath); err == nil {
		t.Fatal("key without cert: expected error")
	}
	if _, err := LoadTLSConfig(filepath.Join(dir, "missing.pem"), "", ""); err == nil {
		t.Fatal("missing CA file: expected error")
	}
	if _, err := LoadTLSConfig(badCAPath, "", ""); err == nil {
		t.Fatal("invalid CA PEM: expected error")
	}
	if _, err := LoadTLSConfig(caPath, badCAPath, keyPath); err == nil {
		t.Fatal("invalid cert/key pair: expected error")
	}

	caOnly, err := LoadTLSConfig(caPath, "", "")
	if err != nil {
		t.Fatalf("CA-only LoadTLSConfig: %v", err)
	}
	if caOnly == nil || caOnly.RootCAs == nil || len(caOnly.Certificates) != 0 || caOnly.MinVersion < tls.VersionTLS12 {
		t.Fatalf("unexpected CA-only config: %+v", caOnly)
	}

	full, err := LoadTLSConfig(caPath, certPath, keyPath)
	if err != nil {
		t.Fatalf("full LoadTLSConfig: %v", err)
	}
	if full == nil || full.RootCAs == nil || len(full.Certificates) != 1 || full.MinVersion < tls.VersionTLS12 {
		t.Fatalf("unexpected full config: %+v", full)
	}
}

func TestTLSSelectMultiContextWithTLS(t *testing.T) {
	pki := newTestPKI(t, "ovsdb-ca")
	srv := startFakeTLSServer(t, "tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.serverCert},
	})
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pki.caPool}

	res, err := SelectMultiContextWithTLS(context.Background(), srv.endpoint(), clientTLS, "OVN_Southbound", map[string]map[string]any{
		"pb": {"op": "select", "table": "Port_Binding"},
	})
	if err != nil {
		t.Fatalf("SelectMultiContextWithTLS: %v", err)
	}
	if len(res["pb"]) != 1 || AsString(res["pb"][0]["name"]) != "port-1" {
		t.Fatalf("unexpected select result: %+v", res["pb"])
	}
}

func TestTLSSchemaVersionContextWithTLS(t *testing.T) {
	pki := newTestPKI(t, "ovsdb-ca")
	srv := startFakeTLSServer(t, "tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.serverCert},
	})
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pki.caPool}

	ver, err := SchemaVersionContextWithTLS(context.Background(), srv.endpoint(), clientTLS, "OVN_Southbound")
	if err != nil {
		t.Fatalf("SchemaVersionContextWithTLS: %v", err)
	}
	if ver != "20.30.0" {
		t.Fatalf("schema version = %q, want 20.30.0", ver)
	}
}

func TestMTLS(t *testing.T) {
	pki := newTestPKI(t, "mtls-ca")
	srv := startFakeTLSServer(t, "tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.caPool,
	})
	ops := map[string]map[string]any{"pb": {"op": "select", "table": "Port_Binding"}}

	withCert := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		RootCAs:      pki.caPool,
		Certificates: []tls.Certificate{pki.clientCert},
	}
	res, err := SelectMultiContextWithTLS(context.Background(), srv.endpoint(), withCert, "OVN_Southbound", ops)
	if err != nil {
		t.Fatalf("mTLS with client cert failed: %v", err)
	}
	if len(res["pb"]) != 1 {
		t.Fatalf("expected 1 row, got %d", len(res["pb"]))
	}

	c := NewClientWithTLS(srv.endpoint(), withCert)
	defer c.Close()
	if _, err := c.SelectMultiContext(context.Background(), "OVN_Southbound", ops); err != nil {
		t.Fatalf("NewClientWithTLS mTLS failed: %v", err)
	}

	withoutCert := &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pki.caPool,
	}
	if _, err := SelectMultiContextWithTLS(context.Background(), srv.endpoint(), withoutCert, "OVN_Southbound", ops); err == nil {
		t.Fatal("mTLS without client cert unexpectedly succeeded")
	}
}

func TestTLSMonitorCond(t *testing.T) {
	pki := newTestPKI(t, "monitor-ca")
	srv := startFakeTLSServer(t, "tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pki.caPool,
	})

	var logBuf bytes.Buffer
	var logMu sync.Mutex
	logger := slog.New(slog.NewTextHandler(&safeWriter{mu: &logMu, buf: &logBuf}, nil))

	clientTLS := &tls.Config{
		MinVersion:   tls.VersionTLS10, // should be clamped to TLS 1.2
		RootCAs:      pki.caPool,
		Certificates: []tls.Certificate{pki.clientCert},
	}
	c := NewClientWithOptions(srv.endpoint(), ClientOptions{
		TLSConfig: clientTLS,
		Logger:    logger,
	})
	defer c.Close()
	// Mutating caller's config after construction must not affect the client.
	clientTLS.RootCAs = nil
	clientTLS.Certificates = nil

	type batch struct {
		initial bool
		txnID   string
		changes MonitorChanges
	}
	got := make(chan batch, 4)
	errCh := make(chan error, 1)

	reqs := map[string][]MonitorTableRequest{
		"Port_Binding": {{Columns: []string{"logical_port"}}},
	}
	go func() {
		errCh <- c.MonitorCond("OVN_Southbound", reqs, "", func(ch MonitorChanges, initial bool, txnID string) {
			got <- batch{initial: initial, txnID: txnID, changes: ch}
		})
	}()

	select {
	case b := <-got:
		if !b.initial {
			t.Fatal("expected initial=true on first batch")
		}
		if b.txnID != srv.initialTxnID {
			t.Fatalf("initial txnID = %q, want %q", b.txnID, srv.initialTxnID)
		}
		if AsString(b.changes["Port_Binding"]["u1"]["initial"].(map[string]any)["logical_port"]) != "lp-1" {
			t.Fatalf("unexpected initial dump: %+v", b.changes)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for initial monitor dump")
	}

	const nextTxnID = "22222222-2222-2222-2222-222222222222"
	srv.pushUpdate3(t, nextTxnID, map[string]any{
		"Port_Binding": map[string]any{
			"u2": map[string]any{"insert": map[string]any{"logical_port": "lp-2"}},
		},
	})

	select {
	case b := <-got:
		if b.initial {
			t.Fatal("expected initial=false on incremental update")
		}
		if b.txnID != nextTxnID {
			t.Fatalf("update txnID = %q, want %q", b.txnID, nextTxnID)
		}
		if AsString(b.changes["Port_Binding"]["u2"]["insert"].(map[string]any)["logical_port"]) != "lp-2" {
			t.Fatalf("unexpected update batch: %+v", b.changes)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for update3 notification")
	}

	// Inject a malformed update to verify ClientOptions.Logger receives the slog warning.
	srv.pushRaw(t, []byte(`{"method":"update3","params":["bad"],"id":null}`))
	select {
	case err := <-errCh:
		if err == nil || !strings.Contains(err.Error(), "malformed update notification") {
			t.Fatalf("MonitorCond err = %v, want malformed update notification", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for MonitorCond to exit on malformed update")
	}
	logMu.Lock()
	logged := logBuf.String()
	logMu.Unlock()
	if !strings.Contains(logged, "level=WARN") || !strings.Contains(logged, "malformed update notification") {
		t.Fatalf("expected structured WARN log in custom logger, got %q", logged)
	}
}

type safeWriter struct {
	mu  *sync.Mutex
	buf *bytes.Buffer
}

func (w *safeWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func TestTLSUntrustedCA(t *testing.T) {
	serverPKI := newTestPKI(t, "server-ca")
	otherPKI := newTestPKI(t, "other-ca")
	srv := startFakeTLSServer(t, "tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{serverPKI.serverCert},
	})
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: otherPKI.caPool}

	if _, err := SelectMultiContextWithTLS(context.Background(), srv.endpoint(), clientTLS, "OVN_Southbound", nil); err == nil {
		t.Fatal("untrusted CA unexpectedly succeeded")
	}
}

func TestTLSIPv6(t *testing.T) {
	pki := newTestPKI(t, "ipv6-ca")
	srv := startFakeTLSServer(t, "tcp6", "[::1]:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{pki.serverCert},
	})
	clientTLS := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pki.caPool}

	res, err := SelectMultiContextWithTLS(context.Background(), srv.endpoint(), clientTLS, "OVN_Southbound", map[string]map[string]any{
		"pb": {"op": "select", "table": "Port_Binding"},
	})
	if err != nil {
		t.Fatalf("IPv6 SelectMultiContextWithTLS(%s): %v", srv.endpoint(), err)
	}
	if len(res["pb"]) != 1 || AsString(res["pb"][0]["name"]) != "port-1" {
		t.Fatalf("unexpected IPv6 result: %+v", res["pb"])
	}
}

func TestDialUnsupportedAndInvalidSSL(t *testing.T) {
	_, err := dialContextWithTLS(context.Background(), "udp:127.0.0.1:6641", nil)
	if err == nil || !strings.Contains(err.Error(), "unix:<path>, tcp:<host>:<port>, or ssl:<host>:<port>") {
		t.Fatalf("udp scheme error = %v, want scheme guidance mentioning unix, tcp, and ssl", err)
	}
	_, err = dialContextWithTLS(context.Background(), "ssl:missingport", nil)
	if err == nil || !strings.Contains(err.Error(), "invalid OVSDB ssl endpoint") {
		t.Fatalf("invalid ssl endpoint error = %v, want invalid OVSDB ssl endpoint", err)
	}
}
