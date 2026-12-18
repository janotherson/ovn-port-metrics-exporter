// SPDX-License-Identifier: Apache-2.0

package state

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/ovsdbclient"
)

func writeSelfSignedCertPair(t *testing.T, dir, prefix string) (certPath, keyPath string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: prefix},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	certPath = filepath.Join(dir, prefix+".crt")
	keyPath = filepath.Join(dir, prefix+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}
	return certPath, keyPath
}

func TestLoaderConfigureDiscoveredTLSAndExplicitOverride(t *testing.T) {
	dir := t.TempDir()
	ca1, key1 := writeSelfSignedCertPair(t, dir, "ca1")
	ca2, key2 := writeSelfSignedCertPair(t, dir, "ca2")

	l := NewLoader(time.Second)
	defer l.Close()

	if err := l.ConfigureDiscoveredTLS(ca1, ca1, key1); err != nil {
		t.Fatalf("ConfigureDiscoveredTLS(ca1): %v", err)
	}
	cfg1 := l.effectiveTLSConfig()
	if cfg1 == nil {
		t.Fatal("expected non-nil TLS config after discovery")
	}

	// Same unchanged files reuse the cached *tls.Config pointer.
	if err := l.ConfigureDiscoveredTLS(ca1, ca1, key1); err != nil {
		t.Fatalf("cached ConfigureDiscoveredTLS(ca1): %v", err)
	}
	if l.effectiveTLSConfig() != cfg1 {
		t.Fatal("expected cached *tls.Config pointer for unchanged files")
	}

	// Removing a previously cached file fails cleanly (no longer silently ignored).
	if err := os.Remove(ca1); err != nil {
		t.Fatalf("remove ca1: %v", err)
	}
	if err := l.ConfigureDiscoveredTLS(ca1, ca1, key1); err == nil {
		t.Fatal("expected error when removed TLS file is re-checked")
	}

	// Seed a dummy persistent SB client and verify changing the tuple closes it.
	l.mu.Lock()
	staleCli := ovsdbclient.NewClient("tcp:127.0.0.1:6642")
	l.replicas = map[string]*ovsdbclient.Client{"tcp:127.0.0.1:6642": staleCli}
	l.mu.Unlock()

	if err := l.ConfigureDiscoveredTLS(ca2, ca2, key2); err != nil {
		t.Fatalf("ConfigureDiscoveredTLS(ca2): %v", err)
	}
	cfg2 := l.effectiveTLSConfig()
	if cfg2 == nil || cfg2 == cfg1 {
		t.Fatal("expected new *tls.Config after tuple change")
	}
	l.mu.Lock()
	nReplicas := len(l.replicas)
	l.mu.Unlock()
	if nReplicas != 0 {
		t.Fatalf("expected stale SB clients closed/cleared, got %d", nReplicas)
	}

	// Same path rotated in place (new content/size/mtime) reloads TLS and clears stale clients.
	l.mu.Lock()
	rotatedCli := ovsdbclient.NewClient("tcp:127.0.0.1:6643")
	l.replicas = map[string]*ovsdbclient.Client{"tcp:127.0.0.1:6643": rotatedCli}
	l.mu.Unlock()

	rotatedDir := t.TempDir()
	rotCA, rotKey := writeSelfSignedCertPair(t, rotatedDir, "ca2-rotated")
	rotCABytes, err := os.ReadFile(rotCA)
	if err != nil {
		t.Fatalf("read rotated ca: %v", err)
	}
	rotKeyBytes, err := os.ReadFile(rotKey)
	if err != nil {
		t.Fatalf("read rotated key: %v", err)
	}
	if err := os.WriteFile(ca2, rotCABytes, 0o600); err != nil {
		t.Fatalf("overwrite ca2: %v", err)
	}
	if err := os.WriteFile(key2, rotKeyBytes, 0o600); err != nil {
		t.Fatalf("overwrite key2: %v", err)
	}
	future := time.Now().Add(2 * time.Second)
	_ = os.Chtimes(ca2, future, future)
	_ = os.Chtimes(key2, future, future)

	if err := l.ConfigureDiscoveredTLS(ca2, ca2, key2); err != nil {
		t.Fatalf("ConfigureDiscoveredTLS after in-place rotation: %v", err)
	}
	cfg3 := l.effectiveTLSConfig()
	if cfg3 == nil || cfg3 == cfg2 {
		t.Fatal("expected reloaded *tls.Config after in-place cert rotation")
	}
	l.mu.Lock()
	nReplicas = len(l.replicas)
	l.mu.Unlock()
	if nReplicas != 0 {
		t.Fatalf("expected stale SB clients closed after rotation, got %d", nReplicas)
	}

	// Clearing discovered SSL paths resets TLSConfig to nil.
	if err := l.ConfigureDiscoveredTLS("", "", ""); err != nil {
		t.Fatalf("ConfigureDiscoveredTLS empty clear: %v", err)
	}
	if got := l.effectiveTLSConfig(); got != nil {
		t.Fatalf("expected nil TLSConfig after clearing discovered SSL paths, got %+v", got)
	}

	// Explicit SetTLSConfig locks out discovered TLS updates.
	explicit := &tls.Config{MinVersion: tls.VersionTLS13}
	l.SetTLSConfig(explicit)
	if err := l.ConfigureDiscoveredTLS(ca2, ca2, key2); err != nil {
		t.Fatalf("ConfigureDiscoveredTLS after explicit SetTLSConfig: %v", err)
	}
	if got := l.effectiveTLSConfig(); got == nil || got.MinVersion != tls.VersionTLS13 {
		t.Fatalf("discovered TLS overwrote explicit config: %+v", got)
	}
}

func TestLoaderLoadOVSAndSSLTable(t *testing.T) {
	srv := newFakeOVSDB(t)
	dir := filepath.Dir(srv.sock)
	srv.rows = map[string][]map[string]any{
		"Open_vSwitch": {
			{"external_ids": extMap("system-id", "ch-1", "ovn-remote", "ssl:127.0.0.1:6642")},
		},
		"SSL": {
			{"ca_cert": "/etc/ovn/ca.pem", "certificate": "/etc/ovn/cert.pem", "private_key": "/etc/ovn/key.pem"},
		},
		"Bridge": {
			{"name": "br-int", "ports": []any{"uuid", "p1"}},
		},
		"Port": {
			{"_uuid": []any{"uuid", "p1"}, "interfaces": []any{"uuid", "i1"}},
		},
		"Interface": {
			{"_uuid": []any{"uuid", "i1"}, "name": "tap1", "ofport": float64(5),
				"type": "", "external_ids": extMap("iface-id", "vm1"), "options": extMap(), "statistics": []any{"map", []any{}}},
		},
	}

	l := NewLoader(time.Second)
	st, err := l.LoadOVS(context.Background(), "br-int", dir)
	if err != nil {
		t.Fatalf("Loader.LoadOVS: %v", err)
	}
	if st.ChassisID != "ch-1" || st.OvnRemote != "ssl:127.0.0.1:6642" {
		t.Fatalf("unexpected OVS identity: %+v", st)
	}
	if st.OvnSSLCA != "/etc/ovn/ca.pem" || st.OvnSSLCert != "/etc/ovn/cert.pem" || st.OvnSSLKey != "/etc/ovn/key.pem" {
		t.Fatalf("unexpected SSL fields: ca=%q cert=%q key=%q", st.OvnSSLCA, st.OvnSSLCert, st.OvnSSLKey)
	}
	merged := &State{}
	merged.MergeOVS(st)
	if merged.OvnSSLCA != st.OvnSSLCA || merged.OvnSSLCert != st.OvnSSLCert || merged.OvnSSLKey != st.OvnSSLKey {
		t.Fatalf("MergeOVS dropped SSL fields: %+v", merged)
	}

	// Empty SSL table succeeds cleanly.
	srv.mu.Lock()
	srv.rows["SSL"] = nil
	srv.mu.Unlock()
	st2, err := l.LoadOVS(context.Background(), "br-int", dir)
	if err != nil {
		t.Fatalf("Loader.LoadOVS with empty SSL table: %v", err)
	}
	if st2.OvnSSLCA != "" || st2.OvnSSLCert != "" || st2.OvnSSLKey != "" {
		t.Fatalf("expected empty SSL fields, got %q %q %q", st2.OvnSSLCA, st2.OvnSSLCert, st2.OvnSSLKey)
	}

	// Loader.Close closes persistent OVS client.
	l.Close()
	l.mu.Lock()
	nOVS := len(l.ovsClients)
	l.mu.Unlock()
	if nOVS != 0 {
		t.Fatalf("expected ovsClients cleared on Close, got %d", nOVS)
	}
}

func TestLoaderWarmMonitorAndHasSnapshot(t *testing.T) {
	shrinkDefaultLadder(t)
	mon := newFakeMon(t)
	mon.rows = map[string][]map[string]any{
		"Datapath_Binding": {
			{"_uuid": []any{"uuid", "dp1"}, "tunnel_key": float64(1), "external_ids": extMap("logical-switch", "ls-1", "name", "s1")},
		},
	}

	l := NewLoader(time.Second)
	l.MonitorEnabled = true
	defer l.Close()

	if l.HasSnapshot() {
		t.Fatal("HasSnapshot = true before any load")
	}
	l.WarmMonitor([]string{mon.endpoint()})
	waitFor(t, "warmed replica healthy", func() bool { return l.ReplicaHealthy() })

	if _, err := l.LoadSB([]string{mon.endpoint()}, nil); err != nil {
		t.Fatalf("LoadSB after WarmMonitor: %v", err)
	}
	if !l.HasSnapshot() {
		t.Fatal("HasSnapshot = false after LoadSB")
	}
}
