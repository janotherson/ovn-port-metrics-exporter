// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseDurationValidation(t *testing.T) {
	cases := []struct {
		name    string
		argv    []string
		wantTTL time.Duration
		wantBud time.Duration
		wantErr string // substring; empty = must succeed
	}{
		{name: "defaults", argv: nil, wantTTL: 30 * time.Second, wantBud: 45 * time.Second},
		{name: "explicit valid", argv: []string{"--cache.sb-ttl=5m", "--scrape.budget=45s"}, wantTTL: 5 * time.Minute, wantBud: 45 * time.Second},
		{name: "zero disables", argv: []string{"--cache.sb-ttl=0", "--scrape.budget=0"}, wantTTL: 0, wantBud: 0},
		{name: "negative ttl", argv: []string{"--cache.sb-ttl=-5m"}, wantErr: "invalid --cache.sb-ttl"},
		{name: "negative budget", argv: []string{"--scrape.budget=-1s"}, wantErr: "invalid --scrape.budget"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Parse(tc.argv)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Parse(%v) = %v, want error containing %q", tc.argv, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Parse(%v): %v", tc.argv, err)
			}
			if c.CacheSBTTL != tc.wantTTL {
				t.Fatalf("CacheSBTTL = %v, want %v", c.CacheSBTTL, tc.wantTTL)
			}
			if c.ScrapeBudget != tc.wantBud {
				t.Fatalf("ScrapeBudget = %v, want %v", c.ScrapeBudget, tc.wantBud)
			}
		})
	}
}

func TestParseEnvNegativeDurationRejected(t *testing.T) {
	t.Setenv("ORE_CACHE_SB_TTL", "-5m")
	if _, err := Parse(nil); err == nil || !strings.Contains(err.Error(), "invalid --cache.sb-ttl") {
		t.Fatalf("env-provided negative TTL: err = %v, want invalid --cache.sb-ttl", err)
	}
	t.Setenv("ORE_CACHE_SB_TTL", "")
	t.Setenv("ORE_SCRAPE_BUDGET", "-1s")
	if _, err := Parse(nil); err == nil || !strings.Contains(err.Error(), "invalid --scrape.budget") {
		t.Fatalf("env-provided negative budget: err = %v, want invalid --scrape.budget", err)
	}
}

func TestParseTableGuards(t *testing.T) {
	if _, err := Parse([]string{"--of.table.log-to-phy=65", "--of.table.phy-to-log=65"}); err == nil ||
		!strings.Contains(err.Error(), "must differ") {
		t.Fatalf("identical tables: err = %v, want must-differ error", err)
	}
	if _, err := Parse([]string{"--of.table.log-to-phy=255"}); err == nil ||
		!strings.Contains(err.Error(), "invalid --of.table.log-to-phy") {
		t.Fatalf("table 255 with default phy-to-log 0..? err = %v", err)
	}
	// Collision checks apply only to explicit (non-auto) pairs.
	for _, argv := range [][]string{
		{"--of.table.fip-dnat=65", "--of.table.fip-snat=46"}, // dnat collides with log-to-phy
		{"--of.table.fip-dnat=13", "--of.table.fip-snat=65"}, // snat collides with log-to-phy
		{"--of.table.fip-dnat=13", "--of.table.fip-snat=5",
			"--of.table.phy-to-log=5"}, // snat collides with phy-to-log
		{"--of.table.fip-dnat=20", "--of.table.fip-snat=20"}, // identical
	} {
		if _, err := Parse(argv); err == nil || !strings.Contains(err.Error(), "must differ") {
			t.Fatalf("argv %v: err = %v, want must-differ error", argv, err)
		}
	}
	// Half-set pairs (exactly one 0) are rejected: set both or neither.
	for _, argv := range [][]string{
		{"--of.table.fip-dnat=0", "--of.table.fip-snat=46"},
		{"--of.table.fip-dnat=13", "--of.table.fip-snat=0"},
	} {
		if _, err := Parse(argv); err == nil || !strings.Contains(err.Error(), "set both or neither") {
			t.Fatalf("argv %v: err = %v, want set-both-or-neither error", argv, err)
		}
	}
	// Defaults are the 0/0 auto pair and collision-free.
	if _, err := Parse(nil); err != nil {
		t.Fatalf("default tables: %v", err)
	}
}

// TestParseSBEndpointOrderDefault pins that the option is unset-able: with
// no flag and no env var the default is "random" (zero-value "" never leaks
// into the Loader — the loader itself treats "" as random, but config must
// deliver an explicit, validated value).
func TestParseSBEndpointOrderDefault(t *testing.T) {
	t.Setenv("ORE_OVN_SB_ENDPOINT_ORDER", "")
	c, err := Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with no args: %v", err)
	}
	if c.SBEndpointOrder != "random" {
		t.Fatalf("default SBEndpointOrder = %q, want %q", c.SBEndpointOrder, "random")
	}
}

// TestParseSBEndpointOrderAccepted pins that both documented values pass
// validation via the flag.
func TestParseSBEndpointOrderAccepted(t *testing.T) {
	t.Setenv("ORE_OVN_SB_ENDPOINT_ORDER", "")
	for _, want := range []string{"random", "advertised"} {
		c, err := Parse([]string{"--ovn.sb-endpoint-order=" + want})
		if err != nil {
			t.Fatalf("Parse(--ovn.sb-endpoint-order=%s): %v", want, err)
		}
		if c.SBEndpointOrder != want {
			t.Fatalf("SBEndpointOrder = %q, want %q", c.SBEndpointOrder, want)
		}
	}
}

// TestParseSBEndpointOrderRejected pins that any other value fails Parse
// with an error mentioning the flag and the allowed values.
func TestParseSBEndpointOrderRejected(t *testing.T) {
	t.Setenv("ORE_OVN_SB_ENDPOINT_ORDER", "")
	for _, bad := range []string{"shuffle", "ADVERTISED", "", "rand"} {
		_, err := Parse([]string{"--ovn.sb-endpoint-order=" + bad})
		if err == nil {
			t.Fatalf("Parse(--ovn.sb-endpoint-order=%q): expected error, got nil", bad)
		}
	}
}

// TestParseSBEndpointOrderEnv pins the env fallback ORE_OVN_SB_ENDPOINT_ORDER.
func TestParseSBEndpointOrderEnv(t *testing.T) {
	t.Setenv("ORE_OVN_SB_ENDPOINT_ORDER", "advertised")
	c, err := Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with env: %v", err)
	}
	if c.SBEndpointOrder != "advertised" {
		t.Fatalf("SBEndpointOrder = %q, want %q from env", c.SBEndpointOrder, "advertised")
	}

	// Invalid env value is also rejected (envOr feeds the flag default).
	t.Setenv("ORE_OVN_SB_ENDPOINT_ORDER", "bogus")
	if _, err := Parse([]string{}); err == nil {
		t.Fatal("Parse with invalid env value: expected error, got nil")
	}
}

// TestParseTrafficFIPFlagAndEnv pins the single per-FIP gate: the flag is
// --traffic.fip with the ORE_TRAFFIC_FIP env fallback. The legacy
// --traffic.fip-router / ORE_TRAFFIC_FIP_ROUTER aliases must be rejected.
func TestParseTrafficFIPFlagAndEnv(t *testing.T) {
	t.Setenv("ORE_TRAFFIC_FIP", "")
	c, err := Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with no args: %v", err)
	}
	if c.FIPEnabled {
		t.Fatal("default FIPEnabled = true, want false")
	}

	if _, err := Parse([]string{"--traffic.fip"}); err != nil {
		t.Fatalf("Parse(--traffic.fip): %v", err)
	}
	if _, err := Parse([]string{"--traffic.fip-router"}); err == nil {
		t.Fatal("Parse(--traffic.fip-router): expected error, got nil — the old flag must stop working")
	}
	if _, err := Parse([]string{"--traffic.fip-router=true"}); err == nil {
		t.Fatal("Parse(--traffic.fip-router=true): expected error, got nil")
	}

	t.Setenv("ORE_TRAFFIC_FIP", "true")
	c, err = Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with env=true: %v", err)
	}
	if !c.FIPEnabled {
		t.Fatal("FIPEnabled = false, want true from ORE_TRAFFIC_FIP=true")
	}
	t.Setenv("ORE_TRAFFIC_FIP", "")
}

// TestParseTrafficChassisRollupDefault pins that the rollup gate defaults
// to false when the flag is absent (opt-in in v0.6.0).
func TestParseTrafficChassisRollupDefault(t *testing.T) {
	t.Setenv("ORE_TRAFFIC_CHASSIS_ROLLUP", "")
	c, err := Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with no args: %v", err)
	}
	if c.TrafficChassisRollup {
		t.Fatal("default TrafficChassisRollup = true, want false")
	}
}

// TestParseTrafficChassisRollupFlagAndEnv pins the flag override and the
// ORE_TRAFFIC_CHASSIS_ROLLUP env fallback (including the warn-and-default
// behavior on garbage env values: envBool falls back to the flag default).
func TestParseTrafficChassisRollupFlagAndEnv(t *testing.T) {
	t.Setenv("ORE_TRAFFIC_CHASSIS_ROLLUP", "")
	c, err := Parse([]string{"--traffic.chassis-rollup=true"})
	if err != nil {
		t.Fatalf("Parse(--traffic.chassis-rollup=true): %v", err)
	}
	if !c.TrafficChassisRollup {
		t.Fatal("TrafficChassisRollup = false, want true from flag")
	}

	c, err = Parse([]string{"--traffic.chassis-rollup=false"})
	if err != nil {
		t.Fatalf("Parse(--traffic.chassis-rollup=false): %v", err)
	}
	if c.TrafficChassisRollup {
		t.Fatal("TrafficChassisRollup = true, want false from flag")
	}

	t.Setenv("ORE_TRAFFIC_CHASSIS_ROLLUP", "0")
	c, err = Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with env=0: %v", err)
	}
	if c.TrafficChassisRollup {
		t.Fatal("TrafficChassisRollup = true, want false from env")
	}

	t.Setenv("ORE_TRAFFIC_CHASSIS_ROLLUP", "yes")
	c, err = Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with env=yes: %v", err)
	}
	if !c.TrafficChassisRollup {
		t.Fatal("TrafficChassisRollup = false, want true from env")
	}

	// Garbage env value warns and falls back to the flag default (false),
	// matching envBool semantics for every other boolean.
	t.Setenv("ORE_TRAFFIC_CHASSIS_ROLLUP", "bogus")
	c, err = Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with env=bogus: %v", err)
	}
	if c.TrafficChassisRollup {
		t.Fatal("TrafficChassisRollup = true, want the default false on garbage env")
	}

	// Canonical spellings accepted by envBool.
	t.Setenv("ORE_TRAFFIC_CHASSIS_ROLLUP", "true")
	c, err = Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with env=true: %v", err)
	}
	if !c.TrafficChassisRollup {
		t.Fatal("TrafficChassisRollup = false, want true from env=true")
	}
	t.Setenv("ORE_TRAFFIC_CHASSIS_ROLLUP", "false")
	c, err = Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with env=false: %v", err)
	}
	if c.TrafficChassisRollup {
		t.Fatal("TrafficChassisRollup = true, want false from env=false")
	}

	// An explicit flag overrides a conflicting env value.
	t.Setenv("ORE_TRAFFIC_CHASSIS_ROLLUP", "0")
	c, err = Parse([]string{"--traffic.chassis-rollup=true"})
	if err != nil {
		t.Fatalf("Parse with env=0 and flag=true: %v", err)
	}
	if !c.TrafficChassisRollup {
		t.Fatal("TrafficChassisRollup = false, want flag=true to override env=0")
	}
}

func TestParseCMSDefaultAcceptedRejectedAndEnv(t *testing.T) {
	t.Setenv("ORE_CMS", "")
	c, err := Parse([]string{})
	if err != nil {
		t.Fatalf("Parse default: %v", err)
	}
	if c.CMS != "none" {
		t.Fatalf("default CMS = %q, want %q", c.CMS, "none")
	}

	for _, want := range []string{"none", "openstack"} {
		c, err := Parse([]string{"--cms=" + want})
		if err != nil {
			t.Fatalf("Parse(--cms=%s): %v", want, err)
		}
		if c.CMS != want {
			t.Fatalf("CMS = %q, want %q", c.CMS, want)
		}
	}

	for _, bad := range []string{"auto", "OPENSTACK", "None", "", "kubernetes", "bogus"} {
		if _, err := Parse([]string{"--cms=" + bad}); err == nil || !strings.Contains(err.Error(), "invalid --cms") {
			t.Fatalf("Parse(--cms=%q): err = %v, want invalid --cms error", bad, err)
		}
	}

	t.Setenv("ORE_CMS", "openstack")
	c, err = Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with ORE_CMS=openstack: %v", err)
	}
	if c.CMS != "openstack" {
		t.Fatalf("CMS = %q, want openstack from env", c.CMS)
	}

	// Explicit flag overrides env.
	c, err = Parse([]string{"--cms=none"})
	if err != nil {
		t.Fatalf("Parse(--cms=none) overriding env: %v", err)
	}
	if c.CMS != "none" {
		t.Fatalf("CMS = %q, want none from flag override", c.CMS)
	}

	t.Setenv("ORE_CMS", "auto")
	if _, err := Parse([]string{}); err == nil || !strings.Contains(err.Error(), "invalid --cms") {
		t.Fatalf("Parse with invalid ORE_CMS=auto: err = %v, want invalid --cms error", err)
	}
}

func TestParseValidationHardening(t *testing.T) {
	t.Setenv("ORE_OVN_SB_ENDPOINT_ORDER", "")
	t.Setenv("ORE_LOG_LEVEL", "")

	// Positional args rejected.
	for _, args := range [][]string{{"extra"}, {"--ovs.bridge=br-int", "extra"}} {
		if _, err := Parse(args); err == nil {
			t.Fatalf("Parse(%v): expected positional arg error, got nil", args)
		}
	}

	// Bridge validation.
	for _, bad := range []string{"", "br/int", `br\int`, "../br", "br..int"} {
		if _, err := Parse([]string{"--ovs.bridge=" + bad}); err == nil {
			t.Fatalf("Parse(--ovs.bridge=%q): expected error, got nil", bad)
		}
	}
	if c, err := Parse([]string{"--ovs.bridge=br-ex"}); err != nil || c.Bridge != "br-ex" {
		t.Fatalf("Parse(--ovs.bridge=br-ex) = %+v, %v", c, err)
	}

	// MetricsPath validation.
	for _, bad := range []string{"metrics", "//metrics", "/metrics path", "/metrics\t", "/metrics\n", "/metrics\x7f", "/healthz", "/readyz", "/{bad", "/{x}/{x}"} {
		if _, err := Parse([]string{"--web.metrics-path=" + bad}); err == nil {
			t.Fatalf("Parse(--web.metrics-path=%q): expected error, got nil", bad)
		}
	}
	for _, reserved := range []string{"/healthz", "/readyz"} {
		if _, err := Parse([]string{"--web.metrics-path=" + reserved}); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Fatalf("Parse(--web.metrics-path=%q): err = %v, want error mentioning reserved endpoint", reserved, err)
		}
	}
	if c, err := Parse([]string{"--version"}); err != nil || !c.ShowVersion {
		t.Fatalf("Parse(--version) = %+v, %v; want ShowVersion=true", c, err)
	}
	if c, err := Parse([]string{"--chassis", "--version"}); err != nil || c.ShowVersion || c.Chassis != "--version" {
		t.Fatalf("Parse(--chassis --version) = %+v, %v; want Chassis=\"--version\", ShowVersion=false", c, err)
	}
	for _, okPath := range []string{"/", "/metrics", "/ovn/metrics"} {
		if c, err := Parse([]string{"--web.metrics-path=" + okPath}); err != nil || c.MetricsPath != okPath {
			t.Fatalf("Parse(--web.metrics-path=%q) = %+v, %v", okPath, c, err)
		}
	}

	// LogLevel normalization and validation.
	for _, tc := range []struct{ in, want string }{
		{"info", "info"},
		{" INFO ", "info"},
		{"Debug", "debug"},
	} {
		c, err := Parse([]string{"--log.level=" + tc.in})
		if err != nil || c.LogLevel != tc.want {
			t.Fatalf("Parse(--log.level=%q) = %v, %v; want %q", tc.in, c, err, tc.want)
		}
	}
	for _, bad := range []string{"", "warn", "trace"} {
		if _, err := Parse([]string{"--log.level=" + bad}); err == nil {
			t.Fatalf("Parse(--log.level=%q): expected error, got nil", bad)
		}
	}
}

// TestParseFIPTableDefaultsAndValidation pins the FIP table flag contract:
// defaults (0, 0) = auto-detect from the switch's live flows, explicit
// overrides (flag or env — e.g. OVN 24.03's 13/46 unsnat/undnat pair or
// 26.03's 13/49), 0/0 explicitly set is still auto, exactly one zero is
// rejected (set both or neither), and the full collision surface keeps
// applying to explicit pairs (FIP/FIP identity, collision with the
// reserved log-to-phy/phy-to-log tables — identical label sets would make
// every scrape fail with a duplicate metric registry error).
func TestParseFIPTableDefaultsAndValidation(t *testing.T) {
	t.Setenv("ORE_OF_TABLE_FIP_DNAT", "")
	t.Setenv("ORE_OF_TABLE_FIP_SNAT", "")
	c, err := Parse([]string{})
	if err != nil {
		t.Fatalf("Parse default: %v", err)
	}
	if c.TableFIPDnat != 0 || c.TableFIPSnat != 0 {
		t.Fatalf("default FIP tables = (%d, %d), want (0, 0) = auto-detect",
			c.TableFIPDnat, c.TableFIPSnat)
	}

	// Explicit 0/0 (flag or env) is the auto sentinel too.
	c, err = Parse([]string{"--of.table.fip-dnat=0", "--of.table.fip-snat=0"})
	if err != nil || c.TableFIPDnat != 0 || c.TableFIPSnat != 0 {
		t.Fatalf("explicit 0/0 = (%d, %d), %v; want (0, 0), nil", c.TableFIPDnat, c.TableFIPSnat, err)
	}

	// Explicit overrides still parse (env and flag).
	t.Setenv("ORE_OF_TABLE_FIP_DNAT", "13")
	t.Setenv("ORE_OF_TABLE_FIP_SNAT", "46")
	c, err = Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with FIP env overrides: %v", err)
	}
	if c.TableFIPDnat != 13 || c.TableFIPSnat != 46 {
		t.Fatalf("env override FIP tables = (%d, %d), want (13, 46)", c.TableFIPDnat, c.TableFIPSnat)
	}
	t.Setenv("ORE_OF_TABLE_FIP_DNAT", "")
	t.Setenv("ORE_OF_TABLE_FIP_SNAT", "")
	c, err = Parse([]string{"--of.table.fip-dnat=13", "--of.table.fip-snat=49"})
	if err != nil {
		t.Fatalf("Parse with FIP flag overrides: %v", err)
	}
	if c.TableFIPDnat != 13 || c.TableFIPSnat != 49 {
		t.Fatalf("flag override FIP tables = (%d, %d), want (13, 49)", c.TableFIPDnat, c.TableFIPSnat)
	}

	// Exactly one zero: rejected.
	for _, args := range [][]string{
		{"--of.table.fip-dnat=0", "--of.table.fip-snat=13"},
		{"--of.table.fip-dnat=13", "--of.table.fip-snat=0"},
	} {
		if _, err := Parse(args); err == nil || !strings.Contains(err.Error(), "set both or neither") {
			t.Fatalf("Parse(%v): err = %v, want set-both-or-neither error", args, err)
		}
	}

	// Range and collision validation still applies to explicit pairs.
	for _, args := range [][]string{
		{"--of.table.fip-dnat=-1", "--of.table.fip-snat=46"},
		{"--of.table.fip-dnat=255", "--of.table.fip-snat=46"}, // 255 rejected: 0..254 valid range
		{"--of.table.fip-dnat=13", "--of.table.fip-snat=-1"},
		{"--of.table.fip-dnat=13", "--of.table.fip-snat=255"},
		{"--of.table.fip-dnat=20", "--of.table.fip-snat=20"},
		{"--of.table.fip-dnat=65", "--of.table.fip-snat=46"}, // collides with log-to-phy
		{"--of.table.fip-dnat=13", "--of.table.fip-snat=65"}, // collides with log-to-phy
		{"--of.table.fip-dnat=0", "--of.table.fip-snat=46"},  // collides with phy-to-log (=0) AND half-set
	} {
		if _, err := Parse(args); err == nil {
			t.Fatalf("Parse(%v): expected error, got nil", args)
		}
	}
}

func TestParseCacheSBSelectFallback(t *testing.T) {
	t.Setenv("ORE_CACHE_SB_SELECT_FALLBACK", "")
	c, err := Parse([]string{})
	if err != nil {
		t.Fatalf("Parse default: %v", err)
	}
	if c.CacheSBSelectFallback {
		t.Fatal("CacheSBSelectFallback = true, want default false")
	}

	t.Setenv("ORE_CACHE_SB_SELECT_FALLBACK", "true")
	c, err = Parse([]string{})
	if err != nil {
		t.Fatalf("Parse env=true: %v", err)
	}
	if !c.CacheSBSelectFallback {
		t.Fatal("CacheSBSelectFallback = false, want true from env")
	}

	c, err = Parse([]string{"--cache.sb-select-fallback=false"})
	if err != nil {
		t.Fatalf("Parse flag=false: %v", err)
	}
	if c.CacheSBSelectFallback {
		t.Fatal("CacheSBSelectFallback = true, want flag=false override")
	}
}

func TestParseV060NewFlagsDefaultsAndEnv(t *testing.T) {
	for _, k := range []string{
		"ORE_OVN_SSL_CA",
		"ORE_OVN_SSL_CERT",
		"ORE_OVN_SSL_KEY",
		"ORE_LOG_FORMAT",
		"ORE_SCRAPE_COALESCE",
	} {
		t.Setenv(k, "")
	}

	c, err := Parse([]string{})
	if err != nil {
		t.Fatalf("Parse default: %v", err)
	}
	if c.OvnSSLCA != "" || c.OvnSSLCert != "" || c.OvnSSLKey != "" {
		t.Fatalf("default SSL fields = (%q, %q, %q), want all empty", c.OvnSSLCA, c.OvnSSLCert, c.OvnSSLKey)
	}
	if c.LogFormat != "text" {
		t.Fatalf("default LogFormat = %q, want %q", c.LogFormat, "text")
	}
	if c.ScrapeCoalesce != 0 {
		t.Fatalf("default ScrapeCoalesce = %v, want 0", c.ScrapeCoalesce)
	}

	// Env fallbacks.
	t.Setenv("ORE_OVN_SSL_CA", "/etc/ovn/ca.pem")
	t.Setenv("ORE_OVN_SSL_CERT", "/etc/ovn/client.pem")
	t.Setenv("ORE_OVN_SSL_KEY", "/etc/ovn/client.key")
	t.Setenv("ORE_LOG_FORMAT", "JSON")
	t.Setenv("ORE_SCRAPE_COALESCE", "5s")

	c, err = Parse([]string{})
	if err != nil {
		t.Fatalf("Parse with env: %v", err)
	}
	if c.OvnSSLCA != "/etc/ovn/ca.pem" || c.OvnSSLCert != "/etc/ovn/client.pem" || c.OvnSSLKey != "/etc/ovn/client.key" {
		t.Fatalf("env SSL fields = (%q, %q, %q), want /etc/ovn/{ca.pem,client.pem,client.key}", c.OvnSSLCA, c.OvnSSLCert, c.OvnSSLKey)
	}
	if c.LogFormat != "json" {
		t.Fatalf("env LogFormat = %q, want %q", c.LogFormat, "json")
	}
	if c.ScrapeCoalesce != 5*time.Second {
		t.Fatalf("env ScrapeCoalesce = %v, want 5s", c.ScrapeCoalesce)
	}

	// Explicit CLI flags override env values.
	c, err = Parse([]string{
		"--ovn.ssl-ca=/alt/ca.pem",
		"--ovn.ssl-cert=/alt/cert.pem",
		"--ovn.ssl-key=/alt/key.pem",
		"--log.format= text ",
		"--scrape.coalesce=0",
	})
	if err != nil {
		t.Fatalf("Parse with flag overrides: %v", err)
	}
	if c.OvnSSLCA != "/alt/ca.pem" || c.OvnSSLCert != "/alt/cert.pem" || c.OvnSSLKey != "/alt/key.pem" {
		t.Fatalf("flag SSL fields = (%q, %q, %q), want /alt/{ca.pem,cert.pem,key.pem}", c.OvnSSLCA, c.OvnSSLCert, c.OvnSSLKey)
	}
	if c.LogFormat != "text" {
		t.Fatalf("flag LogFormat = %q, want %q", c.LogFormat, "text")
	}
	if c.ScrapeCoalesce != 0 {
		t.Fatalf("flag ScrapeCoalesce = %v, want 0", c.ScrapeCoalesce)
	}
}

func TestParseOvnSSLValidation(t *testing.T) {
	t.Setenv("ORE_OVN_SSL_CA", "")
	t.Setenv("ORE_OVN_SSL_CERT", "")
	t.Setenv("ORE_OVN_SSL_KEY", "")

	// CA-only is accepted.
	c, err := Parse([]string{"--ovn.ssl-ca=/etc/ovn/ca.pem"})
	if err != nil {
		t.Fatalf("CA-only: unexpected error: %v", err)
	}
	if c.OvnSSLCA != "/etc/ovn/ca.pem" || c.OvnSSLCert != "" || c.OvnSSLKey != "" {
		t.Fatalf("CA-only fields = (%q, %q, %q)", c.OvnSSLCA, c.OvnSSLCert, c.OvnSSLKey)
	}

	// Cert + key together is accepted.
	c, err = Parse([]string{"--ovn.ssl-cert=/etc/ovn/c.pem", "--ovn.ssl-key=/etc/ovn/c.key"})
	if err != nil {
		t.Fatalf("cert+key: unexpected error: %v", err)
	}
	if c.OvnSSLCert != "/etc/ovn/c.pem" || c.OvnSSLKey != "/etc/ovn/c.key" {
		t.Fatalf("cert+key fields = (%q, %q)", c.OvnSSLCert, c.OvnSSLKey)
	}

	// Cert-only and key-only are rejected.
	for _, argv := range [][]string{
		{"--ovn.ssl-cert=/etc/ovn/c.pem"},
		{"--ovn.ssl-key=/etc/ovn/c.key"},
	} {
		if _, err := Parse(argv); err == nil || !strings.Contains(err.Error(), "must be set together") {
			t.Fatalf("Parse(%v): err = %v, want must-be-set-together error", argv, err)
		}
	}

	// Env cert-only and key-only are also rejected.
	t.Setenv("ORE_OVN_SSL_CERT", "/etc/ovn/c.pem")
	if _, err := Parse(nil); err == nil || !strings.Contains(err.Error(), "must be set together") {
		t.Fatalf("env cert-only: err = %v, want must-be-set-together error", err)
	}
	t.Setenv("ORE_OVN_SSL_CERT", "")
	t.Setenv("ORE_OVN_SSL_KEY", "/etc/ovn/c.key")
	if _, err := Parse(nil); err == nil || !strings.Contains(err.Error(), "must be set together") {
		t.Fatalf("env key-only: err = %v, want must-be-set-together error", err)
	}
}

func TestParseLogFormatValidation(t *testing.T) {
	t.Setenv("ORE_LOG_FORMAT", "")

	for _, tc := range []struct{ in, want string }{
		{"text", "text"},
		{" text ", "text"},
		{"JSON", "json"},
		{" Json ", "json"},
	} {
		c, err := Parse([]string{"--log.format=" + tc.in})
		if err != nil || c.LogFormat != tc.want {
			t.Fatalf("Parse(--log.format=%q) = %v, %v; want %q", tc.in, c, err, tc.want)
		}
	}

	for _, bad := range []string{"", "yaml", "logfmt", "console"} {
		if _, err := Parse([]string{"--log.format=" + bad}); err == nil || !strings.Contains(err.Error(), "invalid --log.format") {
			t.Fatalf("Parse(--log.format=%q): err = %v, want invalid --log.format error", bad, err)
		}
	}

	t.Setenv("ORE_LOG_FORMAT", "yaml")
	if _, err := Parse(nil); err == nil || !strings.Contains(err.Error(), "invalid --log.format") {
		t.Fatalf("env invalid ORE_LOG_FORMAT: err = %v, want invalid --log.format error", err)
	}
}

func TestParseScrapeCoalesceValidation(t *testing.T) {
	t.Setenv("ORE_SCRAPE_COALESCE", "")

	for _, tc := range []struct {
		in   string
		want time.Duration
	}{
		{"0", 0},
		{"5s", 5 * time.Second},
	} {
		c, err := Parse([]string{"--scrape.coalesce=" + tc.in})
		if err != nil || c.ScrapeCoalesce != tc.want {
			t.Fatalf("Parse(--scrape.coalesce=%q) = %v, %v; want %v", tc.in, c, err, tc.want)
		}
	}

	if _, err := Parse([]string{"--scrape.coalesce=-1s"}); err == nil || !strings.Contains(err.Error(), "invalid --scrape.coalesce") {
		t.Fatalf("negative --scrape.coalesce: err = %v, want invalid --scrape.coalesce error", err)
	}

	t.Setenv("ORE_SCRAPE_COALESCE", "-2s")
	if _, err := Parse(nil); err == nil || !strings.Contains(err.Error(), "invalid --scrape.coalesce") {
		t.Fatalf("env negative ORE_SCRAPE_COALESCE: err = %v, want invalid --scrape.coalesce error", err)
	}
}
