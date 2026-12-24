// SPDX-License-Identifier: Apache-2.0

package collector

import (
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/janotherson/ovn-port-metrics-exporter/internal/config"
)

var (
	promMetricRe         = regexp.MustCompile(`\bovn_[a-z0-9_]+\b`)
	descFQNameRe         = regexp.MustCompile(`fqName:\s*"([^"]+)"`)
	descVarLabelRe       = regexp.MustCompile(`variableLabels:\s*\{([^}]*)\}`)
	promMetricSelectorRe = regexp.MustCompile(`\b(ovn_[a-z0-9_]+)\s*\{`)
	promLabelMatcherRe   = regexp.MustCompile(`^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(=~|!~|=|!=)`)
	promClauseRe         = regexp.MustCompile(`\b(by|without|on|ignoring|group_left|group_right)\s*\(([^)]*)\)`)
	promLabelReplaceRe   = regexp.MustCompile(`\blabel_replace\s*\(`)
	promLabelJoinRe      = regexp.MustCompile(`\blabel_join\s*\(`)
	promIdentRe          = regexp.MustCompile(`\b[a-zA-Z_][a-zA-Z0-9_]*\b`)
)

var externalAllowedLabels = map[string]bool{
	"environment": true,
	"bundle":      true,
	"job":         true,
	"instance":    true,
	"__name__":    true,
}

func describeExporter(t *testing.T, cfg *config.Config) map[string][]string {
	t.Helper()
	e := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer e.Close()

	ch := make(chan *prometheus.Desc, 128)
	go func() {
		e.Describe(ch)
		close(ch)
	}()

	out := map[string][]string{}
	for d := range ch {
		s := d.String()
		nm := descFQNameRe.FindStringSubmatch(s)
		if len(nm) != 2 {
			t.Fatalf("could not parse fqName from Desc.String(): %s", s)
		}
		var labels []string
		if lm := descVarLabelRe.FindStringSubmatch(s); len(lm) == 2 && strings.TrimSpace(lm[1]) != "" {
			for _, part := range strings.Split(lm[1], ",") {
				if lbl := strings.TrimSpace(part); lbl != "" {
					labels = append(labels, lbl)
				}
			}
		}
		out[nm[1]] = labels
	}
	return out
}

type queryRef struct {
	source string
	expr   string
}

func collectDashboardQueries(t *testing.T, path string) []queryRef {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read dashboard %s: %v", path, err)
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal dashboard %s: %v", path, err)
	}
	var out []queryRef
	base := filepath.Base(path)
	var walk func(v any, loc string)
	walk = func(v any, loc string) {
		switch x := v.(type) {
		case map[string]any:
			if title, ok := x["title"].(string); ok && title != "" {
				loc = base + " panel " + title
			}
			for k, val := range x {
				if k == "expr" || k == "query" {
					if s, ok := val.(string); ok {
						out = append(out, queryRef{source: loc, expr: s})
					} else {
						walk(val, loc)
					}
					continue
				}
				walk(val, loc)
			}
		case []any:
			for _, item := range x {
				walk(item, loc)
			}
		}
	}
	walk(doc, base)
	return out
}

// extractSelectorBody returns the substring inside `{...}` starting at
// openIdx (pointing at '{'), handling quoted strings and escaped quotes so
// commas/braces inside regex/string values do not confuse the parser.
func extractSelectorBody(expr string, openIdx int) (string, bool) {
	var inQuote rune
	escaped := false
	for i := openIdx + 1; i < len(expr); i++ {
		c := rune(expr[i])
		if inQuote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			inQuote = c
		case '}':
			return expr[openIdx+1 : i], true
		}
	}
	return "", false
}

// splitSelectorMatchers splits a PromQL `{...}` body on top-level commas
// outside quoted strings (respecting backslash escapes).
func splitSelectorMatchers(body string) []string {
	var parts []string
	var inQuote rune
	escaped := false
	start := 0
	for i := 0; i < len(body); i++ {
		c := rune(body[i])
		if inQuote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			inQuote = c
		case ',':
			if seg := strings.TrimSpace(body[start:i]); seg != "" {
				parts = append(parts, seg)
			}
			start = i + 1
		}
	}
	if seg := strings.TrimSpace(body[start:]); seg != "" {
		parts = append(parts, seg)
	}
	return parts
}

// extractLabelFnDstLabels returns destination label names introduced by
// label_replace(expr, "dst", ...) or label_join(expr, "dst", ...).
func extractLabelFnDstLabels(expr string, re *regexp.Regexp) []string {
	var out []string
	locs := re.FindAllStringIndex(expr, -1)
	for _, loc := range locs {
		// Scan from opening '(' to find the first top-level comma, then extract
		// the quoted destination label argument.
		depth := 1
		var inQuote rune
		escaped := false
		argStart := -1
		for i := loc[1]; i < len(expr); i++ {
			c := rune(expr[i])
			if inQuote != 0 {
				if escaped {
					escaped = false
					continue
				}
				if c == '\\' {
					escaped = true
					continue
				}
				if c == inQuote {
					inQuote = 0
				}
				continue
			}
			switch c {
			case '"', '\'', '`':
				inQuote = c
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					i = len(expr)
				}
			case ',':
				if depth == 1 {
					argStart = i + 1
					i = len(expr)
				}
			}
		}
		if argStart < 0 {
			continue
		}
		rest := strings.TrimSpace(expr[argStart:])
		if len(rest) < 2 || (rest[0] != '"' && rest[0] != '\'') {
			continue
		}
		q := rest[0]
		end := strings.IndexByte(rest[1:], q)
		if end > 0 {
			out = append(out, rest[1:1+end])
		}
	}
	return out
}

// stripQuotedStrings replaces quoted string literals with empty quotes so
// grouping/clause regexes do not match inside string literals.
func stripQuotedStrings(expr string) string {
	var b strings.Builder
	b.Grow(len(expr))
	var inQuote rune
	escaped := false
	for i := 0; i < len(expr); i++ {
		c := rune(expr[i])
		if inQuote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == inQuote {
				inQuote = 0
				b.WriteRune(c)
			}
			continue
		}
		if c == '"' || c == '\'' || c == '`' {
			inQuote = c
		}
		b.WriteRune(c)
	}
	return b.String()
}

func checkQueryLabelParity(t *testing.T, q queryRef, descs map[string][]string) {
	t.Helper()
	metrics := promMetricRe.FindAllString(q.expr, -1)
	if len(metrics) == 0 {
		return
	}

	// 1. Metric existence and union of allowed labels for grouping/join checks.
	union := map[string]bool{}
	for k := range externalAllowedLabels {
		union[k] = true
	}
	for _, m := range metrics {
		lbls, ok := descs[m]
		if !ok {
			t.Errorf("%s references metric %q not exposed by Exporter.Describe()", q.source, m)
			continue
		}
		for _, l := range lbls {
			union[l] = true
		}
	}
	for _, dst := range extractLabelFnDstLabels(q.expr, promLabelReplaceRe) {
		union[dst] = true
	}
	for _, dst := range extractLabelFnDstLabels(q.expr, promLabelJoinRe) {
		union[dst] = true
	}

	// 2. Selector label-name parity: ovn_<metric>{...}.
	for _, mIdx := range promMetricSelectorRe.FindAllStringSubmatchIndex(q.expr, -1) {
		metric := q.expr[mIdx[2]:mIdx[3]]
		openBrace := mIdx[1] - 1
		body, ok := extractSelectorBody(q.expr, openBrace)
		if !ok {
			t.Errorf("%s has unclosed selector brace for metric %q: %s", q.source, metric, q.expr)
			continue
		}
		lbls, exists := descs[metric]
		if !exists {
			continue // already reported above
		}
		allowed := make(map[string]bool, len(lbls)+len(externalAllowedLabels))
		for k := range externalAllowedLabels {
			allowed[k] = true
		}
		for _, l := range lbls {
			allowed[l] = true
		}
		for _, part := range splitSelectorMatchers(body) {
			lm := promLabelMatcherRe.FindStringSubmatch(part)
			if len(lm) < 2 {
				continue
			}
			lbl := lm[1]
			if !allowed[lbl] {
				t.Errorf("%s selector %s{...} uses unknown label %q (allowed: %v)", q.source, metric, lbl, lbls)
			}
		}
	}

	// 3. Grouping/join clause label parity: by/without/on/ignoring/group_left/group_right.
	unquoted := stripQuotedStrings(q.expr)
	for _, cm := range promClauseRe.FindAllStringSubmatch(unquoted, -1) {
		clause := cm[1]
		args := strings.TrimSpace(cm[2])
		if args == "" {
			continue
		}
		for _, lbl := range promIdentRe.FindAllString(args, -1) {
			if !union[lbl] {
				t.Errorf("%s %s (%s) uses label %q not present on referenced metrics %v", q.source, clause, args, lbl, metrics)
			}
		}
	}
}

func checkBalancedPromQL(expr string) string {
	var inQuote rune
	escaped := false
	var stack []rune
	for i := 0; i < len(expr); i++ {
		c := rune(expr[i])
		if inQuote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' && inQuote != '`' {
				escaped = true
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			inQuote = c
		case '(', '[', '{':
			stack = append(stack, c)
		case ')', ']', '}':
			if len(stack) == 0 {
				return "unmatched closing " + string(c)
			}
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if (top == '(' && c != ')') || (top == '[' && c != ']') || (top == '{' && c != '}') {
				return "mismatched " + string(top) + " and " + string(c)
			}
		}
	}
	if inQuote != 0 {
		return "unclosed quote " + string(inQuote)
	}
	if len(stack) > 0 {
		return "unclosed " + string(stack[len(stack)-1])
	}
	return ""
}

type parsedRule struct {
	group  string
	record string
	expr   string
}

// validateRecordingRulesYAML enforces strict structural validation without any
// third-party YAML dependency.
func validateRecordingRulesYAML(t *testing.T, path string) []parsedRule {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read recording rules %s: %v", path, err)
	}
	lines := strings.Split(string(raw), "\n")
	if strings.Contains(string(raw), "\t") {
		t.Fatalf("%s must not contain tab characters", path)
	}

	var (
		sawGroups     bool
		groupIndent   = -1
		ruleIndent    = -1
		currentGroup  string
		groupHasRules bool
		currentRule   *parsedRule
		groupCount    int
		seenRecords   = map[string]bool{}
		rules         []parsedRule
	)

	flushRule := func() {
		if currentRule == nil {
			return
		}
		if strings.TrimSpace(currentRule.record) == "" {
			t.Errorf("%s group %q has rule with empty record name", path, currentRule.group)
		} else if seenRecords[currentRule.record] {
			t.Errorf("%s has duplicate record name %q", path, currentRule.record)
		} else {
			seenRecords[currentRule.record] = true
		}
		expr := strings.TrimSpace(currentRule.expr)
		if expr == "" {
			t.Errorf("%s rule %q has empty expr", path, currentRule.record)
		} else if msg := checkBalancedPromQL(expr); msg != "" {
			t.Errorf("%s rule %q has invalid PromQL expr (%s): %s", path, currentRule.record, msg, expr)
		}
		rules = append(rules, *currentRule)
		currentRule = nil
	}
	flushGroup := func() {
		flushRule()
		if currentGroup != "" {
			if !groupHasRules {
				t.Errorf("%s group %q has no rules", path, currentGroup)
			}
			currentGroup = ""
			groupHasRules = false
		}
	}

	for idx, line := range lines {
		lineNo := idx + 1
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if indent%2 != 0 {
			t.Errorf("%s:%d odd indentation (%d spaces)", path, lineNo, indent)
		}
		if !sawGroups {
			if indent == 0 && trimmed == "groups:" {
				sawGroups = true
				continue
			}
			t.Errorf("%s:%d expected top-level 'groups:', got %q", path, lineNo, trimmed)
			continue
		}
		if strings.HasPrefix(trimmed, "- name:") && (groupIndent < 0 || indent == groupIndent) {
			flushGroup()
			groupIndent = indent
			ruleIndent = -1
			groupCount++
			currentGroup = strings.TrimSpace(strings.TrimPrefix(trimmed, "- name:"))
			if currentGroup == "" {
				t.Errorf("%s:%d group has empty name", path, lineNo)
			}
			continue
		}
		if currentGroup == "" {
			t.Errorf("%s:%d unexpected content outside group: %q", path, lineNo, trimmed)
			continue
		}
		if trimmed == "rules:" && indent > groupIndent {
			groupHasRules = true
			continue
		}
		if strings.HasPrefix(trimmed, "- record:") && indent > groupIndent {
			if !groupHasRules {
				t.Errorf("%s:%d rule appeared before 'rules:' in group %q", path, lineNo, currentGroup)
			}
			flushRule()
			ruleIndent = indent
			rec := strings.TrimSpace(strings.TrimPrefix(trimmed, "- record:"))
			currentRule = &parsedRule{group: currentGroup, record: rec}
			continue
		}
		if currentRule != nil && indent > ruleIndent {
			if strings.HasPrefix(trimmed, "expr:") {
				val := stripInlineYAMLComment(strings.TrimSpace(strings.TrimPrefix(trimmed, "expr:")))
				if isYAMLBlockScalar(val) {
					// Collect indented continuation lines below.
					for j := idx + 1; j < len(lines); j++ {
						next := lines[j]
						nt := strings.TrimSpace(next)
						if nt == "" {
							continue
						}
						ni := len(next) - len(strings.TrimLeft(next, " "))
						if ni <= indent {
							break
						}
						if currentRule.expr != "" {
							currentRule.expr += " "
						}
						currentRule.expr += nt
					}
				} else {
					currentRule.expr = val
				}
				continue
			}
		}
	}
	flushGroup()
	if !sawGroups || groupCount == 0 {
		t.Fatalf("%s must define at least one group under top-level 'groups:'", path)
	}
	if len(rules) == 0 {
		t.Fatalf("%s must define at least one recording rule", path)
	}
	return rules
}

func stripInlineYAMLComment(s string) string {
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble && c == '\\' {
			escaped = true
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if c == '#' && !inSingle && !inDouble {
			if i == 0 || s[i-1] == ' ' || s[i-1] == '\t' {
				return strings.TrimSpace(s[:i])
			}
		}
	}
	return s
}

func isYAMLBlockScalar(val string) bool {
	switch val {
	case "|", "|-", "|+", ">", ">-", ">+":
		return true
	}
	return false
}

func TestDashboardAndRulesMetricParity(t *testing.T) {
	allEnabled := func(cms string) *config.Config {
		return &config.Config{
			CMS:                  cms,
			RouterPortsEnabled:   true,
			VMPortsEnabled:       true,
			FIPEnabled:           true,
			TrafficChassisRollup: true,
			OfPortStatsEnabled:   true,
			OfAggregateEnabled:   true,
			OfTableStatsEnabled:  true,
			InternalPortsEnabled: true,
		}
	}

	osDescs := describeExporter(t, allEnabled("openstack"))

	dashboards, err := filepath.Glob(filepath.Join("..", "..", "dashboards", "*.json"))
	if err != nil {
		t.Fatalf("glob dashboards: %v", err)
	}
	if len(dashboards) == 0 {
		t.Fatal("expected at least one dashboard JSON under ../../dashboards/")
	}
	for _, path := range dashboards {
		for _, q := range collectDashboardQueries(t, path) {
			checkQueryLabelParity(t, q, osDescs)
		}
	}

	rulesPath := filepath.Join("..", "..", "recording-rules", "ovn-port-metrics.rules.yaml")
	rules := validateRecordingRulesYAML(t, rulesPath)
	for _, r := range rules {
		checkQueryLabelParity(t, queryRef{
			source: filepath.Base(rulesPath) + " rule " + r.record,
			expr:   r.expr,
		}, osDescs)
	}

	// Verify CMS="none" descriptor set omits all OpenStack-only labels while
	// keeping base labels (including base "fip" IP on ovn_fip_*).
	noneDescs := describeExporter(t, allEnabled("none"))
	wantNoneLabels := map[string][]string{
		"ovn_router_port_info":          {"chassis", "router", "port", "network", "addresses"},
		"ovn_vm_port_info":              {"chassis", "port", "network", "addresses"},
		"ovn_fip_info":                  {"chassis", "router", "fip", "logical_ip", "port"},
		"ovn_fip_traffic_packets_total": {"chassis", "router", "fip", "direction"},
		"ovn_fip_traffic_bytes_total":   {"chassis", "router", "fip", "direction"},
	}
	wantOSLabels := map[string][]string{
		"ovn_router_port_info":          {"chassis", "router", "port", "network", "addresses", "ext_gw"},
		"ovn_vm_port_info":              {"chassis", "port", "network", "addresses", "project_id", "device_id", "fip"},
		"ovn_fip_info":                  {"chassis", "router", "fip", "logical_ip", "port", "project_id", "port_name", "entry_kind", "device_id"},
		"ovn_fip_traffic_packets_total": {"chassis", "router", "fip", "direction", "project_id"},
		"ovn_fip_traffic_bytes_total":   {"chassis", "router", "fip", "direction", "project_id"},
	}
	for metric, want := range wantNoneLabels {
		if got := noneDescs[metric]; !slices.Equal(got, want) {
			t.Errorf("cms=none %s labels = %v, want %v", metric, got, want)
		}
	}
	for metric, want := range wantOSLabels {
		if got := osDescs[metric]; !slices.Equal(got, want) {
			t.Errorf("cms=openstack %s labels = %v, want %v", metric, got, want)
		}
	}
}
