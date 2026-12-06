package api

import (
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

// metrics is a tiny Prometheus text-format registry (no dependency).
type metrics struct {
	mu        sync.Mutex
	requests  map[string]uint64 // route|code
	durSum    map[string]float64
	durCount  map[string]uint64
	durBucket map[string][]uint64
	authFail  uint64
	denials   uint64
	auditFail uint64
	started   time.Time
}

var buckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5}

func newMetrics() *metrics {
	return &metrics{
		requests: map[string]uint64{}, durSum: map[string]float64{}, durCount: map[string]uint64{},
		durBucket: map[string][]uint64{}, started: time.Now(),
	}
}

func (m *metrics) observe(route string, code int, d time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.requests[fmt.Sprintf("%s|%d", route, code)]++
	sec := d.Seconds()
	m.durSum[route] += sec
	m.durCount[route]++
	b := m.durBucket[route]
	if b == nil {
		b = make([]uint64, len(buckets))
		m.durBucket[route] = b
	}
	for i, le := range buckets {
		if sec <= le {
			b[i]++
		}
	}
}

func (m *metrics) authFailure()  { m.mu.Lock(); m.authFail++; m.mu.Unlock() }
func (m *metrics) policyDenial() { m.mu.Lock(); m.denials++; m.mu.Unlock() }
func (m *metrics) auditFailure() { m.mu.Lock(); m.auditFail++; m.mu.Unlock() }

func esc(s string) string { return strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) }

func (m *metrics) render(sealed bool, tokens int, version string) []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	var sb strings.Builder
	g := func(name, help string, v float64) {
		fmt.Fprintf(&sb, "# HELP %s %s\n# TYPE %s gauge\n%s %v\n", name, help, name, name, v)
	}
	c := func(name, help string, v uint64) {
		fmt.Fprintf(&sb, "# HELP %s %s\n# TYPE %s counter\n%s %d\n", name, help, name, name, v)
	}
	s := 0.0
	if sealed {
		s = 1
	}
	g("openvault_sealed", "1 if the vault is sealed.", s)
	fmt.Fprintf(&sb, "# HELP openvault_build_info Build information.\n# TYPE openvault_build_info gauge\nopenvault_build_info{version=\"%s\"} 1\n", esc(version))
	g("openvault_uptime_seconds", "Seconds since the server started.", math.Round(time.Since(m.started).Seconds()))
	if tokens >= 0 {
		g("openvault_tokens", "Number of stored tokens.", float64(tokens))
	}
	c("openvault_auth_failures_total", "Failed authentication attempts.", m.authFail)
	c("openvault_policy_denials_total", "Requests denied by policy.", m.denials)
	c("openvault_audit_failures_total", "Audit records no sink accepted (requests rejected).", m.auditFail)

	sb.WriteString("# HELP openvault_http_requests_total HTTP requests by route and status.\n# TYPE openvault_http_requests_total counter\n")
	keys := make([]string, 0, len(m.requests))
	for k := range m.requests {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		i := strings.LastIndexByte(k, '|')
		fmt.Fprintf(&sb, "openvault_http_requests_total{route=\"%s\",code=\"%s\"} %d\n", esc(k[:i]), k[i+1:], m.requests[k])
	}
	sb.WriteString("# HELP openvault_http_request_duration_seconds Request latency.\n# TYPE openvault_http_request_duration_seconds histogram\n")
	routes := make([]string, 0, len(m.durCount))
	for r := range m.durCount {
		routes = append(routes, r)
	}
	sort.Strings(routes)
	for _, r := range routes {
		for i, le := range buckets {
			fmt.Fprintf(&sb, "openvault_http_request_duration_seconds_bucket{route=\"%s\",le=\"%v\"} %d\n", esc(r), le, m.durBucket[r][i])
		}
		fmt.Fprintf(&sb, "openvault_http_request_duration_seconds_bucket{route=\"%s\",le=\"+Inf\"} %d\n", esc(r), m.durCount[r])
		fmt.Fprintf(&sb, "openvault_http_request_duration_seconds_sum{route=\"%s\"} %f\n", esc(r), m.durSum[r])
		fmt.Fprintf(&sb, "openvault_http_request_duration_seconds_count{route=\"%s\"} %d\n", esc(r), m.durCount[r])
	}
	return []byte(sb.String())
}
