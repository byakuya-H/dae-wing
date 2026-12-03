/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2023, daeuniverse Organization <team@v2raya.org>
 */

package subscription

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/daeuniverse/dae-wing/dae"
	"go.yaml.in/yaml/v3"
)

// Phase 0 of "import the whole Clash profile": build a read-only preview of
// what a Clash/Mihomo config contains and what dae could take from it. Nothing
// is written here; the dashboard can show the summary next to the imported
// nodes and ask the user before any draft record is created.
//
// Scope note: proxy-groups become group drafts (Phase 2), rules become a
// RoutingA draft with a coverage report (Phase 4), and the DNS block becomes a
// `dns { ... }` draft whose decisions (A1: fallback only when nameserver is
// empty; B: proxy-server-nameserver becomes a dae internal "node" selector;
// C: rule-set policies are skipped) are already agreed.

const (
	// dae indexes DNS upstreams with a uint8, so stay well below 255 even
	// though a config with 200 nameservers is already pathological.
	maxClashDNSUpstreams = 200
	maxClashPreviewRules = 1_000_000
)

// ClashProfileSummary is the read-only preview returned to the dashboard.
type ClashProfileSummary struct {
	// Proxies / Groups / Rules count entries by (upper-cased) type so the UI can
	// say "46 nodes (34 ss, 12 vmess), 11 groups (select), 9816 rules".
	Proxies map[string]int `json:"proxies"`
	Groups  map[string]int `json:"groups"`
	Rules   map[string]int `json:"rules"`

	// GroupDrafts is the Phase-2 preview: what each Clash proxy-group would become
	// in daed (policy mapping + which nodes it would bind to). Nothing is created.
	GroupDrafts []*ClashGroupDraft `json:"groupDrafts,omitempty"`

	// DNS is non-nil only when the Clash config has a usable dns block.
	DNS *ClashDNSDraft `json:"dns,omitempty"`

	// Routing is the Phase-4 draft: Clash rules mapped onto RoutingA together
	// with a coverage report. Nothing is created.
	Routing *ClashRoutingDraft `json:"routing,omitempty"`

	// Skipped / Warnings are user-facing, one line per item or aggregate.
	Skipped  []string `json:"skipped,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// ClashGroupDraft is one Clash proxy-group mapped onto a daed group.
//
// The binding is expressed as a subscription name filter (regex over Node.Name)
// so the dashboard can create the group with the existing groupAddSubscriptions
// mutation, without having to know node IDs at preview time.
type ClashGroupDraft struct {
	// Name is the daed group name, already prefixed to avoid collisions.
	Name string `json:"name"`
	// Policy is the dae policy the Clash type maps to.
	Policy string `json:"policy"`
	// MemberCount and Members are the proxies of this subscription that the
	// group would contain (nested groups are flattened).
	MemberCount int      `json:"memberCount"`
	Members     []string `json:"members,omitempty"`
	// Regex is the subscription name filter; empty means "every node of the
	// subscription".
	Regex    string   `json:"regex"`
	Skipped  []string `json:"skipped,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// ClashDNSDraft is the generated `dns { ... }` body, ready to be passed to the
// existing createDns mutation. Body is empty when nothing could be mapped or
// when the generated text did not validate.
type ClashDNSDraft struct {
	Body      string   `json:"body"`
	Upstreams []string `json:"upstreams"`
	// PolicyRules counts generated qname() rules, InternalRules the dae
	// node/subnode selectors built from proxy-server-nameserver.
	PolicyRules   int      `json:"policyRules"`
	InternalRules int      `json:"internalRules"`
	Skipped       []string `json:"skipped,omitempty"`
	Warnings      []string `json:"warnings,omitempty"`

	// internalNodeUpstream is the upstream tag chosen for the dae `node`
	// selector. Unexported: it only feeds renderClashDNSBody.
	internalNodeUpstream string
}

// clashDNSPolicyRule is one generated qname() rule.
type clashDNSPolicyRule struct {
	expr     string
	upstream string
}

// clashStringList accepts both the scalar and the list form that Mihomo allows
// for nameserver-ish fields ("nameserver: 8.8.8.8" and "nameserver: [8.8.8.8]").
type clashStringList []string

func (l *clashStringList) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		if value.Tag == "!!null" {
			*l = nil
			return nil
		}
		*l = []string{value.Value}
		return nil
	case yaml.SequenceNode:
		out := make([]string, 0, len(value.Content))
		for _, item := range value.Content {
			if item.Kind == yaml.ScalarNode && item.Tag != "!!null" {
				out = append(out, item.Value)
			}
		}
		*l = out
		return nil
	}
	return fmt.Errorf("expected a string or a list of strings")
}

// clashDNSConfig is the subset of the Clash `dns` block we look at. Fields we
// cannot represent are decoded anyway so the preview can report them by name.
type clashDNSConfig struct {
	Enable                *bool                      `yaml:"enable"`
	IPv6                  *bool                      `yaml:"ipv6"`
	Listen                string                     `yaml:"listen"`
	EnhancedMode          string                     `yaml:"enhanced-mode"`
	FakeIPRange           string                     `yaml:"fake-ip-range"`
	FakeIPFilter          clashStringList            `yaml:"fake-ip-filter"`
	Nameserver            clashStringList            `yaml:"nameserver"`
	Fallback              clashStringList            `yaml:"fallback"`
	FallbackFilter        map[string]any             `yaml:"fallback-filter"`
	DefaultNameserver     clashStringList            `yaml:"default-nameserver"`
	DefaultNameservers    clashStringList            `yaml:"default-nameservers"`
	ProxyServerNameserver clashStringList            `yaml:"proxy-server-nameserver"`
	NameserverPolicy      map[string]clashStringList `yaml:"nameserver-policy"`
	Hosts                 map[string]any             `yaml:"hosts"`
	UseHosts              *bool                      `yaml:"use-hosts"`
	PreferH3              *bool                      `yaml:"prefer-h3"`
	RespectRules          *bool                      `yaml:"respect-rules"`
}

type clashProfileConfig struct {
	Proxies     []clashProxy    `yaml:"proxies"`
	ProxyGroups []clashProxy    `yaml:"proxy-groups"`
	Rules       []string        `yaml:"rules"`
	DNS         *clashDNSConfig `yaml:"dns"`
}

// ParseClashProfile builds the Phase-0 preview. It is intentionally tolerant:
// a config whose credentials are redacted (server/password null, as in the
// checked-in samples) still yields a useful structural summary, because nothing
// here tries to convert a proxy into a link.
func ParseClashProfile(b []byte) (*ClashProfileSummary, error) {
	if !clashProxiesMarker.Match(b) {
		return nil, ErrNotClashSubscription
	}
	var conf clashProfileConfig
	if err := yaml.Unmarshal(b, &conf); err != nil {
		return nil, fmt.Errorf("clash subscription is not valid YAML: %w", err)
	}

	summary := &ClashProfileSummary{
		Proxies: map[string]int{},
		Groups:  map[string]int{},
		Rules:   map[string]int{},
	}
	for _, p := range conf.Proxies {
		summary.Proxies[normalizeClashType(strings.ToLower(strings.TrimSpace(p.str("type"))))]++
	}
	for _, g := range conf.ProxyGroups {
		summary.Groups[strings.ToLower(strings.TrimSpace(g.str("type")))]++
	}
	if len(conf.Rules) > maxClashPreviewRules {
		return nil, fmt.Errorf("clash config has %d rules, refusing to preview more than %d", len(conf.Rules), maxClashPreviewRules)
	}
	for _, rule := range conf.Rules {
		kind, _, _ := strings.Cut(strings.TrimSpace(rule), ",")
		kind = strings.ToUpper(strings.TrimSpace(kind))
		if kind == "" {
			continue
		}
		summary.Rules[kind]++
	}

	if len(conf.ProxyGroups) > 0 {
		summary.GroupDrafts = buildClashGroupDrafts(conf.Proxies, conf.ProxyGroups)
	}
	if len(conf.Rules) > 0 {
		groupNames := make([]string, 0, len(conf.ProxyGroups))
		for _, group := range conf.ProxyGroups {
			groupNames = append(groupNames, group.str("name"))
		}
		summary.Routing = buildClashRoutingDraft(conf.Rules, groupNames)
	}

	if conf.DNS != nil {
		summary.DNS = buildClashDNSDraft(conf.DNS)
	}
	return summary, nil
}

// buildClashDNSDraft turns a Clash dns block into a dae `dns { ... }` body.
//
// Agreed mapping:
//   - A1: dns.nameserver is the upstream list; dns.fallback is only used when
//     nameserver is empty, and otherwise reported as skipped (dae has no
//     "polluted response -> fallback" mechanism).
//   - B: dns.proxy-server-nameserver becomes a dae internal `node` selector.
//   - C: nameserver-policy keys of the form rule-set:NAME are skipped.
func buildClashDNSDraft(cfg *clashDNSConfig) *ClashDNSDraft {
	draft := &ClashDNSDraft{}
	if cfg.Enable != nil && !*cfg.Enable {
		draft.Skipped = append(draft.Skipped, "dns.enable is false")
		return draft
	}

	// nameOf maps a normalized upstream URL to its generated tag (ns0, ns1, ...).
	nameOf := map[string]string{}
	var order []string
	addUpstream := func(raw string) (string, bool) {
		normalized, err := normalizeClashDNSServer(raw)
		if err != nil {
			draft.Skipped = append(draft.Skipped, fmt.Sprintf("nameserver %q: %v", strings.TrimSpace(raw), err))
			return "", false
		}
		if name, ok := nameOf[normalized]; ok {
			return name, true
		}
		if len(order) >= maxClashDNSUpstreams {
			draft.Warnings = append(draft.Warnings,
				fmt.Sprintf("only the first %d upstreams are imported (dae indexes DNS upstreams with a uint8)", maxClashDNSUpstreams))
			return "", false
		}
		name := fmt.Sprintf("ns%d", len(order))
		nameOf[normalized] = name
		order = append(order, normalized)
		draft.Upstreams = append(draft.Upstreams, normalized)
		return name, true
	}

	// A1: nameserver first, fallback only as a last resort.
	primary := cfg.Nameserver
	switch {
	case len(primary) == 0 && len(cfg.Fallback) > 0:
		primary = cfg.Fallback
		draft.Warnings = append(draft.Warnings,
			"dns.nameserver is empty; dns.fallback is used as the upstream list")
	case len(cfg.Fallback) > 0:
		draft.Skipped = append(draft.Skipped, fmt.Sprintf(
			"dns.fallback (%d entries): dae has no polluted-response fallback; only dns.nameserver is imported", len(cfg.Fallback)))
	}
	var primaryNames []string
	for _, raw := range primary {
		if name, ok := addUpstream(raw); ok {
			primaryNames = append(primaryNames, name)
		}
	}

	// Unsupported dns fields, reported by name so the dashboard can list them.
	if cfg.EnhancedMode != "" && !strings.EqualFold(cfg.EnhancedMode, "normal") {
		draft.Skipped = append(draft.Skipped, fmt.Sprintf(
			"dns.enhanced-mode=%s: dae has no fake-ip/redir-host mode", cfg.EnhancedMode))
	}
	if cfg.FakeIPRange != "" {
		draft.Skipped = append(draft.Skipped, "dns.fake-ip-range: dae has no fake-ip pool")
	}
	if len(cfg.FakeIPFilter) > 0 {
		draft.Skipped = append(draft.Skipped, fmt.Sprintf("dns.fake-ip-filter (%d entries)", len(cfg.FakeIPFilter)))
	}
	if len(cfg.FallbackFilter) > 0 {
		draft.Skipped = append(draft.Skipped, "dns.fallback-filter: dae cannot detect polluted answers")
	}
	if len(cfg.DefaultNameserver) > 0 {
		draft.Skipped = append(draft.Skipped, fmt.Sprintf(
			"dns.default-nameserver (%d entries): bootstrap resolver lives in the global config, not in the dns section", len(cfg.DefaultNameserver)))
	}
	if len(cfg.DefaultNameservers) > 0 {
		draft.Skipped = append(draft.Skipped, fmt.Sprintf("dns.default-nameservers (%d entries)", len(cfg.DefaultNameservers)))
	}
	if len(cfg.Hosts) > 0 {
		draft.Skipped = append(draft.Skipped, fmt.Sprintf("dns.hosts (%d entries): dae DNS has no hosts table", len(cfg.Hosts)))
	}
	if cfg.UseHosts != nil && *cfg.UseHosts {
		draft.Skipped = append(draft.Skipped, "dns.use-hosts")
	}
	if cfg.Listen != "" {
		draft.Skipped = append(draft.Skipped, "dns.listen: daed does not expose a DNS listener")
	}
	if cfg.PreferH3 != nil && *cfg.PreferH3 {
		draft.Warnings = append(draft.Warnings, "dns.prefer-h3: per-upstream h3 hints are not imported")
	}
	if cfg.RespectRules != nil && *cfg.RespectRules {
		draft.Warnings = append(draft.Warnings, "dns.respect-rules: dae always resolves through its own routing")
	}

	if len(order) == 0 {
		// Nothing usable: do not fabricate an empty dns {} draft.
		if len(primary) == 0 && len(cfg.ProxyServerNameserver) == 0 && len(cfg.NameserverPolicy) == 0 {
			draft.Skipped = append(draft.Skipped, "dns.nameserver is empty")
		}
		return draft
	}

	// B: proxy-server-nameserver -> internal `node` selector. dae allows a
	// single upstream per internal rule, so only the first entry is used.
	if len(cfg.ProxyServerNameserver) > 0 {
		if name, ok := addUpstream(cfg.ProxyServerNameserver[0]); ok {
			draft.InternalRules++
			draft.internalNodeUpstream = name
			if len(cfg.ProxyServerNameserver) > 1 {
				draft.Warnings = append(draft.Warnings, fmt.Sprintf(
					"dns.proxy-server-nameserver has %d entries; dae internal selectors accept one upstream, so only %q is used",
					len(cfg.ProxyServerNameserver), strings.TrimSpace(cfg.ProxyServerNameserver[0])))
			}
		}
	}

	// nameserver-policy -> qname() rules. Sort keys so the generated text is
	// deterministic across runs (map iteration order is random in Go).
	policyKeys := make([]string, 0, len(cfg.NameserverPolicy))
	for key := range cfg.NameserverPolicy {
		policyKeys = append(policyKeys, key)
	}
	sort.Strings(policyKeys)
	var policyRules []clashDNSPolicyRule
	for _, key := range policyKeys {
		exprs, skippedParts, warnings := clashPolicyOperands(key)
		draft.Skipped = append(draft.Skipped, skippedParts...)
		draft.Warnings = append(draft.Warnings, warnings...)
		if len(exprs) == 0 {
			continue
		}
		servers := cfg.NameserverPolicy[key]
		if len(servers) == 0 {
			draft.Skipped = append(draft.Skipped, fmt.Sprintf("nameserver-policy %q: no servers", key))
			continue
		}
		if len(servers) > 1 {
			draft.Warnings = append(draft.Warnings, fmt.Sprintf(
				"nameserver-policy %q has %d servers; dae allows one upstream per rule, so only %q is used",
				key, len(servers), strings.TrimSpace(servers[0])))
		}
		name, ok := addUpstream(servers[0])
		if !ok {
			continue
		}
		for _, expr := range exprs {
			policyRules = append(policyRules, clashDNSPolicyRule{expr: expr, upstream: name})
			draft.PolicyRules++
		}
	}

	ipv4Only := cfg.IPv6 != nil && !*cfg.IPv6
	if ipv4Only {
		draft.Warnings = append(draft.Warnings,
			"dns.ipv6=false is mapped to ipversion_prefer: 4 (dae cannot disable AAAA replies)")
	}
	body := renderClashDNSBody(order, ipv4Only, primaryNames[0], draft.internalNodeUpstream, policyRules)
	// Validate with the very same parser createDns uses; a preview must never
	// offer a draft that the daemon would reject.
	wrapped := "dns {\n" + body + "\n}"
	if _, err := dae.ParseConfig(nil, &wrapped, nil); err != nil {
		draft.Skipped = append(draft.Skipped, fmt.Sprintf("generated dns config failed validation: %v", err))
		return draft
	}
	draft.Body = body
	return draft
}

// renderClashDNSBody emits the dae DNS body (upstream + request routing) that
// the createDns mutation expects. Keys are sorted by the caller, so the output
// is deterministic.
func renderClashDNSBody(upstreams []string, ipv4Only bool, fallback, internalNode string, policyRules []clashDNSPolicyRule) string {
	// Top-level keys are emitted without indentation: the createDns mutation
	// stores "dns {" + body + "}", while dns { string } trims the raw section,
	// which would dedent only the first line and leave the rest misaligned.
	var b strings.Builder
	if ipv4Only {
		b.WriteString("ipversion_prefer: 4\n")
	}
	b.WriteString("upstream {\n")
	for i, upstream := range upstreams {
		fmt.Fprintf(&b, "  ns%d: '%s'\n", i, strings.ReplaceAll(upstream, "'", "\\'"))
	}
	b.WriteString("}\n")
	b.WriteString("routing {\n  request {\n")
	if internalNode != "" {
		// Catch-all internal selector. dae documents `node()`, but the parser in
		// this dae-core version rejects empty parameter lists ("empty parameter
		// list is not supported"), while name_keyword with an empty operand
		// matches every node name, so it is the portable spelling.
		fmt.Fprintf(&b, "    # node() catch-all; this dae parser rejects empty parameter lists\n")
		fmt.Fprintf(&b, "    node(name_keyword: '') -> %s\n", internalNode)
	}
	for _, rule := range policyRules {
		fmt.Fprintf(&b, "    qname(%s) -> %s\n", rule.expr, rule.upstream)
	}
	fmt.Fprintf(&b, "    fallback: %s\n", fallback)
	b.WriteString("  }\n}\n")
	return b.String()
}

// clashPolicyOperands maps a Mihomo nameserver-policy key onto dae qname()
// operands. One key may carry several comma-separated patterns
// (e.g. "+.a.com,+.b.com" or "geosite:private,cn"), so it expands to one
// operand per pattern. A bare pattern after a "geosite:" pattern inherits that
// prefix, which is what Mihomo configs mean by "geosite:private,cn".
func clashPolicyOperands(key string) (exprs []string, skipped []string, warnings []string) {
	inheritGeosite := false
	for _, raw := range strings.Split(key, ",") {
		part := strings.TrimSpace(raw)
		switch {
		case part == "":
			continue
		case strings.HasPrefix(part, "geosite:"):
			inheritGeosite = true
			exprs = append(exprs, part)
		case strings.HasPrefix(part, "rule-set:"):
			// C: rule-providers are out of scope; do not guess their contents.
			skipped = append(skipped, fmt.Sprintf("nameserver-policy %q: rule-set patterns are not supported", part))
		case strings.HasPrefix(part, "+."):
			exprs = append(exprs, "suffix:"+strings.TrimPrefix(part, "+."))
		case strings.HasPrefix(part, "*."):
			exprs = append(exprs, "suffix:"+strings.TrimPrefix(part, "*."))
			warnings = append(warnings, fmt.Sprintf(
				"nameserver-policy %q: subdomain-only wildcard collapsed to suffix (apex will match too)", part))
		case strings.Contains(part, "*"):
			skipped = append(skipped, fmt.Sprintf("nameserver-policy %q: unsupported wildcard", part))
		case inheritGeosite:
			exprs = append(exprs, "geosite:"+part)
		default:
			exprs = append(exprs, "full:"+part)
		}
	}
	return exprs, skipped, warnings
}

// canonicalPlainHostPort appends the implicit :53 to a bare host or host:port
// entry (bracketing IPv6 literals), so equivalent spellings dedupe into one
// upstream.
func canonicalPlainHostPort(entry string) string {
	if host, port, err := net.SplitHostPort(entry); err == nil {
		if port == "" {
			port = "53"
		}
		return net.JoinHostPort(host, port)
	}
	return net.JoinHostPort(entry, "53")
}

// normalizeClashDNSServer turns a Clash nameserver entry into a dae upstream
// URL. Clash allows bare IPs and appends hints after '#', dae requires an
// explicit scheme.
func normalizeClashDNSServer(raw string) (string, error) {
	entry := strings.TrimSpace(raw)
	if entry == "" {
		return "", fmt.Errorf("empty entry")
	}
	// Drop Clash hints: "#ProxyGroup" (resolve via this group), "#h3=true" and
	// "#skip-cert-verify=true". The caller reports the loss once per config.
	if i := strings.Index(entry, "#"); i >= 0 {
		entry = strings.TrimSpace(entry[:i])
	}
	if entry == "" {
		return "", fmt.Errorf("empty entry")
	}
	if !strings.Contains(entry, "://") {
		// Bare IP/host[:port] means plain UDP in Clash.
		return "udp://" + canonicalPlainHostPort(entry), nil
	}
	u, err := url.Parse(entry)
	if err != nil {
		return "", err
	}
	switch strings.ToLower(u.Scheme) {
	case "udp", "tcp", "tcp+udp", "udp+tcp":
		// Canonicalize the implicit port so "8.8.8.8" and "udp://8.8.8.8:53"
		// deduplicate into one upstream.
		if u.Port() == "" {
			u.Host = net.JoinHostPort(u.Hostname(), "53")
		}
		return u.String(), nil
	case "tls", "quic", "https", "h3", "http3":
		return u.String(), nil
	case "dhcp":
		return "", fmt.Errorf("dhcp resolvers are not supported by dae")
	default:
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
}

// buildClashGroupDrafts maps Clash proxy-groups onto daed groups.
//
// Mapping decisions:
//   - select       -> min_avg10 + warning. dae-core has a "select" policy, but
//     the dashboard's Policy enum does not expose it yet, so a manually
//     switchable group cannot be created from here without also regenerating
//     the frontend schema.
//   - url-test     -> min_avg10 (closest: lowest latency, averaged)
//   - fallback     -> min_avg10 + warning (dae has no "first alive in order")
//   - load-balance -> random (round-robin/consistent-hashing not expressible)
//   - relay        -> skipped (dae cannot model proxy chains here)
//
// Per-group check overrides (url/interval/tolerance) are not stored in daed's
// group model, so they are reported as warnings instead of being dropped
// silently.
func buildClashGroupDrafts(proxies []clashProxy, groups []clashProxy) []*ClashGroupDraft {
	proxyNames := make(map[string]struct{}, len(proxies))
	for _, p := range proxies {
		name := p.str("name")
		if name != "" {
			proxyNames[name] = struct{}{}
		}
	}
	groupMembers := make(map[string][]string, len(groups))
	for _, g := range groups {
		groupMembers[g.str("name")] = stringList(g["proxies"])
	}

	drafts := make([]*ClashGroupDraft, 0, len(groups))
	usedNames := make(map[string]int, len(groups))
	for _, g := range groups {
		name := g.str("name")
		clashType := strings.ToLower(strings.TrimSpace(g.str("type")))
		draft := &ClashGroupDraft{Name: name}
		policy, warning, ok := clashGroupPolicy(clashType)
		if !ok {
			draft.Skipped = append(draft.Skipped, warning)
			draft.Warnings = append(draft.Warnings, "this group will not be created")
			drafts = append(drafts, draft)
			continue
		}
		draft.Policy = policy
		if warning != "" {
			draft.Warnings = append(draft.Warnings, warning)
		}
		if _, url := g["url"]; url {
			draft.Warnings = append(draft.Warnings, "group url/interval/tolerance are not imported (daed has no per-group check overrides)")
		}

		members, skipped := flattenClashGroupMembers(name, groupMembers, proxyNames, map[string]bool{})
		draft.Members = members
		draft.MemberCount = len(members)
		draft.Skipped = append(draft.Skipped, skipped...)
		if len(members) == 0 {
			draft.Warnings = append(draft.Warnings, "group has no member from the imported subscription")
		} else if len(members) != len(proxyNames) {
			draft.Regex = clashNameFilter(members)
		}
		// Group names are unique in daed; suffix duplicates instead of failing
		// the whole batch.
		if n := usedNames[draft.Name]; n > 0 {
			usedNames[draft.Name] = n + 1
			draft.Name = fmt.Sprintf("%s #%d", draft.Name, n+1)
			draft.Warnings = append(draft.Warnings, "duplicate group name renamed")
		} else {
			usedNames[name] = 1
		}
		drafts = append(drafts, draft)
	}
	return drafts
}

// clashGroupPolicy maps a Clash group type onto a dae policy.
func clashGroupPolicy(clashType string) (policy, warning string, ok bool) {
	switch clashType {
	case "select":
		return "min_avg10", "select is mapped to min_avg10: the dashboard does not expose dae's switchable 'select' policy yet", true
	case "url-test":
		return "min_avg10", "", true
	case "fallback":
		return "min_avg10", "fallback has no dae equivalent; mapped to min_avg10 (dae has no ordered first-alive policy)", true
	case "load-balance":
		return "random", "load-balance is mapped to random (round-robin/consistent-hashing are not expressible)", true
	case "relay":
		return "", "relay groups (proxy chains) cannot be modelled in daed", false
	default:
		return "", fmt.Sprintf("unsupported group type %q", clashType), false
	}
}

// flattenClashGroupMembers resolves a group's member list to proxy names,
// flattening nested groups and reporting anything that is neither a proxy nor a
// group (typically a node from another subscription).
func flattenClashGroupMembers(group string, groupMembers map[string][]string, proxyNames map[string]struct{}, visiting map[string]bool) (members, skipped []string) {
	if visiting[group] {
		return nil, []string{fmt.Sprintf("group %q references itself", group)}
	}
	visiting[group] = true
	defer delete(visiting, group)

	seen := map[string]struct{}{}
	for _, member := range groupMembers[group] {
		name := strings.TrimSpace(member)
		switch {
		case name == "":
			continue
		case name == group:
			skipped = append(skipped, fmt.Sprintf("group %q references itself", group))
		default:
			if _, isProxy := proxyNames[name]; isProxy {
				if _, dup := seen[name]; !dup {
					seen[name] = struct{}{}
					members = append(members, name)
				}
				continue
			}
			if nested, isGroup := groupMembers[name]; isGroup {
				_ = nested
				inner, innerSkipped := flattenClashGroupMembers(name, groupMembers, proxyNames, visiting)
				for _, m := range inner {
					if _, dup := seen[m]; !dup {
						seen[m] = struct{}{}
						members = append(members, m)
					}
				}
				skipped = append(skipped, innerSkipped...)
				skipped = append(skipped, fmt.Sprintf("nested group %q flattened", name))
				continue
			}
			skipped = append(skipped, fmt.Sprintf("member %q is not a node of this subscription", name))
		}
	}
	return members, skipped
}

// clashNameFilter builds the subscription name filter for a subset of members.
// Names are quoted so emoji/spaces/pipes cannot change the regex meaning.
func clashNameFilter(members []string) string {
	if len(members) == 1 {
		return "^" + regexp.QuoteMeta(members[0]) + "$"
	}
	quoted := make([]string, 0, len(members))
	for _, m := range members {
		quoted = append(quoted, regexp.QuoteMeta(m))
	}
	return "^(?:" + strings.Join(quoted, "|") + ")$"
}

// stringList reads a YAML list of strings from a raw value.
func stringList(value any) []string {
	switch v := value.(type) {
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s, ok := item.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return v
	case string:
		if v == "" {
			return nil
		}
		return []string{v}
	}
	return nil
}
