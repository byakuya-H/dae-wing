/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2023, daeuniverse Organization <team@v2raya.org>
 */

package subscription

import (
	"strings"
	"testing"
)

func mustPreview(t *testing.T, payload string) *ClashProfileSummary {
	t.Helper()
	summary, err := ParseClashProfile([]byte(payload))
	if err != nil {
		t.Fatalf("ParseClashProfile: %v", err)
	}
	return summary
}

func TestParseClashProfileCounts(t *testing.T) {
	summary := mustPreview(t, `proxies:
  - {name: a, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}
  - {name: b, type: vmess, server: 1.2.3.4, port: 443, uuid: u, alterId: 0}
  - {name: c, type: vmess, server: 1.2.3.5, port: 443, uuid: u, alterId: 0}
proxy-groups:
  - {name: p, type: select, proxies: [a]}
  - {name: t, type: url-test, proxies: [a, b], url: http://cp.cloudflare.com, interval: 300}
rules:
  - DOMAIN-SUFFIX,example.com,PROXY
  - DOMAIN,foo.com,DIRECT
  - DOMAIN-SUFFIX,example.com,PROXY
  - MATCH,PROXY
`)
	if summary.Proxies["ss"] != 1 || summary.Proxies["vmess"] != 2 {
		t.Fatalf("proxies=%v", summary.Proxies)
	}
	if summary.Groups["select"] != 1 || summary.Groups["url-test"] != 1 {
		t.Fatalf("groups=%v", summary.Groups)
	}
	if summary.Rules["DOMAIN-SUFFIX"] != 2 || summary.Rules["DOMAIN"] != 1 || summary.Rules["MATCH"] != 1 {
		t.Fatalf("rules=%v", summary.Rules)
	}
	if summary.DNS != nil {
		t.Fatalf("dns draft should be nil without a dns block: %+v", summary.DNS)
	}
	if len(summary.GroupDrafts) != 2 {
		t.Fatalf("expected 2 group drafts, got %+v", summary.GroupDrafts)
	}
	joined := strings.Join(summary.Warnings, "\n")
	if !strings.Contains(joined, "rules are detected but not imported yet (4 entries)") {
		t.Fatalf("warnings=%v", summary.Warnings)
	}
}

func TestBuildClashDNSDraftMapping(t *testing.T) {
	summary := mustPreview(t, `proxies:
  - {name: a, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}
dns:
  ipv6: false
  nameserver:
    - 223.5.5.5
    - https://dns.google/dns-query#h3=true
    - tls://1.1.1.1
    - udp://223.5.5.5:53
  proxy-server-nameserver:
    - 223.5.5.5
  nameserver-policy:
    'geosite:cn': [223.5.5.5]
    '+.corp.example.com': tls://1.1.1.1
    '*.wild.example.com': [1.1.1.1]
    'exact.example.com': [1.1.1.1]
    'rule-set:cn': [223.5.5.5]
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  fake-ip-filter: ['*.lan']
  hosts:
    router.lan: 192.168.1.1
  listen: 0.0.0.0:53
  default-nameserver: [223.5.5.5]
  fallback: [8.8.8.8]
  fallback-filter: {geoip: true, geoip-code: CN}
`)
	draft := summary.DNS
	if draft == nil || draft.Body == "" {
		t.Fatalf("expected a dns draft, got %+v", draft)
	}
	if len(draft.Upstreams) != 4 {
		t.Fatalf("upstreams=%v", draft.Upstreams)
	}
	body := draft.Body
	for _, want := range []string{
		"ipversion_prefer: 4",
		"ns0: 'udp://223.5.5.5:53'",
		"ns1: 'https://dns.google/dns-query'",
		"ns2: 'tls://1.1.1.1'",
		"node(name_keyword: '') -> ns0",
		"qname(geosite:cn) -> ns0",
		"qname(suffix:corp.example.com) -> ns2",
		"qname(full:exact.example.com) -> ns3",
		"fallback: ns0",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("dns body missing %q:\n%s", want, body)
		}
	}
	// ms0 (223.5.5.5) and udp://223.5.5.5:53 are the same server: deduplicated.
	if strings.Contains(body, "ns4:") {
		t.Fatalf("duplicate upstream was not deduplicated:\n%s", body)
	}
	if draft.InternalRules != 1 || draft.PolicyRules != 4 {
		t.Fatalf("internal=%d policy=%d", draft.InternalRules, draft.PolicyRules)
	}

	skipped := strings.Join(draft.Skipped, "\n")
	for _, want := range []string{
		"dns.fallback (1 entries)",
		"fake-ip",
		"dns.hosts",
		"dns.listen",
		"dns.fallback-filter",
		"dns.default-nameserver",
		"dns.fake-ip-filter",
	} {
		if !strings.Contains(skipped, want) {
			t.Fatalf("skipped missing %q: %v", want, draft.Skipped)
		}
	}
	if !strings.Contains(strings.Join(draft.Skipped, "\n"), `nameserver-policy "rule-set:cn"`) {
		t.Fatalf("rule-set policy was not skipped: %v", draft.Skipped)
	}
	if !strings.Contains(strings.Join(draft.Warnings, "\n"), "subdomain-only wildcard collapsed to suffix") {
		t.Fatalf("wildcard warning missing: %v", draft.Warnings)
	}
}

func TestBuildClashDNSDraftFallbackOnly(t *testing.T) {
	summary := mustPreview(t, `proxies:
  - {name: a, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}
dns:
  fallback: [8.8.8.8, 1.1.1.1]
`)
	draft := summary.DNS
	if draft == nil || draft.Body == "" {
		t.Fatalf("expected a draft from dns.fallback, got %+v", draft)
	}
	if !strings.Contains(draft.Body, "ns1: 'udp://1.1.1.1:53'") {
		t.Fatalf("fallback list was not used:\n%s", draft.Body)
	}
	if !strings.Contains(strings.Join(draft.Warnings, "\n"), "dns.nameserver is empty; dns.fallback is used") {
		t.Fatalf("missing warning: %v", draft.Warnings)
	}
}

func TestBuildClashDNSDraftUnsupportedOnly(t *testing.T) {
	for name, dns := range map[string]string{
		"disabled":       "enable: false\n  nameserver: [223.5.5.5]",
		"dhcp only":      "nameserver: [dhcp://en0]",
		"nothing usable": "nameserver: []",
	} {
		t.Run(name, func(t *testing.T) {
			summary := mustPreview(t, "proxies:\n  - {name: a, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}\ndns:\n  "+dns+"\n")
			if summary.DNS == nil {
				t.Fatalf("dns draft should describe why it is empty")
			}
			if summary.DNS.Body != "" {
				t.Fatalf("expected no body, got:\n%s", summary.DNS.Body)
			}
			if len(summary.DNS.Skipped) == 0 {
				t.Fatalf("expected skipped reasons, got %+v", summary.DNS)
			}
		})
	}
}

func TestBuildClashDNSDraftMultipleProxyServerNameservers(t *testing.T) {
	summary := mustPreview(t, `proxies:
  - {name: a, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}
dns:
  nameserver: [223.5.5.5]
  proxy-server-nameserver: [1.1.1.1, 8.8.8.8]
`)
	if !strings.Contains(strings.Join(summary.DNS.Warnings, "\n"), "dae internal selectors accept one upstream") {
		t.Fatalf("warnings=%v", summary.DNS.Warnings)
	}
	if strings.Count(summary.DNS.Body, "node(name_keyword: ") != 1 {
		t.Fatalf("expected exactly one node selector:\n%s", summary.DNS.Body)
	}
}

func TestParseClashProfileDeterministic(t *testing.T) {
	payload := `proxies:
  - {name: a, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}
dns:
  nameserver: [223.5.5.5, 8.8.8.8]
  nameserver-policy:
    'geosite:cn': [223.5.5.5]
    '+.a.example.com': [8.8.8.8]
    '+.b.example.com': [8.8.8.8]
`
	first := mustPreview(t, payload).DNS.Body
	for i := 0; i < 5; i++ {
		if again := mustPreview(t, payload).DNS.Body; again != first {
			t.Fatalf("dns body is not deterministic:\n%s\n---\n%s", first, again)
		}
	}
}

func TestBuildClashDNSDraftCommaSeparatedPolicyKeys(t *testing.T) {
	// Mihomo allows one policy key to carry several comma-separated patterns
	// (real configs ship "geosite:private,cn" and "+.a.com,+.b.com").
	summary := mustPreview(t, `proxies:
  - {name: a, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}
dns:
  nameserver:
    - 223.5.5.5
    - tls://223.6.6.6#skip-cert-verify=true
  nameserver-policy:
    'geosite:private,cn': [223.5.5.5]
    '+.a.example.com,+.b.example.com': [223.5.5.5]
    'rule-set:cn,+.c.example.com': [223.5.5.5]
`)
	body := summary.DNS.Body
	for _, want := range []string{
		"qname(geosite:private) -> ns0",
		"qname(geosite:cn) -> ns0",
		"qname(suffix:a.example.com) -> ns0",
		"qname(suffix:b.example.com) -> ns0",
		"qname(suffix:c.example.com) -> ns0",
		"ns1: 'tls://223.6.6.6'",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("dns body missing %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "rule-set") {
		t.Fatalf("rule-set operand leaked into the body:\n%s", body)
	}
	if !strings.Contains(strings.Join(summary.DNS.Skipped, "\n"), "rule-set patterns are not supported") {
		t.Fatalf("skipped=%v", summary.DNS.Skipped)
	}
}

func TestBuildClashGroupDrafts(t *testing.T) {
	summary := mustPreview(t, `proxies:
  - {name: HK-01, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}
  - {name: JP|01, type: ss, server: 1.2.3.5, port: 443, cipher: aes-256-gcm, password: pw}
  - {name: US.01, type: vmess, server: 1.2.3.6, port: 443, uuid: u, alterId: 0}
proxy-groups:
  - {name: PROXY, type: select, proxies: [HK-01, JP|01]}
  - {name: Auto, type: url-test, proxies: [HK-01, JP|01, US.01], url: 'http://cp.cloudflare.com', interval: 300}
  - {name: All, type: fallback, proxies: [PROXY, US.01]}
  - {name: LB, type: load-balance, proxies: [HK-01, US.01]}
  - {name: Chain, type: relay, proxies: [HK-01, JP|01]}
  - {name: External, type: select, proxies: [SomeOtherSubNode]}
  - {name: LB, type: select, proxies: [US.01]}
`)
	byName := map[string]*ClashGroupDraft{}
	for _, d := range summary.GroupDrafts {
		byName[d.Name] = d
	}

	proxy := byName["PROXY"]
	if proxy == nil || proxy.Policy != "min_avg10" || proxy.MemberCount != 2 {
		t.Fatalf("PROXY draft=%+v", proxy)
	}
	if proxy.Regex == "" {
		t.Fatalf("subset group must carry a name filter")
	}
	if !strings.Contains(strings.Join(proxy.Warnings, "\n"), "select is mapped to min_avg10") {
		t.Fatalf("PROXY warnings=%v", proxy.Warnings)
	}

	auto := byName["Auto"]
	if auto == nil || auto.Policy != "min_avg10" || auto.MemberCount != 3 || auto.Regex != "" {
		t.Fatalf("Auto draft=%+v (a group with every node should bind the whole subscription)", auto)
	}
	if !strings.Contains(strings.Join(auto.Warnings, "\n"), "group url/interval/tolerance are not imported") {
		t.Fatalf("Auto warnings=%v", auto.Warnings)
	}

	// Nested group PROXY is flattened into All, together with US.01.
	all := byName["All"]
	if all == nil || all.MemberCount != 3 {
		t.Fatalf("All draft=%+v", all)
	}
	if !strings.Contains(strings.Join(all.Skipped, "\n"), `nested group "PROXY" flattened`) {
		t.Fatalf("All skipped=%v", all.Skipped)
	}

	if lb := byName["LB"]; lb == nil || lb.Policy != "random" {
		t.Fatalf("LB draft=%+v", lb)
	}
	// Duplicate group name is renamed, and the rename is reported.
	var renamed *ClashGroupDraft
	for _, d := range summary.GroupDrafts {
		if strings.HasPrefix(d.Name, "LB #") {
			renamed = d
		}
	}
	if renamed == nil || !strings.Contains(strings.Join(renamed.Warnings, "\n"), "duplicate group name renamed") {
		t.Fatalf("duplicate name handling missing: %+v", summary.GroupDrafts)
	}

	chain := byName["Chain"]
	if chain == nil || chain.Policy != "" || len(chain.Skipped) == 0 {
		t.Fatalf("Chain draft=%+v", chain)
	}
	external := byName["External"]
	if external == nil || external.MemberCount != 0 ||
		!strings.Contains(strings.Join(external.Skipped, "\n"), "is not a node of this subscription") {
		t.Fatalf("External draft=%+v", external)
	}
}
