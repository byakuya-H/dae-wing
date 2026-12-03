package subscription

import (
	"strings"
	"testing"
)

func TestBuildClashRoutingDraftMapsCommonRules(t *testing.T) {
	draft := buildClashRoutingDraft([]string{
		"DOMAIN,ads.example.com,REJECT",
		"DOMAIN-SUFFIX,google.com,PROXY",
		"DOMAIN-KEYWORD,tracker,DIRECT",
		"DOMAIN-REGEX,^ad[0-9]+\\.example\\.com$,REJECT",
		"GEOIP,CN,DIRECT",
		"IP-CIDR,1.1.1.0/24,PROXY,no-resolve",
		"SRC-IP-CIDR,192.168.0.0/16,DIRECT",
		"IP-CIDR6,2001:67c:4e8::/48,PROXY",
		"DST-PORT,443,PROXY",
		"PROCESS-NAME,Telegram,DIRECT",
		"PROTOCOL,UDP,REJECT",
		"MATCH,PROXY",
	}, nil)
	if draft.Body == "" {
		t.Fatalf("expected a non-empty body, skipped=%v warnings=%v", draft.Skipped, draft.Warnings)
	}
	for _, want := range []string{
		"domain(full: ads.example.com) -> block",
		"domain(suffix: google.com) -> proxy",
		"domain(keyword: tracker) -> direct",
		"domain(regex: '^ad[0-9]+\\.example\\.com$') -> block",
		"dip(geoip: CN) -> direct",
		"dip(1.1.1.0/24) -> proxy",
		"sip(192.168.0.0/16) -> direct",
		"dip('2001:67c:4e8::/48') -> proxy",
		"dport(443) -> proxy",
		"pname(Telegram) -> direct",
		"l4proto(udp) -> block",
		"fallback: proxy",
	} {
		if !strings.Contains(draft.Body, want) {
			t.Fatalf("body is missing %q:\n%s", want, draft.Body)
		}
	}
	if draft.Total != 12 || draft.Matched != 12 {
		t.Fatalf("coverage=%d/%d, want 12/12", draft.Matched, draft.Total)
	}
	if len(draft.Skipped) != 0 {
		t.Fatalf("unexpected skipped entries: %v", draft.Skipped)
	}
	if !containsSubstring(draft.Warnings, "no-resolve") {
		t.Fatalf("expected a no-resolve warning, got %v", draft.Warnings)
	}
}

func TestBuildClashRoutingDraftSkipsUnsupportedRules(t *testing.T) {
	draft := buildClashRoutingDraft([]string{
		"RULE-SET,reject,REJECT",
		"GEOSITE,cn,DIRECT",
		"SCRIPT,foo,PROXY",
		"DOMAIN-SUFFIX,example.org,DIRECT",
	}, nil)
	if draft.Matched != 1 || draft.Total != 4 {
		t.Fatalf("coverage=%d/%d, want 1/4", draft.Matched, draft.Total)
	}
	if !strings.Contains(draft.Body, "domain(suffix: example.org) -> direct") {
		t.Fatalf("body=%q", draft.Body)
	}
	joined := strings.Join(draft.Skipped, "; ")
	for _, want := range []string{"1 × rule-set", "1 × geosite", "1 × script"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("skipped=%v, missing %q", draft.Skipped, want)
		}
	}
	if !containsSubstring(draft.Warnings, "unsupported rule types") {
		t.Fatalf("warnings=%v", draft.Warnings)
	}
}

func TestBuildClashRoutingDraftSanitizesTargets(t *testing.T) {
	draft := buildClashRoutingDraft([]string{
		"DOMAIN-SUFFIX,example.com,🇭🇰 HK 01",
		"DOMAIN-SUFFIX,example.net,@Text File.txt",
	}, nil)
	if !strings.Contains(draft.Body, "-> HK_01") {
		t.Fatalf("body=%q", draft.Body)
	}
	if !strings.Contains(draft.Body, "-> g_@Text_File.txt") {
		t.Fatalf("body=%q", draft.Body)
	}
	if !containsSubstring(draft.Warnings, "must exist as dae groups") {
		t.Fatalf("warnings=%v", draft.Warnings)
	}
}

func TestBuildClashRoutingDraftEmptyAndMalformed(t *testing.T) {
	if draft := buildClashRoutingDraft(nil, nil); draft.Body != "" || draft.Total != 0 {
		t.Fatalf("empty draft=%+v", draft)
	}
	draft := buildClashRoutingDraft([]string{"garbage", "MATCH"}, nil)
	if draft.Body != "" {
		t.Fatalf("expected no body, got %q", draft.Body)
	}
	if !containsSubstring(draft.Skipped, "no rule could be mapped") {
		t.Fatalf("skipped=%v", draft.Skipped)
	}
}

func TestParseClashProfileBuildsRoutingDraft(t *testing.T) {
	summary, err := ParseClashProfile([]byte("proxies:\n  - name: n1\n    type: socks5\n    server: 127.0.0.1\n    port: 1080\nrules:\n  - DOMAIN-SUFFIX,example.com,PROXY\n  - MATCH,DIRECT\n"))
	if err != nil {
		t.Fatal(err)
	}
	if summary.Routing == nil {
		t.Fatal("expected a routing draft")
	}
	if summary.Routing.Matched != 2 {
		t.Fatalf("matched=%d body=%q", summary.Routing.Matched, summary.Routing.Body)
	}
	for _, warning := range summary.Warnings {
		if strings.Contains(warning, "not imported yet") {
			t.Fatalf("stale rules warning: %v", summary.Warnings)
		}
	}
}

func containsSubstring(values []string, substr string) bool {
	for _, value := range values {
		if strings.Contains(value, substr) {
			return true
		}
	}
	return false
}

func TestBuildClashRoutingDraftKnownTargets(t *testing.T) {
	draft := buildClashRoutingDraft([]string{
		"DOMAIN-SUFFIX,a.com,PROXY",
		"DOMAIN-SUFFIX,b.com,HK 01",
	}, []string{"HK 01"})
	if draft.Body == "" {
		t.Fatalf("skipped=%v warnings=%v", draft.Skipped, draft.Warnings)
	}
	if containsSubstring(draft.Warnings, "must exist as dae groups") {
		t.Fatalf("a profile-defined group must not be reported as missing: %v", draft.Warnings)
	}

	missing := buildClashRoutingDraft([]string{"DOMAIN-SUFFIX,c.com,Unknown"}, []string{"HK 01"})
	if !containsSubstring(missing.Warnings, "must exist as dae groups: Unknown") {
		t.Fatalf("warnings=%v", missing.Warnings)
	}
}
