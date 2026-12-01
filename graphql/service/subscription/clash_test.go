/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2023, daeuniverse Organization <team@v2raya.org>
 */

package subscription

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	_ "github.com/daeuniverse/dae/component/outbound"
	"github.com/daeuniverse/dae/component/outbound/dialer"
	"github.com/sirupsen/logrus"
)

func clashTestGlobalOption() *dialer.GlobalOption {
	log := logrus.New()
	log.SetOutput(io.Discard)
	return &dialer.GlobalOption{
		Log:               log,
		TlsImplementation: "tls",
		UtlsImitate:       "chrome",
	}
}

// mustDialLink makes sure every converted link is actually understood by the
// same dialer daed uses to run nodes. A golden string comparison alone would not
// catch a link that dae rejects.
func mustDialLink(t *testing.T, link string) *dialer.Property {
	t.Helper()
	d, err := dialer.NewFromLinkContext(context.Background(), clashTestGlobalOption(), dialer.InstanceOption{DisableCheck: true}, link, "")
	if err != nil {
		t.Fatalf("dae cannot parse generated link %q: %v", link, err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d.Property()
}

func resolveOne(t *testing.T, proxyYAML string) (string, error) {
	t.Helper()
	links, err := ResolveSubscriptionAsClash(nil, []byte("proxies:\n"+proxyYAML))
	if err != nil {
		return "", err
	}
	if len(links) != 1 {
		t.Fatalf("expected 1 link, got %d: %v", len(links), links)
	}
	return links[0], nil
}

func TestResolveSubscriptionAsClashSupportedTypes(t *testing.T) {
	for _, tc := range []struct {
		name     string
		proxy    string
		scheme   string
		protocol string
	}{
		{
			name: "ss obfs tls",
			proxy: `  - {name: "ss-obfs", type: ss, server: 1.2.3.4, port: 2377,
     cipher: chacha20-ietf-poly1305, password: pw,
     plugin: obfs, plugin-opts: {mode: tls, host: cdn.example.com}}`,
			scheme:   "ss",
			protocol: "shadowsocks",
		},
		{
			name: "ss plain",
			proxy: `  - {name: "ss-plain", type: ss, server: 1.2.3.4, port: 443,
     cipher: aes-256-gcm, password: pw}`,
			scheme:   "ss",
			protocol: "shadowsocks",
		},
		{
			name: "vmess tcp tls",
			proxy: `  - {name: "vm-tcp", type: vmess, server: 1.2.3.4, port: 443,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, alterId: 0, cipher: auto,
     tls: true, skip-cert-verify: true}`,
			scheme:   "vmess",
			protocol: "vmess",
		},
		{
			name: "vmess ws",
			proxy: `  - {name: "vm-ws", type: vmess, server: 1.2.3.4, port: 15269,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, alterId: 0,
     network: ws, ws-opts: {path: /ray, headers: {Host: h.example.com}}}`,
			scheme:   "vmess",
			protocol: "vmess",
		},
		{
			name: "vless reality",
			proxy: `  - {name: "vless-reality", type: vless, server: 1.2.3.4, port: 443,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, servername: www.example.com,
     client-fingerprint: chrome,
     reality-opts: {public-key: pubkey, short-id: "0123"}}`,
			scheme:   "vless",
			protocol: "vless",
		},
		{
			name: "vless ws tls",
			proxy: `  - {name: "vless-ws", type: vless, server: 1.2.3.4, port: 443,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, tls: true, servername: a.example.com,
     network: ws, ws-opts: {path: /x, headers: {Host: a.example.com}}}`,
			scheme:   "vless",
			protocol: "vless",
		},
		{
			name: "trojan tcp",
			proxy: `  - {name: "tj", type: trojan, server: 1.2.3.4, port: 443,
     password: pw, sni: a.example.com, skip-cert-verify: true}`,
			scheme:   "trojan",
			protocol: "trojan",
		},
		{
			name: "trojan ws",
			proxy: `  - {name: "tj-ws", type: trojan, server: 1.2.3.4, port: 443,
     password: pw, network: ws, ws-opts: {path: /ws, headers: {Host: a.example.com}}}`,
			scheme:   "trojan",
			protocol: "trojan-go",
		},
		{
			name: "hysteria2 obfs",
			proxy: `  - {name: "hy2", type: hysteria2, server: 1.2.3.4, port: 443,
     password: pw, obfs: salamander, obfs-password: opw, up: 30, down: "200 Mbps",
     skip-cert-verify: true}`,
			scheme:   "hysteria2",
			protocol: "hysteria2",
		},
		{
			name: "tuic",
			proxy: `  - {name: "tuic", type: tuic, server: 1.2.3.4, port: 443,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, password: pw,
     congestion-controller: bbr, udp-relay-mode: native, alpn: [h3], skip-cert-verify: true}`,
			scheme:   "tuic",
			protocol: "tuic",
		},
		{
			name: "juicity",
			proxy: `  - {name: "juicity", type: juicity, server: 1.2.3.4, port: 443,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, password: pw,
     congestion-controller: bbr, skip-cert-verify: true}`,
			scheme:   "juicity",
			protocol: "juicity",
		},
		{
			name: "anytls",
			proxy: `  - {name: "anytls", type: anytls, server: 1.2.3.4, port: 443,
     password: pw, sni: a.example.com, skip-cert-verify: true}`,
			scheme:   "anytls",
			protocol: "anytls",
		},
		{
			name: "http",
			proxy: `  - {name: "http", type: http, server: 1.2.3.4, port: 8080,
     username: u, password: pw}`,
			scheme:   "http",
			protocol: "http",
		},
		{
			name: "https",
			proxy: `  - {name: "https", type: http, server: 1.2.3.4, port: 8443,
     tls: true, skip-cert-verify: true}`,
			scheme:   "https",
			protocol: "https",
		},
		{
			name: "socks5",
			proxy: `  - {name: "socks", type: socks5, server: 1.2.3.4, port: 1080,
     username: u, password: pw}`,
			scheme:   "socks5",
			protocol: "socks5",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			link, err := resolveOne(t, tc.proxy)
			if err != nil {
				t.Fatalf("convert: %v", err)
			}
			if !strings.HasPrefix(link, tc.scheme+"://") {
				t.Fatalf("link %q does not start with %q", link, tc.scheme+"://")
			}
			property := mustDialLink(t, link)
			if property.Protocol != tc.protocol {
				t.Fatalf("protocol=%q, want %q (link=%s)", property.Protocol, tc.protocol, link)
			}
			if property.Name == "" {
				t.Fatalf("name was not preserved (link=%s)", link)
			}
			if property.Address == "" {
				t.Fatalf("address was not parsed (link=%s)", link)
			}
		})
	}
}

func TestResolveSubscriptionAsClashRejectsLegacyVMess(t *testing.T) {
	_, err := resolveOne(t, `  - {name: "vm", type: vmess, server: 1.2.3.4, port: 64659,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, alterId: 1}`)
	if err == nil {
		t.Fatal("expected alterId=1 to be rejected")
	}
	if !strings.Contains(err.Error(), "alterId=1") {
		t.Fatalf("error does not explain alterId: %v", err)
	}
}

func TestResolveSubscriptionAsClashAllUnsupportedReportsReason(t *testing.T) {
	payload := `proxies:
  - {name: "vm1", type: vmess, server: 1.2.3.4, port: 443, uuid: u, alterId: 1}
  - {name: "snell1", type: snell, server: 1.2.3.4, port: 443, psk: x}
`
	links, err := ResolveSubscriptionAsClash(nil, []byte(payload))
	if len(links) != 0 {
		t.Fatalf("expected no links, got %v", links)
	}
	if err == nil || !strings.Contains(err.Error(), "alterId=1") {
		t.Fatalf("expected an aggregated reason mentioning alterId, got %v", err)
	}
}

func TestResolveSubscriptionAsClashSkipsUnsupportedTypes(t *testing.T) {
	payload := `proxies:
  - {name: "ok", type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}
  - {name: "snell1", type: snell, server: 1.2.3.4, port: 443, psk: x}
  - {name: "wg", type: wireguard, server: 1.2.3.4, port: 443}
  - {name: "ssr1", type: ssr, server: 1.2.3.4, port: 443, cipher: aes-256-cfb, password: pw}
`
	links, err := ResolveSubscriptionAsClash(nil, []byte(payload))
	if err != nil {
		t.Fatalf("one good proxy should keep the subscription importable: %v", err)
	}
	if len(links) != 1 || !strings.HasPrefix(links[0], "ss://") {
		t.Fatalf("unexpected links: %v", links)
	}
}

func TestResolveSubscriptionAsClashNotClash(t *testing.T) {
	for _, payload := range []string{
		"this is not a subscription payload",
		"dm1lc3M6Ly9leGFtcGxl", // base64
		"- just\n- a\n- yaml\n- list\n",
		"rules:\n  - MATCH,DIRECT\n",
	} {
		if _, err := ResolveSubscriptionAsClash(nil, []byte(payload)); !errors.Is(err, ErrNotClashSubscription) {
			t.Fatalf("payload %q: err=%v, want ErrNotClashSubscription", payload, err)
		}
	}
}

func TestResolveSubscriptionAsClashDeterministic(t *testing.T) {
	payload := []byte(`proxies:
  - {name: "a", type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}
  - {name: "b", type: vmess, server: 5.6.7.8, port: 443, uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, alterId: 0, network: ws, ws-opts: {path: /p, headers: {Host: h}}}
`)
	first, err := ResolveSubscriptionAsClash(nil, payload)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		again, err := ResolveSubscriptionAsClash(nil, payload)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Join(first, "\n") != strings.Join(again, "\n") {
			t.Fatalf("conversion is not deterministic:\n%v\n%v", first, again)
		}
	}
}

func TestClashSSPluginMapping(t *testing.T) {
	got, err := clashSSPlugin("obfs", map[string]any{"mode": "tls", "host": "cdn.example.com"})
	if err != nil || got != "obfs-local;obfs=tls;obfs-host=cdn.example.com" {
		t.Fatalf("obfs mapping = %q, %v", got, err)
	}
	if _, err := clashSSPlugin("obfs", map[string]any{"host": "cdn.example.com"}); err == nil {
		t.Fatal("obfs without mode must be rejected")
	}
	if _, err := clashSSPlugin("v2ray-plugin", map[string]any{"path": "/custom"}); err == nil {
		t.Fatal("v2ray-plugin with a custom path must be rejected")
	}
	if got, err := clashSSPlugin("v2ray-plugin", map[string]any{"path": "/", "host": "h", "tls": true}); err != nil ||
		!strings.HasPrefix(got, "v2ray-plugin;") || !strings.Contains(got, "tls") {
		t.Fatalf("v2ray-plugin mapping = %q, %v", got, err)
	}
	if _, err := clashSSPlugin("nope", nil); err == nil {
		t.Fatal("unknown plugin must be rejected")
	}
	if got, err := clashSSPlugin("obfs", map[string]any{"mode": "http", "host": "h", "path": "/p"}); err != nil ||
		!strings.Contains(got, "obfs-uri=/p") {
		t.Fatalf("obfs path mapping = %q, %v", got, err)
	}
	if _, err := clashSSPlugin("v2ray-plugin", map[string]any{"mode": "quic"}); err == nil {
		t.Fatal("v2ray-plugin with a non-websocket mode must be rejected")
	}
}

func TestResolveSubscriptionPayloadFormatOrder(t *testing.T) {
	sip008 := []byte(`{"version":1,"servers":[{"id":"n1","remarks":"r","server":"1.2.3.4","server_port":443,"password":"pw","method":"aes-128-gcm"}]}`)
	clash := []byte("proxies:\n  - {name: c, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}\n")
	plain := []byte("ss://YWVzLTI1Ni1nY206cHc@1.2.3.4:443#plain")

	log := logrus.New()
	log.SetOutput(io.Discard)
	for name, payload := range map[string][]byte{"sip008": sip008, "clash": clash, "plain": plain} {
		links, err := resolveSubscriptionPayload(log, payload)
		if err != nil || len(links) != 1 {
			t.Fatalf("%s: links=%v err=%v", name, links, err)
		}
	}
	if _, err := resolveSubscriptionPayload(log, []byte("garbage")); err == nil ||
		!strings.Contains(err.Error(), "no any node") {
		t.Fatalf("garbage payload: err=%v", err)
	}
}

func TestFetchLinksAcceptsClashYaml(t *testing.T) {
	body := "proxies:\n  - {name: a, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}\n" +
		"  - {name: b, type: vmess, server: 5.6.7.8, port: 443, uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, alterId: 0}\n"
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
		}, nil
	})
	links, err := _fetchLinks("https://example.com/sub", transport, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(links) != 2 {
		t.Fatalf("expected 2 links, got %d: %v", len(links), links)
	}
}

func mustResolve(t *testing.T, proxyYAML string) string {
	t.Helper()
	link, err := resolveOne(t, proxyYAML)
	if err != nil {
		t.Fatalf("convert: %v", err)
	}
	return link
}

func parseVMessJSON(t *testing.T, link string) map[string]any {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(link, "vmess://"))
	if err != nil {
		t.Fatalf("vmess payload is not base64url: %v (link=%s)", err, link)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("vmess payload is not JSON: %v (link=%s)", err, link)
	}
	return m
}

func parseQuery(t *testing.T, link string) url.Values {
	t.Helper()
	u, err := url.Parse(link)
	if err != nil {
		t.Fatalf("parse link %q: %v", link, err)
	}
	return u.Query()
}

func TestResolveSubscriptionAsClashBrokenYAMLIsReported(t *testing.T) {
	// The payload advertises "proxies:" but is truncated: the user must see the
	// YAML error, not the generic "no any node was found".
	_, err := ResolveSubscriptionAsClash(nil, []byte("proxies:\n  - {name: a, type: ss, server: "))
	if err == nil || !strings.Contains(err.Error(), "not valid YAML") {
		t.Fatalf("err=%v, want a YAML parse error", err)
	}
	if errors.Is(err, ErrNotClashSubscription) {
		t.Fatal("a broken Clash config must not be classified as a different format")
	}
	// "proxies" that is not a list is also a broken Clash config.
	if _, err := ResolveSubscriptionAsClash(nil, []byte("proxies: {}\n")); err == nil ||
		!strings.Contains(err.Error(), "not valid YAML") {
		t.Fatalf("proxies:{} err=%v", err)
	}
}

func TestResolveSubscriptionAsClashMarkerToleratesSpaces(t *testing.T) {
	links, err := ResolveSubscriptionAsClash(nil, []byte("proxies :\n  - {name: a, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}\n"))
	if err != nil || len(links) != 1 {
		t.Fatalf("links=%v err=%v", links, err)
	}
}

func TestResolveSubscriptionAsClashKeepsHostHeaderList(t *testing.T) {
	// Clash documents http-opts.headers.Host as a list. Dropping it yields a node
	// that imports but talks to the wrong vhost.
	link := mustResolve(t, `  - {name: "vm-http", type: vmess, server: 1.2.3.4, port: 80,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, alterId: 0,
     network: http, http-opts: {method: GET, path: [/x], headers: {Host: [h.example.com]}}}`)
	m := parseVMessJSON(t, link)
	if m["host"] != "h.example.com" {
		t.Fatalf("Host header list was dropped: %v", m)
	}
	if m["net"] != "tcp" || m["type"] != "http" || m["path"] != "/x" {
		t.Fatalf("http network mapping is wrong: %v", m)
	}
	if property := mustDialLink(t, link); property.Protocol != "vmess" {
		t.Fatalf("protocol=%q", property.Protocol)
	}
}

func TestResolveSubscriptionAsClashHTTPUpgrade(t *testing.T) {
	vmessLink := mustResolve(t, `  - {name: "vm-hu", type: vmess, server: 1.2.3.4, port: 443,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, alterId: 0,
     network: httpupgrade, httpupgrade-opts: {path: /up, host: hu.example.com}}`)
	m := parseVMessJSON(t, vmessLink)
	if m["net"] != "httpupgrade" || m["host"] != "hu.example.com" || m["path"] != "/up" {
		t.Fatalf("vmess httpupgrade mapping is wrong: %v", m)
	}
	if property := mustDialLink(t, vmessLink); property.Protocol != "vmess" {
		t.Fatalf("protocol=%q", property.Protocol)
	}

	vlessLink := mustResolve(t, `  - {name: "vless-hu", type: vless, server: 1.2.3.4, port: 443,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, tls: true, servername: a.example.com,
     network: httpupgrade, httpupgrade-opts: {path: /up, host: hu.example.com}}`)
	q := parseQuery(t, vlessLink)
	if q.Get("type") != "httpupgrade" || q.Get("host") != "hu.example.com" || q.Get("path") != "/up" {
		t.Fatalf("vless httpupgrade mapping is wrong: %v", q)
	}
	if property := mustDialLink(t, vlessLink); property.Protocol != "vless" {
		t.Fatalf("protocol=%q", property.Protocol)
	}
}

func TestResolveSubscriptionAsClashFieldValues(t *testing.T) {
	t.Run("vmess ws tls", func(t *testing.T) {
		link := mustResolve(t, `  - {name: "vm-ws", type: vmess, server: 1.2.3.4, port: 443,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, alterId: 0, tls: true,
     servername: a.example.com, skip-cert-verify: true, alpn: [h2, http/1.1],
     client-fingerprint: chrome,
     network: ws, ws-opts: {path: /ray, headers: {host: a.example.com}}}`)
		m := parseVMessJSON(t, link)
		want := map[string]any{
			"net": "ws", "host": "a.example.com", "path": "/ray",
			"tls": "tls", "sni": "a.example.com", "alpn": "h2,http/1.1",
			"fp": "chrome", "allowInsecure": true,
		}
		for k, v := range want {
			if m[k] != v {
				t.Fatalf("vmess %q=%v, want %v (payload=%v)", k, m[k], v, m)
			}
		}
	})

	t.Run("vless h2", func(t *testing.T) {
		link := mustResolve(t, `  - {name: "v-h2", type: vless, server: 1.2.3.4, port: 443,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, tls: true, servername: a.example.com,
     network: h2, h2-opts: {host: [h2a.example.com, h2b.example.com], path: /h2}}`)
		q := parseQuery(t, link)
		if q.Get("type") != "h2" || q.Get("host") != "h2a.example.com" || q.Get("path") != "/h2" ||
			q.Get("security") != "tls" || q.Get("sni") != "a.example.com" {
			t.Fatalf("vless h2 mapping is wrong: %v", q)
		}
	})

	t.Run("trojan ws", func(t *testing.T) {
		link := mustResolve(t, `  - {name: "tj", type: trojan, server: 1.2.3.4, port: 443,
     password: pw, network: ws, ws-opts: {path: /ws, headers: {Host: a.example.com}}}`)
		q := parseQuery(t, link)
		if q.Get("type") != "ws" || q.Get("path") != "/ws" || q.Get("host") != "a.example.com" {
			t.Fatalf("trojan ws mapping is wrong: %v", q)
		}
	})

	t.Run("hysteria2", func(t *testing.T) {
		link := mustResolve(t, `  - {name: "hy2", type: hysteria2, server: 1.2.3.4, port: 443,
     password: pw, obfs: salamander, obfs-password: opw, up: 30, down: "200 Mbps",
     sni: a.example.com, skip-cert-verify: true, ports: "20000-30000"}`)
		q := parseQuery(t, link)
		want := map[string]string{
			"sni": "a.example.com", "insecure": "1", "obfs": "salamander",
			"obfs-password": "opw", "upmbps": "30", "downmbps": "200",
		}
		for k, v := range want {
			if q.Get(k) != v {
				t.Fatalf("hysteria2 %q=%q, want %q (link=%s)", k, q.Get(k), v, link)
			}
		}
	})

	t.Run("tuic", func(t *testing.T) {
		link := mustResolve(t, `  - {name: "tuic", type: tuic, server: 1.2.3.4, port: 443,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, password: pw, congestion-controller: bbr,
     udp-relay-mode: native, alpn: [h3], sni: a.example.com, skip-cert-verify: true,
     disable-sni: true}`)
		q := parseQuery(t, link)
		want := map[string]string{
			"congestion_control": "bbr", "udp_relay_mode": "native", "alpn": "h3",
			"allow_insecure": "1", "disable_sni": "1",
		}
		for k, v := range want {
			if q.Get(k) != v {
				t.Fatalf("tuic %q=%q, want %q (link=%s)", k, q.Get(k), v, link)
			}
		}
	})

	t.Run("juicity", func(t *testing.T) {
		link := mustResolve(t, `  - {name: "juicity", type: juicity, server: 1.2.3.4, port: 443,
     uuid: 08e4eaa0-6547-3684-8573-8976a7a63c54, password: pw, congestion-controller: cubic,
     pinned-certchain-sha256: pin, skip-cert-verify: true}`)
		q := parseQuery(t, link)
		if q.Get("congestion_control") != "cubic" || q.Get("pinned_certchain_sha256") != "pin" ||
			q.Get("allow_insecure") != "1" {
			t.Fatalf("juicity mapping is wrong: %v", q)
		}
	})

	t.Run("anytls", func(t *testing.T) {
		link := mustResolve(t, `  - {name: "anytls", type: anytls, server: 1.2.3.4, port: 443,
     password: pw, sni: a.example.com, skip-cert-verify: true}`)
		q := parseQuery(t, link)
		if q.Get("sni") != "a.example.com" || q.Get("insecure") != "1" {
			t.Fatalf("anytls mapping is wrong: %v", q)
		}
	})

	t.Run("http tls", func(t *testing.T) {
		link := mustResolve(t, `  - {name: "https", type: http, server: 1.2.3.4, port: 8443,
     tls: true, sni: a.example.com, skip-cert-verify: true}`)
		if !strings.HasPrefix(link, "https://") {
			t.Fatalf("link=%s", link)
		}
		q := parseQuery(t, link)
		if q.Get("sni") != "a.example.com" || q.Get("allowInsecure") != "1" {
			t.Fatalf("https mapping is wrong: %v", q)
		}
	})
}

func TestResolveSubscriptionAsClashErrorIsBounded(t *testing.T) {
	var b strings.Builder
	b.WriteString("proxies:\n")
	for i := 0; i < 6; i++ {
		fmt.Fprintf(&b, "  - {name: bad%d, type: snell, server: 1.2.3.4, port: 443}\n", i)
	}
	_, err := ResolveSubscriptionAsClash(nil, []byte(b.String()))
	if err == nil {
		t.Fatal("expected an aggregated error")
	}
	if !strings.Contains(err.Error(), "and 3 more") {
		t.Fatalf("reasons are not truncated: %v", err)
	}
	if strings.Contains(err.Error(), "bad5") {
		t.Fatalf("error should not list every skipped node: %v", err)
	}
}

func TestResolveSubscriptionAsClashHTTPSAlias(t *testing.T) {
	// "type: https" carries TLS in the type name itself; no explicit tls field.
	// Normalising the type must not turn the node into a plaintext http link.
	link := mustResolve(t, `  - {name: "https-alias", type: https, server: 1.2.3.4, port: 443,
     username: u, password: pw, sni: a.example.com}`)
	if !strings.HasPrefix(link, "https://") {
		t.Fatalf("type: https produced a non-TLS link: %s", link)
	}
	property := mustDialLink(t, link)
	if property.Protocol != "https" {
		t.Fatalf("protocol=%q, want https (link=%s)", property.Protocol, link)
	}

	// type: http without tls must stay plaintext.
	link = mustResolve(t, `  - {name: "http", type: http, server: 1.2.3.4, port: 8080}`)
	if !strings.HasPrefix(link, "http://") {
		t.Fatalf("type: http without tls became TLS: %s", link)
	}
}

func TestResolveSubscriptionAsClashMarkerAcceptsFlowStyle(t *testing.T) {
	for name, payload := range map[string]string{
		"flow unquoted": `{proxies: [{name: a, type: ss, server: 1.2.3.4, port: 443, cipher: aes-256-gcm, password: pw}]}`,
		"flow quoted":   `{"proxies": [{"name": "b", "type": "ss", "server": "1.2.3.4", "port": 443, "cipher": "aes-256-gcm", "password": "pw"}]}`,
		"flow spaced":   `{ "proxies": [ { "name": "c", "type": "ss", "server": "1.2.3.4", "port": 443, "cipher": "aes-256-gcm", "password": "pw" } ] }`,
	} {
		t.Run(name, func(t *testing.T) {
			links, err := ResolveSubscriptionAsClash(nil, []byte(payload))
			if err != nil || len(links) != 1 {
				t.Fatalf("links=%v err=%v", links, err)
			}
			mustDialLink(t, links[0])
		})
	}
}
