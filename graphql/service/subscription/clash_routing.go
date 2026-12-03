/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2023, daeuniverse Organization <team@v2raya.org>
 */

package subscription

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/daeuniverse/dae-wing/dae"
)

// Phase 4 of "import the whole Clash profile": turn the Clash `rules` list into
// a dae RoutingA draft plus a coverage report. Nothing is created here; the
// dashboard shows the draft and asks the user before calling createRouting.
//
// Group references are emitted as dae-safe identifiers (see
// sanitizeRoutingTarget). The subscription tag is deliberately not applied
// here: the dashboard knows the tag only after import, and it rewrites the
// targets when it creates the routing config, using the same sanitizer.
type ClashRoutingDraft struct {
	// Body is the RoutingA body (without the surrounding `routing { ... }`),
	// ready to be passed to createRouting. Empty when nothing could be mapped
	// or when the generated text did not validate.
	Body string `json:"body"`
	// Total counts every rule in the Clash config, Matched the rules that made
	// it into Body (fallback included).
	Total   int `json:"total"`
	Matched int `json:"matched"`
	// Targets counts how many rules point at each target identifier.
	Targets map[string]int `json:"targets,omitempty"`
	// Skipped / Warnings are user-facing aggregates, not one entry per rule.
	Skipped  []string `json:"skipped,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// maxClashRoutingDraftRules bounds the generated draft so a pathological
// profile cannot blow up the GraphQL response.
const maxClashRoutingDraftRules = 50_000

// sanitizeRoutingTarget converts a Clash group name into an identifier dae
// accepts (common.ValidateId: ^[a-zA-Z_][-a-zA-Z0-9_/\^*+.=@$!#%]*$). It must
// stay in sync with daeGroupName() in apps/web/src/pages/Orchestrate/Subscription.tsx.
func sanitizeRoutingTarget(name string) string {
	var b strings.Builder
	lastUnderscore := false
	for _, r := range name {
		ok := r == '_' || r == '-' || r == '/' || r == '\\' || r == '^' || r == '*' ||
			r == '+' || r == '.' || r == '=' || r == '@' || r == '$' || r == '!' ||
			r == '#' || r == '%' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9')
		if !ok {
			if !lastUnderscore {
				b.WriteByte('_')
				lastUnderscore = true
			}
			continue
		}
		lastUnderscore = false
		b.WriteRune(r)
	}
	out := strings.Trim(b.String(), "_")
	if out == "" {
		return "group"
	}
	if !(out[0] == '_' || (out[0] >= 'a' && out[0] <= 'z') || (out[0] >= 'A' && out[0] <= 'Z')) {
		return "g_" + out
	}
	return out
}

// builtinRoutingTargets maps the Clash pseudo-targets onto dae's built-ins.
func builtinRoutingTarget(target string) (string, bool) {
	switch strings.ToUpper(strings.TrimSpace(target)) {
	case "DIRECT":
		return "direct", true
	case "REJECT", "REJECT-DROP":
		return "block", true
	case "PROXY", "GLOBAL":
		return "proxy", true
	}
	return "", false
}

// clashRuleExpr converts a Clash rule matcher into a RoutingA expression.
// ok is false for rule types dae cannot express (rule sets, scripts, ...).
func clashRuleExpr(kind, value string) (expr string, ok bool) {
	value = strings.TrimSpace(value)
	switch kind {
	case "DOMAIN":
		return fmt.Sprintf("domain(full: %s)", routingArg(value)), value != ""
	case "DOMAIN-SUFFIX":
		return fmt.Sprintf("domain(suffix: %s)", routingArg(value)), value != ""
	case "DOMAIN-KEYWORD":
		return fmt.Sprintf("domain(keyword: %s)", routingArg(value)), value != ""
	case "DOMAIN-REGEX":
		return fmt.Sprintf("domain(regex: %s)", routingArg(value)), value != ""
	case "GEOIP":
		return fmt.Sprintf("dip(geoip: %s)", routingArg(value)), value != ""
	case "IP-CIDR", "IP-CIDR6":
		return fmt.Sprintf("dip(%s)", routingArg(value)), value != ""
	case "SRC-IP-CIDR", "SRC-IP-CIDR6":
		return fmt.Sprintf("sip(%s)", routingArg(value)), value != ""
	case "DST-PORT":
		return fmt.Sprintf("dport(%s)", routingArg(value)), value != ""
	case "SRC-PORT":
		return fmt.Sprintf("sport(%s)", routingArg(value)), value != ""
	case "PROCESS-NAME":
		return fmt.Sprintf("pname(%s)", routingArg(value)), value != ""
	case "PROTOCOL":
		proto := strings.ToLower(value)
		if proto == "tcp" || proto == "udp" {
			return fmt.Sprintf("l4proto(%s)", proto), true
		}
		return "", false
	}
	return "", false
}

// routingArg quotes a RoutingA argument only when it would not parse bare.
// ':' is deliberately not bare-safe: an unquoted IPv6 CIDR such as
// 2001:67c:4e8::/48 makes the RoutingA lexer fail ("no viable alternative").
var routingBareArg = regexp.MustCompile(`^[a-zA-Z0-9_./*@-]+$`)

func routingArg(value string) string {
	if routingBareArg.MatchString(value) {
		return value
	}
	return "'" + strings.ReplaceAll(value, "'", "\\'") + "'"
}

// buildClashRoutingDraft maps the Clash rules onto a RoutingA draft.
// groupNames are the proxy-groups defined by the same profile; rules pointing
// anywhere else are reported, because those targets must already exist in dae.
func buildClashRoutingDraft(rules []string, groupNames []string) *ClashRoutingDraft {
	draft := &ClashRoutingDraft{
		Total:   len(rules),
		Targets: map[string]int{},
	}
	if len(rules) == 0 {
		return draft
	}
	if len(rules) > maxClashRoutingDraftRules {
		draft.Warnings = append(draft.Warnings,
			fmt.Sprintf("only the first %d of %d rules are drafted", maxClashRoutingDraftRules, len(rules)))
		rules = rules[:maxClashRoutingDraftRules]
	}

	defined := make(map[string]struct{}, len(groupNames))
	for _, name := range groupNames {
		defined[sanitizeRoutingTarget(name)] = struct{}{}
	}

	var b strings.Builder
	var skipped []string
	skippedByKind := map[string]int{}
	noResolve := 0
	undefinedTargets := map[string]int{}
	matchRules := 0

	for _, raw := range rules {
		fields := strings.Split(raw, ",")
		if len(fields) < 2 {
			skippedByKind["malformed"]++
			continue
		}
		kind := strings.ToUpper(strings.TrimSpace(fields[0]))
		if kind == "MATCH" {
			// MATCH has no value: "MATCH,<target>".
			fields = append([]string{"MATCH", ""}, fields[1:]...)
		}
		if len(fields) < 3 {
			skippedByKind["malformed"]++
			continue
		}
		value := strings.TrimSpace(fields[1])
		targetRaw := strings.TrimSpace(fields[2])
		for _, extra := range fields[3:] {
			if strings.EqualFold(strings.TrimSpace(extra), "no-resolve") {
				noResolve++
			}
		}
		if targetRaw == "" {
			skippedByKind["missing target"]++
			continue
		}

		target, builtin := builtinRoutingTarget(targetRaw)
		if !builtin {
			target = sanitizeRoutingTarget(targetRaw)
		}

		if kind == "MATCH" {
			matchRules++
			fmt.Fprintf(&b, "fallback: %s\n", target)
			draft.Matched++
			draft.Targets[target]++
			continue
		}

		expr, ok := clashRuleExpr(kind, value)
		if !ok {
			skippedByKind[strings.ToLower(kind)]++
			continue
		}
		fmt.Fprintf(&b, "%s -> %s\n", expr, target)
		draft.Matched++
		draft.Targets[target]++
		if !builtin {
			if _, ok := defined[target]; !ok {
				undefinedTargets[target]++
			}
		}
	}

	for kind, count := range skippedByKind {
		skipped = append(skipped, fmt.Sprintf("%d × %s", count, kind))
	}
	sort.Strings(skipped)
	draft.Skipped = skipped
	if len(skipped) > 0 {
		draft.Warnings = append(draft.Warnings,
			"unsupported rule types are not drafted: "+summarizeSkipReasons(skipped))
	}
	if noResolve > 0 {
		draft.Warnings = append(draft.Warnings,
			fmt.Sprintf("%d rule(s) used no-resolve, which dae does not need and is dropped", noResolve))
	}
	if matchRules > 1 {
		draft.Warnings = append(draft.Warnings,
			fmt.Sprintf("%d MATCH rules found; only the last one takes effect", matchRules))
	}
	if len(undefinedTargets) > 0 {
		names := make([]string, 0, len(undefinedTargets))
		for name := range undefinedTargets {
			names = append(names, name)
		}
		sort.Strings(names)
		draft.Warnings = append(draft.Warnings,
			"these targets come from the Clash profile and must exist as dae groups: "+
				summarizeSkipReasons(names))
	}

	if b.Len() == 0 {
		draft.Skipped = append(draft.Skipped, "no rule could be mapped to RoutingA")
		return draft
	}

	body := b.String()
	// Validate with the same parser createRouting uses. Referenced groups are
	// declared as empty stubs so parsing succeeds before the user creates them;
	// dae only requires a group to be non-empty when a config is run.
	var wrapped strings.Builder
	if len(draft.Targets) > 0 {
		wrapped.WriteString("group {\n")
		targets := make([]string, 0, len(draft.Targets))
		for target := range draft.Targets {
			if _, builtin := builtinRoutingTarget(target); builtin {
				continue
			}
			if target == "direct" || target == "block" || target == "proxy" {
				continue
			}
			targets = append(targets, target)
		}
		sort.Strings(targets)
		for _, target := range targets {
			fmt.Fprintf(&wrapped, "  %s { policy: min_avg10 }\n", target)
		}
		wrapped.WriteString("}\n")
	}
	wrapped.WriteString("routing {\n" + body + "}")
	text := wrapped.String()
	if _, err := dae.ParseConfig(nil, &text, nil); err != nil {
		draft.Skipped = append(draft.Skipped,
			fmt.Sprintf("generated routing config failed validation: %v", err))
		return draft
	}
	draft.Body = body
	return draft
}
