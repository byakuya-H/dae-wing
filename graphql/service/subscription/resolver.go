/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2023, daeuniverse Organization <team@v2raya.org>
 */

package subscription

import (
	"sort"

	"github.com/daeuniverse/dae-wing/common"
	"github.com/daeuniverse/dae-wing/db"
	"github.com/daeuniverse/dae-wing/graphql/service/node"
	"github.com/graph-gophers/graphql-go"
)

type Resolver struct {
	*db.Subscription
}

func (r *Resolver) ID() graphql.ID {
	return common.EncodeCursor(r.Subscription.ID)
}
func (r *Resolver) UpdatedAt() graphql.Time {
	return graphql.Time{
		Time: r.Subscription.UpdatedAt,
	}
}
func (r *Resolver) Tag() *string {
	return r.Subscription.Tag
}
func (r *Resolver) Link() string {
	return r.Subscription.Link
}
func (r *Resolver) CronExp() string {
	return r.Subscription.CronExp
}
func (r *Resolver) CronEnable() bool {
	return r.Subscription.CronEnable
}
func (r *Resolver) Status() string {
	return r.Subscription.Status
}
func (r *Resolver) Info() string {
	return r.Subscription.Info
}
func (r *Resolver) Nodes(args *struct {
	First *int32
	After *graphql.ID
}) (*node.ConnectionResolver, error) {
	id := common.EncodeCursor(r.Subscription.ID)
	return node.NewConnectionResolver(nil, &id, nil, args.First, args.After)
}

// ProfilePreviewResolver exposes the read-only Clash profile preview built by
// ParseClashProfile. Every list is returned in a stable order so the dashboard
// diff and the tests stay deterministic.
type ProfilePreviewResolver struct {
	summary *ClashProfileSummary
}

func NewProfilePreviewResolver(summary *ClashProfileSummary) *ProfilePreviewResolver {
	return &ProfilePreviewResolver{summary: summary}
}

func (r *ProfilePreviewResolver) Proxies() []*ClashCountResolver {
	return clashCounts(r.summary.Proxies)
}

func (r *ProfilePreviewResolver) Groups() []*ClashCountResolver {
	return clashCounts(r.summary.Groups)
}

func (r *ProfilePreviewResolver) Rules() []*ClashCountResolver {
	return clashCounts(r.summary.Rules)
}

func (r *ProfilePreviewResolver) GroupDrafts() []*ClashGroupDraftResolver {
	out := make([]*ClashGroupDraftResolver, 0, len(r.summary.GroupDrafts))
	for _, draft := range r.summary.GroupDrafts {
		out = append(out, &ClashGroupDraftResolver{draft: draft})
	}
	return out
}

func (r *ProfilePreviewResolver) DNS() *ClashDNSDraftResolver {
	if r.summary.DNS == nil {
		return nil
	}
	return &ClashDNSDraftResolver{draft: r.summary.DNS}
}

func (r *ProfilePreviewResolver) Routing() *ClashRoutingDraftResolver {
	if r.summary.Routing == nil {
		return nil
	}
	return &ClashRoutingDraftResolver{draft: r.summary.Routing}
}

func (r *ProfilePreviewResolver) Skipped() []string {
	return nonNilStrings(r.summary.Skipped)
}

func (r *ProfilePreviewResolver) Warnings() []string {
	return nonNilStrings(r.summary.Warnings)
}

// ClashCountResolver is one "type -> count" bucket.
type ClashCountResolver struct {
	key   string
	count int32
}

func (r *ClashCountResolver) Key() string  { return r.key }
func (r *ClashCountResolver) Count() int32 { return r.count }

func clashCounts(counts map[string]int) []*ClashCountResolver {
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make([]*ClashCountResolver, 0, len(keys))
	for _, key := range keys {
		out = append(out, &ClashCountResolver{key: key, count: int32(counts[key])})
	}
	return out
}

// ClashGroupDraftResolver exposes one mapped proxy-group.
type ClashGroupDraftResolver struct {
	draft *ClashGroupDraft
}

func (r *ClashGroupDraftResolver) Name() string       { return r.draft.Name }
func (r *ClashGroupDraftResolver) Policy() string     { return r.draft.Policy }
func (r *ClashGroupDraftResolver) MemberCount() int32 { return int32(r.draft.MemberCount) }
func (r *ClashGroupDraftResolver) Members() []string  { return nonNilStrings(r.draft.Members) }
func (r *ClashGroupDraftResolver) Regex() string      { return r.draft.Regex }
func (r *ClashGroupDraftResolver) Skipped() []string  { return nonNilStrings(r.draft.Skipped) }
func (r *ClashGroupDraftResolver) Warnings() []string { return nonNilStrings(r.draft.Warnings) }

// ClashDNSDraftResolver exposes the generated dns body and its coverage.
type ClashDNSDraftResolver struct {
	draft *ClashDNSDraft
}

func (r *ClashDNSDraftResolver) Body() string         { return r.draft.Body }
func (r *ClashDNSDraftResolver) Upstreams() []string  { return nonNilStrings(r.draft.Upstreams) }
func (r *ClashDNSDraftResolver) PolicyRules() int32   { return int32(r.draft.PolicyRules) }
func (r *ClashDNSDraftResolver) InternalRules() int32 { return int32(r.draft.InternalRules) }
func (r *ClashDNSDraftResolver) Skipped() []string    { return nonNilStrings(r.draft.Skipped) }
func (r *ClashDNSDraftResolver) Warnings() []string   { return nonNilStrings(r.draft.Warnings) }

// ClashRoutingDraftResolver exposes the generated RoutingA body and coverage.
type ClashRoutingDraftResolver struct {
	draft *ClashRoutingDraft
}

func (r *ClashRoutingDraftResolver) Body() string   { return r.draft.Body }
func (r *ClashRoutingDraftResolver) Total() int32   { return int32(r.draft.Total) }
func (r *ClashRoutingDraftResolver) Matched() int32 { return int32(r.draft.Matched) }
func (r *ClashRoutingDraftResolver) Targets() []*ClashCountResolver {
	return clashCounts(r.draft.Targets)
}
func (r *ClashRoutingDraftResolver) Skipped() []string  { return nonNilStrings(r.draft.Skipped) }
func (r *ClashRoutingDraftResolver) Warnings() []string { return nonNilStrings(r.draft.Warnings) }

// nonNilStrings keeps GraphQL lists non-null when the Go slice is nil.
func nonNilStrings(values []string) []string {
	if values == nil {
		return []string{}
	}
	return values
}
