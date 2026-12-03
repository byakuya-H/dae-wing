/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2023, daeuniverse Organization <team@v2raya.org>
 */

package subscription

func Schema() (string, error) {
	return `
type Subscription {
	id: ID!
	updatedAt: Time!
	tag: String
	link: String!
	cronExp: String!
	cronEnable: Boolean!
	status: String!
	info: String!
	nodes(first: Int, after: ID): NodesConnection!
}

# ClashCount is one "type -> how many" bucket of a Clash profile preview.
type ClashCount {
	key: String!
	count: Int!
}

# ClashDNSDraft is the dns { ... } body generated from a Clash dns block.
# body is empty when nothing could be mapped or the draft did not validate.
type ClashDNSDraft {
	body: String!
	upstreams: [String!]!
	policyRules: Int!
	internalRules: Int!
	skipped: [String!]!
	warnings: [String!]!
}

# ClashGroupDraft is one Clash proxy-group mapped onto a daed group.
type ClashGroupDraft {
	name: String!
	policy: String!
	memberCount: Int!
	members: [String!]!
	regex: String!
	skipped: [String!]!
	warnings: [String!]!
}

# ClashRoutingDraft is the RoutingA draft generated from the Clash rules.
# body is empty when nothing could be mapped or the draft did not validate.
type ClashRoutingDraft {
	body: String!
	total: Int!
	matched: Int!
	targets: [ClashCount!]!
	skipped: [String!]!
	warnings: [String!]!
}

# ClashProfilePreview is a read-only summary of a Clash/Mihomo subscription.
# Nothing is persisted; it only tells the dashboard what could be imported.
type ClashProfilePreview {
	proxies: [ClashCount!]!
	groups: [ClashCount!]!
	rules: [ClashCount!]!
	groupDrafts: [ClashGroupDraft!]!
	dns: ClashDNSDraft
	routing: ClashRoutingDraft
	skipped: [String!]!
	warnings: [String!]!
}
`, nil
}
