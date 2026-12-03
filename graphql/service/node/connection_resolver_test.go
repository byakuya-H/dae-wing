package node

import (
	"context"
	"testing"

	"github.com/daeuniverse/dae-wing/common"
	"github.com/daeuniverse/dae-wing/db"
)

func TestConnectionResolverIncludeSubscriptionNodes(t *testing.T) {
	if err := db.InitDatabase(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	d := db.DB(ctx)

	sub := db.Subscription{Link: "https://example.com/sub", Tag: strPtr("sub")}
	if err := d.Create(&sub).Error; err != nil {
		t.Fatal(err)
	}
	standalone := db.Node{Link: "socks5://127.0.0.1:1080", Name: "manual", Address: "127.0.0.1:1080", Protocol: "socks5"}
	owned := db.Node{Link: "socks5://127.0.0.1:1081", Name: "imported", Address: "127.0.0.1:1081", Protocol: "socks5", SubscriptionID: &sub.ID}
	for _, n := range []db.Node{standalone, owned} {
		n := n
		if err := d.Create(&n).Error; err != nil {
			t.Fatal(err)
		}
	}

	count := func(r *ConnectionResolver, err error) int {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		n, err := r.TotalCount()
		if err != nil {
			t.Fatal(err)
		}
		return int(n)
	}

	if got := count(NewConnectionResolver(nil, nil, nil, nil, nil)); got != 1 {
		t.Fatalf("default should only list standalone nodes, got %d", got)
	}
	include := true
	if got := count(NewConnectionResolver(nil, nil, &include, nil, nil)); got != 2 {
		t.Fatalf("includeSubscriptionNodes should list both, got %d", got)
	}
	subCursor := common.EncodeCursor(sub.ID)
	if got := count(NewConnectionResolver(nil, &subCursor, &include, nil, nil)); got != 1 {
		t.Fatalf("subscriptionId filter should list one node, got %d", got)
	}
}

func strPtr(s string) *string { return &s }
