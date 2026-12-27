package handlers

import (
	"testing"

	tenancyv1 "buf.build/gen/go/antinvestor/tenancy/protocolbuffers/go/tenancy/v1"
	"google.golang.org/protobuf/types/known/structpb"
)

func partitionWithProps(id, tenantID string, props map[string]any) *tenancyv1.PartitionObject {
	s, _ := structpb.NewStruct(props)
	return &tenancyv1.PartitionObject{Id: id, TenantId: tenantID, Name: id, Properties: s}
}

func TestPartitionPropertyFlags(t *testing.T) {
	root := partitionWithProps("root", "t1", map[string]any{"workspace_selector": true})
	if !partitionUsesWorkspaceSelector(root) {
		t.Fatal("workspace_selector property should enable selection")
	}
	if partitionUsesWorkspaceSelector(partitionWithProps("other", "t1", map[string]any{})) {
		t.Fatal("missing workspace_selector must be false")
	}
	if !partitionIsWorkspace(partitionWithProps("ws", "t1", map[string]any{"workspace": true})) {
		t.Fatal("workspace property should mark a workspace")
	}
	if partitionIsWorkspace(root) {
		t.Fatal("onboarding container is not a workspace")
	}
}

func TestFilterWorkspacePartitionsKeepsSameTenantWorkspaces(t *testing.T) {
	root := partitionWithProps("root", "t1", map[string]any{"workspace_selector": true})
	accesses := []*tenancyv1.AccessObject{
		{Partition: partitionWithProps("z-ws", "t1", map[string]any{"workspace": true})},
		{Partition: partitionWithProps("root", "t1", map[string]any{"workspace": true})},
		{Partition: partitionWithProps("not-ws", "t1", map[string]any{})},
		{Partition: partitionWithProps("foreign", "t2", map[string]any{"workspace": true})},
		{Partition: partitionWithProps("a-ws", "t1", map[string]any{"workspace": true})},
		{Partition: partitionWithProps("a-ws", "t1", map[string]any{"workspace": true})},
	}

	got := filterWorkspacePartitions(root, accesses)
	if len(got) != 2 {
		t.Fatalf("expected 2 workspaces, got %d", len(got))
	}
	if got[0].GetPartition().GetId() != "a-ws" || got[1].GetPartition().GetId() != "z-ws" {
		t.Fatalf("workspaces should be sorted by name/id, got %s, %s",
			got[0].GetPartition().GetId(), got[1].GetPartition().GetId())
	}
}
