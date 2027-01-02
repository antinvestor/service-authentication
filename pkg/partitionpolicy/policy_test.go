package partitionpolicy

import "testing"

func TestInvitationOnlyTradeflowWorkspaces(t *testing.T) {
	cases := []struct {
		name  string
		props map[string]any
		want  bool
	}{
		{name: "business product", props: map[string]any{"product": "tradeflow"}, want: true},
		{name: "business kind", props: map[string]any{"kind": "tradeflow_business"}, want: true},
		{name: "branch kind", props: map[string]any{"kind": "tradeflow_branch"}, want: true},
		{name: "other product", props: map[string]any{"product": "stawicv", "kind": "hire_workspace"}, want: false},
		{name: "empty", props: nil, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := InvitationOnly(tc.props); got != tc.want {
				t.Fatalf("InvitationOnly(%v) = %v, want %v", tc.props, got, tc.want)
			}
		})
	}
}

func TestAllowAutoAccessForcedOffForInvitationOnly(t *testing.T) {
	props := map[string]any{"product": "tradeflow", PropertyAllowAutoAccess: true}
	if !InvitationOnly(props) {
		t.Fatal("tradeflow workspace must be invitation-only")
	}
}
