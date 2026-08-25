package communityid

import "testing"

func TestFlowV1MatchesOfficialCommunityIDVectors(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name, transport, source, destination, want string
		sourcePort, destinationPort                uint16
	}{
		{"tcp", "tcp", "1.2.3.4", "5.6.7.8", "1:wCb3OG7yAFWelaUydu0D+125CLM=", 1122, 3344},
		{"tcp reverse", "TCP", "5.6.7.8", "1.2.3.4", "1:wCb3OG7yAFWelaUydu0D+125CLM=", 3344, 1122},
		{"udp", "udp", "1.2.3.4", "5.6.7.8", "1:0Mu9InQx6z4ZiCZM/7HXi2WMhOg=", 1122, 3344},
		{"sctp", "sctp", "1.2.3.4", "5.6.7.8", "1:EKt4MsxuyaE6mL+hmrEkQ9csDD8=", 1122, 3344},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			got := FlowV1(test.source, test.destination, test.sourcePort, test.destinationPort, test.transport)
			if got != test.want {
				t.Fatalf("FlowV1() = %q, want official vector %q", got, test.want)
			}
		})
	}
}

func TestFlowV1RejectsIncompleteOrUnsupportedTuples(t *testing.T) {
	t.Parallel()
	for _, got := range []string{
		FlowV1("not-an-ip", "5.6.7.8", 1, 2, "tcp"),
		FlowV1("1.2.3.4", "2001:db8::1", 1, 2, "udp"),
		FlowV1("1.2.3.4", "5.6.7.8", 8, 0, "icmp"),
	} {
		if got != "" {
			t.Fatalf("unsupported tuple received Community ID %q", got)
		}
	}
}
