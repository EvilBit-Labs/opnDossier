// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package opnsense

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Test constants for commonly repeated string literals.
const (
	floatingYes   = "yes"            // OPNsense XML value indicating a floating firewall rule
	testWAN       = "wan"            // Common test interface name
	testInet      = "inet"           // IPv4 protocol family
	testTCP       = "tcp"            // TCP protocol
	testPortRange = "1024-65535"     // Common ephemeral port range
	testAdminUser = "admin@10.0.0.1" // Test admin username for NAT rule tests
)

// newTestIDs creates an IDS with the given general field values for testing.
func newTestIDs(opts func(ids *IDS)) *IDS {
	ids := &IDS{}
	opts(ids)
	return ids
}

//nolint:dupl // Source/Destination IsAny tests are structurally similar by design
func TestSource_IsAny(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		src  Source
		want bool
	}{
		{name: "nil any", src: Source{}, want: false},
		{name: "empty string any", src: Source{Any: new("")}, want: true},
		{name: "non-empty any", src: Source{Any: new("1")}, want: true},
		{name: "network only", src: Source{Network: "lan"}, want: false},
		{name: "address only", src: Source{Address: "192.168.1.0/24"}, want: false},
		{name: "address with not", src: Source{Address: "10.0.0.0/8", Not: BoolFlag(true)}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.src.IsAny(); got != tt.want {
				t.Errorf("Source.IsAny() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSource_Equal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		a, b Source
		want bool
	}{
		{name: "both zero", a: Source{}, b: Source{}, want: true},
		{name: "both any nil", a: Source{Network: "lan"}, b: Source{Network: "lan"}, want: true},
		{name: "different network", a: Source{Network: "lan"}, b: Source{Network: "wan"}, want: false},
		{name: "one any nil other not", a: Source{}, b: Source{Any: new("")}, want: false},
		{name: "both any present same value", a: Source{Any: new("")}, b: Source{Any: new("")}, want: true},
		{
			name: "both any present different values",
			a:    Source{Any: new("")},
			b:    Source{Any: new("1")},
			want: true,
		},
		{name: "any presence differs", a: Source{Any: new("1")}, b: Source{Network: "lan"}, want: false},
		{name: "same address", a: Source{Address: "192.168.1.0/24"}, b: Source{Address: "192.168.1.0/24"}, want: true},
		{
			name: "different address",
			a:    Source{Address: "192.168.1.0/24"},
			b:    Source{Address: "10.0.0.0/8"},
			want: false,
		},
		{
			name: "same port",
			a:    Source{Network: "lan", Port: "8080"},
			b:    Source{Network: "lan", Port: "8080"},
			want: true,
		},
		{
			name: "different port",
			a:    Source{Network: "lan", Port: "80"},
			b:    Source{Network: "lan", Port: "443"},
			want: false,
		},
		{
			name: "same not flag",
			a:    Source{Network: "lan", Not: BoolFlag(true)},
			b:    Source{Network: "lan", Not: BoolFlag(true)},
			want: true,
		},
		{
			name: "different not flag",
			a:    Source{Network: "lan", Not: BoolFlag(true)},
			b:    Source{Network: "lan"},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.a.Equal(tt.b); got != tt.want {
				t.Errorf("Source.Equal() = %v, want %v", got, tt.want)
			}
		})
	}
}

//nolint:dupl // Source/Destination EffectiveAddress tests are structurally similar by design
func TestSource_EffectiveAddress(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		src  Source
		want string
	}{
		{
			name: "network takes priority",
			src:  Source{Network: "lan", Address: "192.168.1.0/24", Any: new("")},
			want: "lan",
		},
		{
			name: "address when no network",
			src:  Source{Address: "192.168.1.0/24", Any: new("")},
			want: "192.168.1.0/24",
		},
		{name: "any when no network or address", src: Source{Any: new("")}, want: "any"},
		{name: "empty when nothing set", src: Source{}, want: ""},
		{name: "network only", src: Source{Network: "wan"}, want: "wan"},
		{name: "address only", src: Source{Address: "10.0.0.5"}, want: "10.0.0.5"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.src.EffectiveAddress(); got != tt.want {
				t.Errorf("Source.EffectiveAddress() = %q, want %q", got, tt.want)
			}
		})
	}
}

//nolint:dupl // Source/Destination IsAny tests are structurally similar by design
func TestDestination_IsAny(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		dst  Destination
		want bool
	}{
		{name: "nil any", dst: Destination{}, want: false},
		{name: "empty string any", dst: Destination{Any: new("")}, want: true},
		{name: "non-empty any", dst: Destination{Any: new("1")}, want: true},
		{name: "network only", dst: Destination{Network: "lan"}, want: false},
		{name: "address only", dst: Destination{Address: "10.0.0.1"}, want: false},
		{name: "address with not", dst: Destination{Address: "10.0.0.0/8", Not: BoolFlag(true)}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.dst.IsAny(); got != tt.want {
				t.Errorf("Destination.IsAny() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDestination_Equal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		a, b Destination
		want bool
	}{
		{name: "both zero", a: Destination{}, b: Destination{}, want: true},
		{
			name: "same network and port",
			a:    Destination{Network: "lan", Port: "443"},
			b:    Destination{Network: "lan", Port: "443"},
			want: true,
		},
		{name: "different network", a: Destination{Network: "lan"}, b: Destination{Network: "wan"}, want: false},
		{name: "different port", a: Destination{Port: "80"}, b: Destination{Port: "443"}, want: false},
		{name: "one any nil other not", a: Destination{}, b: Destination{Any: new("")}, want: false},
		{
			name: "both any present same value",
			a:    Destination{Any: new("")},
			b:    Destination{Any: new("")},
			want: true,
		},
		{
			name: "both any present different values",
			a:    Destination{Any: new("")},
			b:    Destination{Any: new("1")},
			want: true,
		},
		{
			name: "any with port match",
			a:    Destination{Any: new(""), Port: "22"},
			b:    Destination{Any: new("1"), Port: "22"},
			want: true,
		},
		{
			name: "any with port mismatch",
			a:    Destination{Any: new(""), Port: "22"},
			b:    Destination{Any: new(""), Port: "80"},
			want: false,
		},
		{
			name: "same address",
			a:    Destination{Address: "192.168.1.0/24", Port: "443"},
			b:    Destination{Address: "192.168.1.0/24", Port: "443"},
			want: true,
		},
		{
			name: "different address",
			a:    Destination{Address: "192.168.1.0/24"},
			b:    Destination{Address: "10.0.0.0/8"},
			want: false,
		},
		{
			name: "same not flag",
			a:    Destination{Network: "lan", Not: BoolFlag(true)},
			b:    Destination{Network: "lan", Not: BoolFlag(true)},
			want: true,
		},
		{
			name: "different not flag",
			a:    Destination{Network: "lan", Not: BoolFlag(true)},
			b:    Destination{Network: "lan"},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.a.Equal(tt.b); got != tt.want {
				t.Errorf("Destination.Equal() = %v, want %v", got, tt.want)
			}
		})
	}
}

//nolint:dupl // Source/Destination EffectiveAddress tests are structurally similar by design
func TestDestination_EffectiveAddress(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		dst  Destination
		want string
	}{
		{
			name: "network takes priority",
			dst:  Destination{Network: "lan", Address: "192.168.1.0/24", Any: new("")},
			want: "lan",
		},
		{
			name: "address when no network",
			dst:  Destination{Address: "192.168.1.0/24", Any: new("")},
			want: "192.168.1.0/24",
		},
		{name: "any when no network or address", dst: Destination{Any: new("")}, want: "any"},
		{name: "empty when nothing set", dst: Destination{}, want: ""},
		{name: "network only", dst: Destination{Network: "wan"}, want: "wan"},
		{name: "address only", dst: Destination{Address: "10.0.0.5"}, want: "10.0.0.5"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := tt.dst.EffectiveAddress(); got != tt.want {
				t.Errorf("Destination.EffectiveAddress() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIDS_IsEnabled(t *testing.T) {
	tests := []struct {
		name string
		ids  *IDS
		want bool
	}{
		{
			name: "nil IDS",
			ids:  nil,
			want: false,
		},
		{
			name: "enabled",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Enabled = "1" }),
			want: true,
		},
		{
			name: "disabled",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Enabled = "0" }),
			want: false,
		},
		{
			name: "empty",
			ids:  &IDS{},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ids.IsEnabled(); got != tt.want {
				t.Errorf("IDS.IsEnabled() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIDS_IsIPSMode(t *testing.T) {
	tests := []struct {
		name string
		ids  *IDS
		want bool
	}{
		{
			name: "nil IDS",
			ids:  nil,
			want: false,
		},
		{
			name: "IPS mode enabled",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Ips = "1" }),
			want: true,
		},
		{
			name: "IPS mode disabled",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Ips = "0" }),
			want: false,
		},
		{
			name: "netmap mode",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Mode = "netmap" }),
			want: true,
		},
		{
			name: "divert mode",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Mode = "divert" }),
			want: true,
		},
		{
			name: "pcap mode",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Mode = "pcap" }),
			want: false,
		},
		{
			name: "unrecognized mode runs pcap",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Mode = "NETMAP" }),
			want: false,
		},
		{
			name: "mode wins over a leftover ips",
			ids: newTestIDs(func(ids *IDS) {
				ids.General.Mode = "pcap"
				ids.General.Ips = "1"
			}),
			want: false,
		},
		{
			name: "empty",
			ids:  &IDS{},
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ids.IsIPSMode(); got != tt.want {
				t.Errorf("IDS.IsIPSMode() = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestIDS_IsIPSMode_ModelVersion pins which of <ips> and <mode> IsIPSMode
// reads at each model version: <ips> up to 1.1.1, <mode> from 1.1.2.
func TestIDS_IsIPSMode_ModelVersion(t *testing.T) {
	tests := []struct {
		name    string
		version string
		mode    string
		ips     string
		want    bool
	}{
		{name: "ips on the last model that reads it", version: "1.1.1", ips: "1", want: true},
		{name: "ips ignored from model 1.1.2", version: "1.1.2", ips: "1", want: false},
		{name: "model versions compare as numbers", version: "1.1.10", ips: "1", want: false},
		{name: "ips ignored on a version that does not parse", version: "1.1.x", ips: "1", want: false},
		{name: "netmap ignored on a model that predates mode", version: "1.1.1", mode: "netmap", ips: "0", want: false},
		{name: "divert ignored on a model that predates mode", version: "1.0.0", mode: "divert", want: false},
		{
			name:    "ips wins over pcap on a model that predates mode",
			version: "1.1.1",
			mode:    "pcap",
			ips:     "1",
			want:    true,
		},
		{name: "mode wins over ips from model 1.1.2", version: "1.1.2", mode: "pcap", ips: "1", want: false},
		{name: "netmap read from model 1.1.2", version: "1.1.2", mode: "netmap", want: true},
		{name: "netmap read on a version that does not parse", version: "1.1.x", mode: "netmap", want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ids := newTestIDs(func(ids *IDS) {
				ids.Version = tt.version
				ids.General.Mode = tt.mode
				ids.General.Ips = tt.ips
			})
			if got := ids.IsIPSMode(); got != tt.want {
				t.Errorf("IDS.IsIPSMode() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIDS_PredatesModeOption(t *testing.T) {
	tests := []struct {
		name string
		ids  *IDS
		want bool
	}{
		{name: "nil IDS", ids: nil, want: false},
		{name: "no version", ids: &IDS{}, want: false},
		{name: "first model", ids: &IDS{Version: "1.0.0"}, want: true},
		{name: "last model without mode", ids: &IDS{Version: "1.1.1"}, want: true},
		{name: "first model with mode", ids: &IDS{Version: "1.1.2"}, want: false},
		{name: "later patch compares as a number", ids: &IDS{Version: "1.1.10"}, want: false},
		{name: "later minor", ids: &IDS{Version: "1.2.0"}, want: false},
		{name: "version that does not parse", ids: &IDS{Version: "1.1.x"}, want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ids.PredatesModeOption(); got != tt.want {
				t.Errorf("IDS.PredatesModeOption() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIDS_IsDivertMode(t *testing.T) {
	withMode := func(version, mode string) *IDS {
		ids := &IDS{Version: version}
		ids.General.Mode = mode

		return ids
	}

	tests := []struct {
		name string
		ids  *IDS
		want bool
	}{
		{name: "nil IDS", ids: nil, want: false},
		{name: "first model with mode", ids: withMode("1.1.2", "divert"), want: true},
		{name: "no version reads mode", ids: withMode("", "divert"), want: true},
		{name: "version that does not parse reads mode", ids: withMode("1.1.x", "divert"), want: true},
		{name: "model that predates mode", ids: withMode("1.1.1", "divert"), want: false},
		{name: "netmap", ids: withMode("1.1.2", "netmap"), want: false},
		{name: "pcap", ids: withMode("1.1.2", "pcap"), want: false},
		{name: "no mode", ids: withMode("1.1.2", ""), want: false},
		{name: "comparison is case-sensitive", ids: withMode("1.1.2", "DIVERT"), want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ids.IsDivertMode(); got != tt.want {
				t.Errorf("IDS.IsDivertMode() = %v, want %v", got, tt.want)
			}
		})
	}
}

// idsFixtureElement returns the <IDS> element of a config OPNsense wrote, with
// the given model version and with element in the place of <ips>. No fixture
// carries model 1.1.2, so that shape is this one rewritten the way the vendor's
// M1_1_2 migration writes it: the version goes up and <mode> sits where <ips>
// was (GOTCHAS 3.7).
func idsFixtureElement(t *testing.T, version, element string) string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(testdataDir(), "sample.config.5.xml"))
	if err != nil {
		t.Fatalf("os.ReadFile() error = %v", err)
	}

	const shippedRoot = `<IDS version="1.1.0">`
	config := string(data)
	start, end := strings.Index(config, shippedRoot), strings.Index(config, "</IDS>")
	if start < 0 || end < start {
		t.Fatalf("fixture has no %s element", shippedRoot)
	}

	return strings.NewReplacer(
		shippedRoot, `<IDS version="`+version+`">`,
		"<ips>0</ips>", element,
	).Replace(config[start : end+len("</IDS>")])
}

// TestIDS_ModeElements_XMLRoundTrip pins what IsIPSMode reads (standards.md
// "Adding New XML Fields" step 3): the version attribute, <ips> and <mode>. The
// XML starts from a fixture rather than a populated struct, because a struct
// marshaled and read back under a wrong tag still comes back equal. A string
// field cannot tell absent from empty (GOTCHAS 3.2), so neither <mode/> nor the
// empty element a marshal writes for a missing one changes the answer.
func TestIDS_ModeElements_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		version     string
		element     string
		wantIps     string
		wantMode    string
		wantElement string
		wantIPSMode bool
	}{
		{
			name:        "model 1.1.0 as shipped",
			version:     "1.1.0",
			element:     "<ips>0</ips>",
			wantIps:     "0",
			wantElement: "<ips>0</ips>",
		},
		{
			name:        "ips on the last model that reads it",
			version:     "1.1.1",
			element:     "<ips>1</ips>",
			wantIps:     "1",
			wantElement: "<ips>1</ips>",
			wantIPSMode: true,
		},
		{
			name:        "migrated with ips off",
			version:     "1.1.2",
			element:     "<mode>pcap</mode>",
			wantMode:    "pcap",
			wantElement: "<mode>pcap</mode>",
		},
		{
			name:        "migrated with ips on",
			version:     "1.1.2",
			element:     "<mode>netmap</mode>",
			wantMode:    "netmap",
			wantElement: "<mode>netmap</mode>",
			wantIPSMode: true,
		},
		{
			name:        "divert selected on model 1.1.2",
			version:     "1.1.2",
			element:     "<mode>divert</mode>",
			wantMode:    "divert",
			wantElement: "<mode>divert</mode>",
			wantIPSMode: true,
		},
		{
			name:        "empty mode runs pcap",
			version:     "1.1.2",
			element:     "<mode/>",
			wantElement: "<mode></mode>",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got IDS
			if err := xml.Unmarshal([]byte(idsFixtureElement(t, tt.version, tt.element)), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if got.Version != tt.version {
				t.Errorf("Version = %q, want %q", got.Version, tt.version)
			}
			if got.General.Ips != tt.wantIps {
				t.Errorf("General.Ips = %q, want %q", got.General.Ips, tt.wantIps)
			}
			if got.General.Mode != tt.wantMode {
				t.Errorf("General.Mode = %q, want %q", got.General.Mode, tt.wantMode)
			}

			marshaled, err := xml.Marshal(&got)
			if err != nil {
				t.Fatalf("xml.Marshal() error = %v", err)
			}
			marshaledStr := string(marshaled)

			for _, elem := range []string{`<IDS version="` + tt.version + `">`, tt.wantElement} {
				if !strings.Contains(marshaledStr, elem) {
					t.Errorf("marshaled XML %q does not contain expected element %q", marshaledStr, elem)
				}
			}

			var roundTripped IDS
			if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
				t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
			}
			if roundTripped != got {
				t.Errorf("round-trip result = %+v, want %+v", roundTripped, got)
			}
			if result := roundTripped.IsIPSMode(); result != tt.wantIPSMode {
				t.Errorf("round-tripped IsIPSMode() = %v, want %v", result, tt.wantIPSMode)
			}
		})
	}
}

func TestIDS_GetMonitoredInterfaces(t *testing.T) {
	tests := []struct {
		name string
		ids  *IDS
		want []string
	}{
		{
			name: "nil IDS",
			ids:  nil,
			want: nil,
		},
		{
			name: "single interface",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Interfaces = "wan" }),
			want: []string{"wan"},
		},
		{
			name: "multiple interfaces",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Interfaces = "wan,lan,opt1" }),
			want: []string{"wan", "lan", "opt1"},
		},
		{
			name: "interfaces with spaces",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Interfaces = "wan, lan, opt1" }),
			want: []string{"wan", "lan", "opt1"},
		},
		{
			name: "empty string",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Interfaces = "" }),
			want: nil,
		},
		{
			name: "empty IDS",
			ids:  &IDS{},
			want: nil,
		},
		{
			name: "leading comma",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Interfaces = ",wan,lan" }),
			want: []string{"wan", "lan"},
		},
		{
			name: "trailing comma",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Interfaces = "wan,lan," }),
			want: []string{"wan", "lan"},
		},
		{
			name: "double comma",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Interfaces = "wan,,lan" }),
			want: []string{"wan", "lan"},
		},
		{
			name: "only commas",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Interfaces = ",,," }),
			want: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.ids.GetMonitoredInterfaces()
			if len(got) != len(tt.want) {
				t.Errorf("IDS.GetMonitoredInterfaces() length = %d, want %d", len(got), len(tt.want))
				return
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("IDS.GetMonitoredInterfaces()[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestIDS_GetHomeNetworks(t *testing.T) {
	tests := []struct {
		name string
		ids  *IDS
		want []string
	}{
		{
			name: "nil IDS",
			ids:  nil,
			want: nil,
		},
		{
			name: "single network",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Homenet = "192.168.1.0/24" }),
			want: []string{"192.168.1.0/24"},
		},
		{
			name: "multiple networks",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Homenet = "192.168.1.0/24,10.0.0.0/8,172.16.0.0/12" }),
			want: []string{"192.168.1.0/24", "10.0.0.0/8", "172.16.0.0/12"},
		},
		{
			name: "networks with spaces",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Homenet = "192.168.1.0/24, 10.0.0.0/8" }),
			want: []string{"192.168.1.0/24", "10.0.0.0/8"},
		},
		{
			name: "empty string",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Homenet = "" }),
			want: nil,
		},
		{
			name: "leading comma",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Homenet = ",192.168.1.0/24,10.0.0.0/8" }),
			want: []string{"192.168.1.0/24", "10.0.0.0/8"},
		},
		{
			name: "trailing comma",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Homenet = "192.168.1.0/24,10.0.0.0/8," }),
			want: []string{"192.168.1.0/24", "10.0.0.0/8"},
		},
		{
			name: "double comma",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Homenet = "192.168.1.0/24,,10.0.0.0/8" }),
			want: []string{"192.168.1.0/24", "10.0.0.0/8"},
		},
		{
			name: "only commas",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Homenet = ",,," }),
			want: []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.ids.GetHomeNetworks()
			if len(got) != len(tt.want) {
				t.Errorf("IDS.GetHomeNetworks() length = %d, want %d", len(got), len(tt.want))
				return
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("IDS.GetHomeNetworks()[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestIDS_GetDetectionMode(t *testing.T) {
	tests := []struct {
		name string
		ids  *IDS
		want string
	}{
		{
			name: "nil IDS",
			ids:  nil,
			want: "Disabled",
		},
		{
			name: "IPS mode",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Ips = "1" }),
			want: "IPS (Prevention)",
		},
		{
			name: "IDS mode",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Ips = "0" }),
			want: "IDS (Detection Only)",
		},
		{
			name: "netmap mode",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Mode = "netmap" }),
			want: "IPS (Prevention)",
		},
		{
			name: "pcap mode",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Mode = "pcap" }),
			want: "IDS (Detection Only)",
		},
		{
			name: "netmap ignored on a model that predates mode",
			ids: newTestIDs(func(ids *IDS) {
				ids.Version = "1.1.1"
				ids.General.Mode = "netmap"
			}),
			want: "IDS (Detection Only)",
		},
		{
			name: "default IDS mode",
			ids:  &IDS{},
			want: "IDS (Detection Only)",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ids.GetDetectionMode(); got != tt.want {
				t.Errorf("IDS.GetDetectionMode() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestIDS_IsSyslogEnabled(t *testing.T) {
	tests := []struct {
		name string
		ids  *IDS
		want bool
	}{
		{
			name: "nil IDS",
			ids:  nil,
			want: false,
		},
		{
			name: "syslog enabled",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Syslog = "1" }),
			want: true,
		},
		{
			name: "syslog disabled",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Syslog = "0" }),
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ids.IsSyslogEnabled(); got != tt.want {
				t.Errorf("IDS.IsSyslogEnabled() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIDS_IsSyslogEveEnabled(t *testing.T) {
	tests := []struct {
		name string
		ids  *IDS
		want bool
	}{
		{
			name: "nil IDS",
			ids:  nil,
			want: false,
		},
		{
			name: "eve syslog enabled",
			ids:  newTestIDs(func(ids *IDS) { ids.General.SyslogEve = "1" }),
			want: true,
		},
		{
			name: "eve syslog disabled",
			ids:  newTestIDs(func(ids *IDS) { ids.General.SyslogEve = "0" }),
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ids.IsSyslogEveEnabled(); got != tt.want {
				t.Errorf("IDS.IsSyslogEveEnabled() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIDS_IsPromiscuousMode(t *testing.T) {
	tests := []struct {
		name string
		ids  *IDS
		want bool
	}{
		{
			name: "nil IDS",
			ids:  nil,
			want: false,
		},
		{
			name: "promiscuous enabled",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Promisc = "1" }),
			want: true,
		},
		{
			name: "promiscuous disabled",
			ids:  newTestIDs(func(ids *IDS) { ids.General.Promisc = "0" }),
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.ids.IsPromiscuousMode(); got != tt.want {
				t.Errorf("IDS.IsPromiscuousMode() = %v, want %v", got, tt.want)
			}
		})
	}
}

//nolint:dupl // Source/Destination XMLRoundTrip tests are structurally similar by design
func TestSource_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		xml          string
		want         Source
		wantElements []string // substrings expected in marshaled XML
	}{
		{
			name:         "any self-closing",
			xml:          `<source><any/></source>`,
			want:         Source{Any: new("")},
			wantElements: []string{"<any>"},
		},
		{
			name:         "network only",
			xml:          `<source><network>lan</network></source>`,
			want:         Source{Network: "lan"},
			wantElements: []string{"<network>lan</network>"},
		},
		{
			name:         "address IP/CIDR",
			xml:          `<source><address>192.168.1.0/24</address></source>`,
			want:         Source{Address: "192.168.1.0/24"},
			wantElements: []string{"<address>192.168.1.0/24</address>"},
		},
		{
			name:         "address alias",
			xml:          `<source><address>MyAlias</address></source>`,
			want:         Source{Address: "MyAlias"},
			wantElements: []string{"<address>MyAlias</address>"},
		},
		{
			name:         "negated network",
			xml:          `<source><not/><network>lan</network></source>`,
			want:         Source{Network: "lan", Not: BoolFlag(true)},
			wantElements: []string{"<not>", "<network>lan</network>"},
		},
		{
			name:         "network with port",
			xml:          `<source><network>lan</network><port>8080</port></source>`,
			want:         Source{Network: "lan", Port: "8080"},
			wantElements: []string{"<network>lan</network>", "<port>8080</port>"},
		},
		{
			name:         "negated address with port",
			xml:          `<source><not/><address>10.0.0.0/8</address><port>22</port></source>`,
			want:         Source{Address: "10.0.0.0/8", Port: "22", Not: BoolFlag(true)},
			wantElements: []string{"<not>", "<address>10.0.0.0/8</address>", "<port>22</port>"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Unmarshal from input XML and verify
			var got Source
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if !got.Equal(tt.want) {
				t.Errorf("xml.Unmarshal() = %+v, want %+v", got, tt.want)
			}

			// Marshal the expected struct
			marshaled, err := xml.Marshal(tt.want)
			if err != nil {
				t.Fatalf("xml.Marshal() error = %v", err)
			}
			marshaledStr := string(marshaled)

			// Verify expected elements are present in marshaled XML
			for _, elem := range tt.wantElements {
				if !strings.Contains(marshaledStr, elem) {
					t.Errorf("marshaled XML %q does not contain expected element %q", marshaledStr, elem)
				}
			}

			// Unmarshal marshaled XML back and compare
			var roundTripped Source
			if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
				t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
			}
			if !roundTripped.Equal(tt.want) {
				t.Errorf("round-trip result = %+v, want %+v", roundTripped, tt.want)
			}
		})
	}
}

//nolint:dupl // Source/Destination XMLRoundTrip tests are structurally similar by design
func TestDestination_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		xml          string
		want         Destination
		wantElements []string // substrings expected in marshaled XML
	}{
		{
			name:         "any self-closing",
			xml:          `<destination><any/></destination>`,
			want:         Destination{Any: new("")},
			wantElements: []string{"<any>"},
		},
		{
			name:         "network with port",
			xml:          `<destination><network>wan</network><port>443</port></destination>`,
			want:         Destination{Network: "wan", Port: "443"},
			wantElements: []string{"<network>wan</network>", "<port>443</port>"},
		},
		{
			name:         "address IP/CIDR",
			xml:          `<destination><address>10.0.0.1</address></destination>`,
			want:         Destination{Address: "10.0.0.1"},
			wantElements: []string{"<address>10.0.0.1</address>"},
		},
		{
			name:         "any with port range",
			xml:          `<destination><any/><port>8000-9000</port></destination>`,
			want:         Destination{Any: new(""), Port: "8000-9000"},
			wantElements: []string{"<any>", "<port>8000-9000</port>"},
		},
		{
			name:         "negated network with port",
			xml:          `<destination><not/><network>lan</network><port>22</port></destination>`,
			want:         Destination{Network: "lan", Port: "22", Not: BoolFlag(true)},
			wantElements: []string{"<not>", "<network>lan</network>", "<port>22</port>"},
		},
		{
			name:         "address alias",
			xml:          `<destination><address>WebServers</address><port>80</port></destination>`,
			want:         Destination{Address: "WebServers", Port: "80"},
			wantElements: []string{"<address>WebServers</address>", "<port>80</port>"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Unmarshal from input XML and verify
			var got Destination
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if !got.Equal(tt.want) {
				t.Errorf("xml.Unmarshal() = %+v, want %+v", got, tt.want)
			}

			// Marshal the expected struct
			marshaled, err := xml.Marshal(tt.want)
			if err != nil {
				t.Fatalf("xml.Marshal() error = %v", err)
			}
			marshaledStr := string(marshaled)

			// Verify expected elements are present in marshaled XML
			for _, elem := range tt.wantElements {
				if !strings.Contains(marshaledStr, elem) {
					t.Errorf("marshaled XML %q does not contain expected element %q", marshaledStr, elem)
				}
			}

			// Unmarshal marshaled XML back and compare
			var roundTripped Destination
			if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
				t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
			}
			if !roundTripped.Equal(tt.want) {
				t.Errorf("round-trip result = %+v, want %+v", roundTripped, tt.want)
			}
		})
	}
}

func TestRule_BoolFlagFields_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		xml          string
		wantDisabled bool
		wantQuick    bool
		wantLog      BoolFlag
	}{
		{
			name:         "all presence flags set",
			xml:          `<rule><disabled/><quick/><log/></rule>`,
			wantDisabled: true,
			wantQuick:    true,
			wantLog:      true,
		},
		{
			name:         "no presence flags",
			xml:          `<rule></rule>`,
			wantDisabled: false,
			wantQuick:    false,
			wantLog:      false,
		},
		{
			name:         "only disabled",
			xml:          `<rule><disabled/></rule>`,
			wantDisabled: true,
			wantQuick:    false,
			wantLog:      false,
		},
		{
			name:         "only log",
			xml:          `<rule><log/></rule>`,
			wantDisabled: false,
			wantQuick:    false,
			wantLog:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got Rule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if (got.Disabled != nil) != tt.wantDisabled {
				t.Errorf("Disabled element present = %v, want %v", got.Disabled != nil, tt.wantDisabled)
			}
			if (got.Quick != nil) != tt.wantQuick {
				t.Errorf("Quick element present = %v, want %v", got.Quick != nil, tt.wantQuick)
			}
			if got.Log != tt.wantLog {
				t.Errorf("Log = %v, want %v", got.Log, tt.wantLog)
			}
		})
	}
}

func TestRule_NewStringFields_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		xml          string
		wantFloating string
		wantGateway  string
		wantTracker  string
	}{
		{
			name:         "all string fields set",
			xml:          `<rule><floating>yes</floating><gateway>WAN_GW</gateway><tracker>12345</tracker></rule>`,
			wantFloating: floatingYes,
			wantGateway:  "WAN_GW",
			wantTracker:  "12345",
		},
		{
			name:         "no string fields",
			xml:          `<rule></rule>`,
			wantFloating: "",
			wantGateway:  "",
			wantTracker:  "",
		},
		{
			name:         "only gateway",
			xml:          `<rule><gateway>LAN_GW</gateway></rule>`,
			wantFloating: "",
			wantGateway:  "LAN_GW",
			wantTracker:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got Rule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if derefString(got.Floating) != tt.wantFloating {
				t.Errorf("Floating = %q, want %q", derefString(got.Floating), tt.wantFloating)
			}
			if got.Gateway != tt.wantGateway {
				t.Errorf("Gateway = %q, want %q", got.Gateway, tt.wantGateway)
			}
			if got.Tracker != tt.wantTracker {
				t.Errorf("Tracker = %q, want %q", got.Tracker, tt.wantTracker)
			}
		})
	}
}

//nolint:dupl // StateTypeDirection/ICMP tests are structurally similar by design (two string fields each)
func TestRule_StateTypeAndDirection_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		xml           string
		wantStateType string
		wantDirection string
	}{
		{
			name:          "keep state",
			xml:           `<rule><statetype>keep state</statetype></rule>`,
			wantStateType: "keep state",
			wantDirection: "",
		},
		{
			name:          "sloppy state",
			xml:           `<rule><statetype>sloppy state</statetype></rule>`,
			wantStateType: "sloppy state",
			wantDirection: "",
		},
		{
			name:          "synproxy state",
			xml:           `<rule><statetype>synproxy state</statetype></rule>`,
			wantStateType: "synproxy state",
			wantDirection: "",
		},
		{
			name:          "none state",
			xml:           `<rule><statetype>none</statetype></rule>`,
			wantStateType: "none",
			wantDirection: "",
		},
		{
			name:          "empty statetype",
			xml:           `<rule><statetype></statetype></rule>`,
			wantStateType: "",
			wantDirection: "",
		},
		{
			name:          "direction in",
			xml:           `<rule><direction>in</direction></rule>`,
			wantStateType: "",
			wantDirection: "in",
		},
		{
			name:          "direction out",
			xml:           `<rule><direction>out</direction></rule>`,
			wantStateType: "",
			wantDirection: "out",
		},
		{
			name:          "direction any",
			xml:           `<rule><direction>any</direction></rule>`,
			wantStateType: "",
			wantDirection: "any",
		},
		{
			name:          "empty direction",
			xml:           `<rule><direction></direction></rule>`,
			wantStateType: "",
			wantDirection: "",
		},
		{
			name:          "both fields present",
			xml:           `<rule><statetype>keep state</statetype><direction>in</direction></rule>`,
			wantStateType: "keep state",
			wantDirection: "in",
		},
		{
			name:          "statetype without direction",
			xml:           `<rule><statetype>sloppy state</statetype></rule>`,
			wantStateType: "sloppy state",
			wantDirection: "",
		},
		{
			name:          "direction without statetype",
			xml:           `<rule><direction>out</direction></rule>`,
			wantStateType: "",
			wantDirection: "out",
		},
		{
			name:          "neither field present",
			xml:           `<rule></rule>`,
			wantStateType: "",
			wantDirection: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Unmarshal and verify field values
			var got Rule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if got.StateType != tt.wantStateType {
				t.Errorf("StateType = %q, want %q", got.StateType, tt.wantStateType)
			}
			if got.Direction != tt.wantDirection {
				t.Errorf("Direction = %q, want %q", got.Direction, tt.wantDirection)
			}

			// Round-trip: marshal → unmarshal → compare
			marshaled, err := xml.Marshal(got)
			if err != nil {
				t.Fatalf("xml.Marshal() error = %v", err)
			}
			var roundTripped Rule
			if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
				t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
			}
			if roundTripped.StateType != tt.wantStateType {
				t.Errorf("round-trip StateType = %q, want %q", roundTripped.StateType, tt.wantStateType)
			}
			if roundTripped.Direction != tt.wantDirection {
				t.Errorf("round-trip Direction = %q, want %q", roundTripped.Direction, tt.wantDirection)
			}
		})
	}
}

func TestRule_FloatingRules_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		xml          string
		wantFloating string
		wantDir      string
		wantGateway  string
		wantQuick    bool
		wantLog      BoolFlag
		wantTracker  string
		wantState    string
	}{
		{
			name:         "floating in with gateway and quick",
			xml:          `<rule><floating>yes</floating><direction>in</direction><gateway>WAN_GW</gateway><quick/></rule>`,
			wantFloating: floatingYes,
			wantDir:      "in",
			wantGateway:  "WAN_GW",
			wantQuick:    true,
		},
		{
			name:         "floating out no gateway",
			xml:          `<rule><floating>yes</floating><direction>out</direction></rule>`,
			wantFloating: floatingYes,
			wantDir:      "out",
		},
		{
			name:         "floating any with gateway",
			xml:          `<rule><floating>yes</floating><direction>any</direction><gateway>LAN_GW</gateway></rule>`,
			wantFloating: floatingYes,
			wantDir:      "any",
			wantGateway:  "LAN_GW",
		},
		{
			name:         "non-floating with direction and gateway",
			xml:          `<rule><direction>in</direction><gateway>WAN_GW</gateway></rule>`,
			wantFloating: "",
			wantDir:      "in",
			wantGateway:  "WAN_GW",
		},
		{
			name: "floating with all optional fields",
			xml: `<rule><floating>yes</floating><direction>in</direction>` +
				`<gateway>WAN_GW</gateway><tracker>98765</tracker>` +
				`<statetype>keep state</statetype><quick/><log/></rule>`,
			wantFloating: floatingYes,
			wantDir:      "in",
			wantGateway:  "WAN_GW",
			wantQuick:    true,
			wantLog:      true,
			wantTracker:  "98765",
			wantState:    "keep state",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got Rule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			assertFloatingRuleFields(t, "parse", got,
				tt.wantFloating, tt.wantDir, tt.wantGateway, tt.wantTracker, tt.wantState,
				tt.wantQuick, tt.wantLog)

			marshaled, err := xml.Marshal(got)
			if err != nil {
				t.Fatalf("xml.Marshal() error = %v", err)
			}
			var roundTripped Rule
			if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
				t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
			}
			assertFloatingRuleFields(t, "round-trip", roundTripped,
				tt.wantFloating, tt.wantDir, tt.wantGateway, tt.wantTracker, tt.wantState,
				tt.wantQuick, tt.wantLog)
		})
	}
}

// assertFloatingRuleFields is the per-case field-equality check used by
// TestRule_FloatingRules_XMLRoundTrip. Extracting the assertions keeps the
// subtest body's cognitive complexity below gocognit's threshold and makes
// the parse vs round-trip cases share the same expected-field contract.
func assertFloatingRuleFields(
	t *testing.T,
	label string,
	got Rule,
	wantFloating, wantDir, wantGateway, wantTracker, wantState string,
	wantQuick bool,
	wantLog BoolFlag,
) {
	t.Helper()
	if derefString(got.Floating) != wantFloating {
		t.Errorf("%s Floating = %q, want %q", label, derefString(got.Floating), wantFloating)
	}
	if got.Direction != wantDir {
		t.Errorf("%s Direction = %q, want %q", label, got.Direction, wantDir)
	}
	if got.Gateway != wantGateway {
		t.Errorf("%s Gateway = %q, want %q", label, got.Gateway, wantGateway)
	}
	if (got.Quick != nil) != wantQuick {
		t.Errorf("%s Quick element present = %v, want %v", label, got.Quick != nil, wantQuick)
	}
	if got.Log != wantLog {
		t.Errorf("%s Log = %v, want %v", label, got.Log, wantLog)
	}
	if got.Tracker != wantTracker {
		t.Errorf("%s Tracker = %q, want %q", label, got.Tracker, wantTracker)
	}
	if got.StateType != wantState {
		t.Errorf("%s StateType = %q, want %q", label, got.StateType, wantState)
	}
}

//nolint:dupl // Rule/NATRule round-trip test loops are structurally similar by design
func TestRule_RateLimitingFields_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                string
		xml                 string
		wantMaxSrcNodes     string
		wantMaxSrcConn      string
		wantMaxSrcConnRate  string
		wantMaxSrcConnRates string
	}{
		{
			name: "all rate-limiting fields set",
			xml: `<rule>` +
				`<max-src-nodes>100</max-src-nodes>` +
				`<max-src-conn>50</max-src-conn>` +
				`<max-src-conn-rate>10/second</max-src-conn-rate>` +
				`<max-src-conn-rates>15</max-src-conn-rates>` +
				`</rule>`,
			wantMaxSrcNodes:     "100",
			wantMaxSrcConn:      "50",
			wantMaxSrcConnRate:  "10/second",
			wantMaxSrcConnRates: "15",
		},
		{
			name:                "no rate-limiting fields",
			xml:                 `<rule></rule>`,
			wantMaxSrcNodes:     "",
			wantMaxSrcConn:      "",
			wantMaxSrcConnRate:  "",
			wantMaxSrcConnRates: "",
		},
		{
			name:                "only max-src-nodes",
			xml:                 `<rule><max-src-nodes>200</max-src-nodes></rule>`,
			wantMaxSrcNodes:     "200",
			wantMaxSrcConn:      "",
			wantMaxSrcConnRate:  "",
			wantMaxSrcConnRates: "",
		},
		{
			name:                "only max-src-conn",
			xml:                 `<rule><max-src-conn>25</max-src-conn></rule>`,
			wantMaxSrcNodes:     "",
			wantMaxSrcConn:      "25",
			wantMaxSrcConnRate:  "",
			wantMaxSrcConnRates: "",
		},
		{
			name:                "only max-src-conn-rate",
			xml:                 `<rule><max-src-conn-rate>5/second</max-src-conn-rate></rule>`,
			wantMaxSrcNodes:     "",
			wantMaxSrcConn:      "",
			wantMaxSrcConnRate:  "5/second",
			wantMaxSrcConnRates: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got Rule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if got.MaxSrcNodes != tt.wantMaxSrcNodes {
				t.Errorf("MaxSrcNodes = %q, want %q", got.MaxSrcNodes, tt.wantMaxSrcNodes)
			}
			if got.MaxSrcConn != tt.wantMaxSrcConn {
				t.Errorf("MaxSrcConn = %q, want %q", got.MaxSrcConn, tt.wantMaxSrcConn)
			}
			if got.MaxSrcConnRate != tt.wantMaxSrcConnRate {
				t.Errorf("MaxSrcConnRate = %q, want %q", got.MaxSrcConnRate, tt.wantMaxSrcConnRate)
			}
			if got.MaxSrcConnRates != tt.wantMaxSrcConnRates {
				t.Errorf("MaxSrcConnRates = %q, want %q", got.MaxSrcConnRates, tt.wantMaxSrcConnRates)
			}

			// Round-trip: marshal → unmarshal → compare
			marshaled, err := xml.Marshal(got)
			if err != nil {
				t.Fatalf("xml.Marshal() error = %v", err)
			}
			var roundTripped Rule
			if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
				t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
			}
			if roundTripped.MaxSrcNodes != tt.wantMaxSrcNodes {
				t.Errorf("round-trip MaxSrcNodes = %q, want %q", roundTripped.MaxSrcNodes, tt.wantMaxSrcNodes)
			}
			if roundTripped.MaxSrcConn != tt.wantMaxSrcConn {
				t.Errorf("round-trip MaxSrcConn = %q, want %q", roundTripped.MaxSrcConn, tt.wantMaxSrcConn)
			}
			if roundTripped.MaxSrcConnRate != tt.wantMaxSrcConnRate {
				t.Errorf("round-trip MaxSrcConnRate = %q, want %q", roundTripped.MaxSrcConnRate, tt.wantMaxSrcConnRate)
			}
			if roundTripped.MaxSrcConnRates != tt.wantMaxSrcConnRates {
				t.Errorf(
					"round-trip MaxSrcConnRates = %q, want %q",
					roundTripped.MaxSrcConnRates,
					tt.wantMaxSrcConnRates,
				)
			}
		})
	}
}

func TestRule_TCPFlags_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		xml             string
		wantTCPFlags1   string
		wantTCPFlags2   string
		wantTCPFlagsAny BoolFlag
	}{
		{
			name:            "flags1 and flags2 set",
			xml:             `<rule><tcpflags1>S/SA</tcpflags1><tcpflags2>FSRPAUEW</tcpflags2></rule>`,
			wantTCPFlags1:   "S/SA",
			wantTCPFlags2:   "FSRPAUEW",
			wantTCPFlagsAny: false,
		},
		{
			name:            "tcpflags_any set",
			xml:             `<rule><tcpflags_any/></rule>`,
			wantTCPFlags1:   "",
			wantTCPFlags2:   "",
			wantTCPFlagsAny: true,
		},
		{
			name:            "all TCP flag fields set",
			xml:             `<rule><tcpflags1>SA</tcpflags1><tcpflags2>SA</tcpflags2><tcpflags_any/></rule>`,
			wantTCPFlags1:   "SA",
			wantTCPFlags2:   "SA",
			wantTCPFlagsAny: true,
		},
		{
			name:            "no TCP flag fields",
			xml:             `<rule></rule>`,
			wantTCPFlags1:   "",
			wantTCPFlags2:   "",
			wantTCPFlagsAny: false,
		},
		{
			name:            "only tcpflags1",
			xml:             `<rule><tcpflags1>S</tcpflags1></rule>`,
			wantTCPFlags1:   "S",
			wantTCPFlags2:   "",
			wantTCPFlagsAny: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got Rule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if got.TCPFlags1 != tt.wantTCPFlags1 {
				t.Errorf("TCPFlags1 = %q, want %q", got.TCPFlags1, tt.wantTCPFlags1)
			}
			if got.TCPFlags2 != tt.wantTCPFlags2 {
				t.Errorf("TCPFlags2 = %q, want %q", got.TCPFlags2, tt.wantTCPFlags2)
			}
			if got.TCPFlagsAny != tt.wantTCPFlagsAny {
				t.Errorf("TCPFlagsAny = %v, want %v", got.TCPFlagsAny, tt.wantTCPFlagsAny)
			}

			// Round-trip: marshal → unmarshal → compare
			marshaled, err := xml.Marshal(got)
			if err != nil {
				t.Fatalf("xml.Marshal() error = %v", err)
			}
			var roundTripped Rule
			if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
				t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
			}
			if roundTripped.TCPFlags1 != tt.wantTCPFlags1 {
				t.Errorf("round-trip TCPFlags1 = %q, want %q", roundTripped.TCPFlags1, tt.wantTCPFlags1)
			}
			if roundTripped.TCPFlags2 != tt.wantTCPFlags2 {
				t.Errorf("round-trip TCPFlags2 = %q, want %q", roundTripped.TCPFlags2, tt.wantTCPFlags2)
			}
			if roundTripped.TCPFlagsAny != tt.wantTCPFlagsAny {
				t.Errorf("round-trip TCPFlagsAny = %v, want %v", roundTripped.TCPFlagsAny, tt.wantTCPFlagsAny)
			}
		})
	}
}

//nolint:dupl // ICMP/StateTypeDirection tests are structurally similar by design (two string fields each)
func TestRule_ICMPTypes_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		xml           string
		wantICMPType  string
		wantICMP6Type string
	}{
		{
			name:          "single ICMP type",
			xml:           `<rule><icmptype>8</icmptype></rule>`,
			wantICMPType:  "8",
			wantICMP6Type: "",
		},
		{
			name:          "comma-separated ICMP types",
			xml:           `<rule><icmptype>3,11,0</icmptype></rule>`,
			wantICMPType:  "3,11,0",
			wantICMP6Type: "",
		},
		{
			name:          "ICMPv6 type",
			xml:           `<rule><icmp6-type>128</icmp6-type></rule>`,
			wantICMPType:  "",
			wantICMP6Type: "128",
		},
		{
			name:          "both ICMP and ICMPv6 types",
			xml:           `<rule><icmptype>8</icmptype><icmp6-type>128</icmp6-type></rule>`,
			wantICMPType:  "8",
			wantICMP6Type: "128",
		},
		{
			name:          "no ICMP fields",
			xml:           `<rule></rule>`,
			wantICMPType:  "",
			wantICMP6Type: "",
		},
		{
			name:          "multiple ICMPv6 types",
			xml:           `<rule><icmp6-type>128,129,1</icmp6-type></rule>`,
			wantICMPType:  "",
			wantICMP6Type: "128,129,1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got Rule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if got.ICMPType != tt.wantICMPType {
				t.Errorf("ICMPType = %q, want %q", got.ICMPType, tt.wantICMPType)
			}
			if got.ICMP6Type != tt.wantICMP6Type {
				t.Errorf("ICMP6Type = %q, want %q", got.ICMP6Type, tt.wantICMP6Type)
			}

			// Round-trip: marshal → unmarshal → compare
			marshaled, err := xml.Marshal(got)
			if err != nil {
				t.Fatalf("xml.Marshal() error = %v", err)
			}
			var roundTripped Rule
			if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
				t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
			}
			if roundTripped.ICMPType != tt.wantICMPType {
				t.Errorf("round-trip ICMPType = %q, want %q", roundTripped.ICMPType, tt.wantICMPType)
			}
			if roundTripped.ICMP6Type != tt.wantICMP6Type {
				t.Errorf("round-trip ICMP6Type = %q, want %q", roundTripped.ICMP6Type, tt.wantICMP6Type)
			}
		})
	}
}

//nolint:dupl // Rule/InboundRule round-trip test loops are structurally similar by design
func TestRule_StateAndAdvancedFields_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		xml                string
		wantStateTimeout   string
		wantAllowOpts      BoolFlag
		wantDisableReplyTo BoolFlag
		wantNoPfSync       BoolFlag
		wantNoSync         BoolFlag
	}{
		{
			name:             "state timeout only",
			xml:              `<rule><statetimeout>3600</statetimeout></rule>`,
			wantStateTimeout: "3600",
		},
		{
			name:          "allowopts only",
			xml:           `<rule><allowopts/></rule>`,
			wantAllowOpts: true,
		},
		{
			name:               "disablereplyto only",
			xml:                `<rule><disablereplyto/></rule>`,
			wantDisableReplyTo: true,
		},
		{
			name:         "nopfsync only",
			xml:          `<rule><nopfsync/></rule>`,
			wantNoPfSync: true,
		},
		{
			name:       "nosync only",
			xml:        `<rule><nosync/></rule>`,
			wantNoSync: true,
		},
		{
			name:               "all BoolFlag fields set",
			xml:                `<rule><allowopts/><disablereplyto/><nopfsync/><nosync/></rule>`,
			wantAllowOpts:      true,
			wantDisableReplyTo: true,
			wantNoPfSync:       true,
			wantNoSync:         true,
		},
		{
			name: "all state and advanced fields set",
			xml: `<rule>` +
				`<statetimeout>86400</statetimeout>` +
				`<allowopts/>` +
				`<disablereplyto/>` +
				`<nopfsync/>` +
				`<nosync/>` +
				`</rule>`,
			wantStateTimeout:   "86400",
			wantAllowOpts:      true,
			wantDisableReplyTo: true,
			wantNoPfSync:       true,
			wantNoSync:         true,
		},
		{
			name: "no state or advanced fields",
			xml:  `<rule></rule>`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got Rule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if got.StateTimeout != tt.wantStateTimeout {
				t.Errorf("StateTimeout = %q, want %q", got.StateTimeout, tt.wantStateTimeout)
			}
			if got.AllowOpts != tt.wantAllowOpts {
				t.Errorf("AllowOpts = %v, want %v", got.AllowOpts, tt.wantAllowOpts)
			}
			if got.DisableReplyTo != tt.wantDisableReplyTo {
				t.Errorf("DisableReplyTo = %v, want %v", got.DisableReplyTo, tt.wantDisableReplyTo)
			}
			if got.NoPfSync != tt.wantNoPfSync {
				t.Errorf("NoPfSync = %v, want %v", got.NoPfSync, tt.wantNoPfSync)
			}
			if got.NoSync != tt.wantNoSync {
				t.Errorf("NoSync = %v, want %v", got.NoSync, tt.wantNoSync)
			}

			// Round-trip: marshal → unmarshal → compare
			marshaled, err := xml.Marshal(got)
			if err != nil {
				t.Fatalf("xml.Marshal() error = %v", err)
			}
			var roundTripped Rule
			if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
				t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
			}
			if roundTripped.StateTimeout != tt.wantStateTimeout {
				t.Errorf("round-trip StateTimeout = %q, want %q", roundTripped.StateTimeout, tt.wantStateTimeout)
			}
			if roundTripped.AllowOpts != tt.wantAllowOpts {
				t.Errorf("round-trip AllowOpts = %v, want %v", roundTripped.AllowOpts, tt.wantAllowOpts)
			}
			if roundTripped.DisableReplyTo != tt.wantDisableReplyTo {
				t.Errorf("round-trip DisableReplyTo = %v, want %v", roundTripped.DisableReplyTo, tt.wantDisableReplyTo)
			}
			if roundTripped.NoPfSync != tt.wantNoPfSync {
				t.Errorf("round-trip NoPfSync = %v, want %v", roundTripped.NoPfSync, tt.wantNoPfSync)
			}
			if roundTripped.NoSync != tt.wantNoSync {
				t.Errorf("round-trip NoSync = %v, want %v", roundTripped.NoSync, tt.wantNoSync)
			}
		})
	}
}

func TestRule_BackwardCompatibility_MissingFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		xml  string
	}{
		{
			name: "minimal rule with any source and destination",
			xml:  `<rule><type>pass</type><source><any/></source><destination><any/></destination></rule>`,
		},
		{
			name: "legacy rule without new fields",
			xml: `<rule><type>pass</type><interface>wan</interface>` +
				`<ipprotocol>inet</ipprotocol><protocol>tcp</protocol>` +
				`<source><network>lan</network></source>` +
				`<destination><network>wan</network><port>443</port></destination></rule>`,
		},
		{
			name: "rule with only type",
			xml:  `<rule><type>block</type></rule>`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got Rule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			assertRuleFieldsEmpty(t, got)
		})
	}
}

// assertRuleFieldsEmpty checks that every optional Rule field is at its
// zero-value. Extracted from TestRule_BackwardCompatibility_MissingFields
// so the subtest body is a single call and gocognit stays under threshold.
// When a new optional Rule field is added, extend this helper (and the test's
// coverage grows automatically).
func assertRuleFieldsEmpty(t *testing.T, got Rule) {
	t.Helper()

	stringFields := []struct {
		name string
		got  string
	}{
		{"Floating", derefString(got.Floating)},
		{"Gateway", got.Gateway},
		{"Direction", got.Direction},
		{"StateType", got.StateType},
		{"Tracker", got.Tracker},
		{"MaxSrcNodes", got.MaxSrcNodes},
		{"MaxSrcConn", got.MaxSrcConn},
		{"MaxSrcConnRate", got.MaxSrcConnRate},
		{"MaxSrcConnRates", got.MaxSrcConnRates},
		{"TCPFlags1", got.TCPFlags1},
		{"TCPFlags2", got.TCPFlags2},
		{"ICMPType", got.ICMPType},
		{"ICMP6Type", got.ICMP6Type},
		{"StateTimeout", got.StateTimeout},
	}
	for _, f := range stringFields {
		if f.got != "" {
			t.Errorf("%s = %q, want empty", f.name, f.got)
		}
	}

	if got.Disabled != nil {
		t.Errorf("Disabled = %q, want nil", *got.Disabled)
	}

	boolFlagFields := []struct {
		name string
		got  bool
	}{
		{"Log", bool(got.Log)},
		{"Quick", got.Quick != nil},
		{"TCPFlagsAny", bool(got.TCPFlagsAny)},
		{"AllowOpts", bool(got.AllowOpts)},
		{"DisableReplyTo", bool(got.DisableReplyTo)},
		{"NoPfSync", bool(got.NoPfSync)},
		{"NoSync", bool(got.NoSync)},
	}
	for _, f := range boolFlagFields {
		if f.got {
			t.Errorf("%s = %v, want false", f.name, f.got)
		}
	}
}

func TestRule_BackwardCompatibility_EffectiveAddress(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		xml       string
		wantSrcEA string
		wantDstEA string
	}{
		{
			name:      "any source and destination",
			xml:       `<rule><type>pass</type><source><any/></source><destination><any/></destination></rule>`,
			wantSrcEA: "any",
			wantDstEA: "any",
		},
		{
			name: "network source and destination with port",
			xml: `<rule><type>pass</type>` +
				`<source><network>lan</network></source>` +
				`<destination><network>wan</network><port>443</port></destination></rule>`,
			wantSrcEA: "lan",
			wantDstEA: "wan",
		},
		{
			name: "address source and destination",
			xml: `<rule><type>pass</type>` +
				`<source><address>192.168.1.0/24</address></source>` +
				`<destination><address>10.0.0.1</address></destination></rule>`,
			wantSrcEA: "192.168.1.0/24",
			wantDstEA: "10.0.0.1",
		},
		{
			name:      "empty source and destination",
			xml:       `<rule><type>block</type><source></source><destination></destination></rule>`,
			wantSrcEA: "",
			wantDstEA: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got Rule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if ea := got.Source.EffectiveAddress(); ea != tt.wantSrcEA {
				t.Errorf("Source.EffectiveAddress() = %q, want %q", ea, tt.wantSrcEA)
			}
			if ea := got.Destination.EffectiveAddress(); ea != tt.wantDstEA {
				t.Errorf("Destination.EffectiveAddress() = %q, want %q", ea, tt.wantDstEA)
			}
		})
	}
}

// verifyCompleteRuleFields checks all fields of a Rule against expected values.
//
//nolint:funlen,cyclop // one branch per Rule field; the complexity tracks the schema's field count
func verifyCompleteRuleFields(t *testing.T, got Rule, prefix string) {
	t.Helper()

	if got.UUID != "a1b2c3d4-e5f6-7890-abcd-ef1234567890" {
		t.Errorf("%s UUID = %q, want %q", prefix, got.UUID, "a1b2c3d4-e5f6-7890-abcd-ef1234567890")
	}
	if got.Type != "pass" {
		t.Errorf("%s Type = %q, want %q", prefix, got.Type, "pass")
	}
	if got.Descr != "Allow HTTPS from LAN to WAN" {
		t.Errorf("%s Descr = %q, want %q", prefix, got.Descr, "Allow HTTPS from LAN to WAN")
	}
	if got.Interface.String() != "lan,wan" {
		t.Errorf("%s Interface = %q, want %q", prefix, got.Interface.String(), "lan,wan")
	}
	if got.IPProtocol != testInet {
		t.Errorf("%s IPProtocol = %q, want %q", prefix, got.IPProtocol, testInet)
	}
	if got.StateType != "keep state" {
		t.Errorf("%s StateType = %q, want %q", prefix, got.StateType, "keep state")
	}
	if got.Direction != "in" {
		t.Errorf("%s Direction = %q, want %q", prefix, got.Direction, "in")
	}
	if derefString(got.Floating) != floatingYes {
		t.Errorf("%s Floating = %q, want %q", prefix, derefString(got.Floating), floatingYes)
	}
	if got.Quick == nil {
		t.Errorf("%s Quick = nil, want an element", prefix)
	}
	if got.Protocol != testTCP {
		t.Errorf("%s Protocol = %q, want %q", prefix, got.Protocol, testTCP)
	}
	if got.Source.Network != "lan" {
		t.Errorf("%s Source.Network = %q, want %q", prefix, got.Source.Network, "lan")
	}
	if got.Source.Port != testPortRange {
		t.Errorf("%s Source.Port = %q, want %q", prefix, got.Source.Port, testPortRange)
	}
	if !got.Destination.IsAny() {
		t.Errorf("%s Destination.IsAny() = false, want true", prefix)
	}
	if got.Destination.Port != "443" {
		t.Errorf("%s Destination.Port = %q, want %q", prefix, got.Destination.Port, "443")
	}
	if got.Target != "10.0.0.1" {
		t.Errorf("%s Target = %q, want %q", prefix, got.Target, "10.0.0.1")
	}
	if got.Gateway != "WAN_GW" {
		t.Errorf("%s Gateway = %q, want %q", prefix, got.Gateway, "WAN_GW")
	}
	if got.SourcePort != testPortRange {
		t.Errorf("%s SourcePort = %q, want %q", prefix, got.SourcePort, testPortRange)
	}
	if got.Log != true {
		t.Errorf("%s Log = %v, want true", prefix, got.Log)
	}
	if got.Disabled != nil {
		t.Errorf("%s Disabled = %q, want nil", prefix, *got.Disabled)
	}
	if got.Tracker != "1234567890" {
		t.Errorf("%s Tracker = %q, want %q", prefix, got.Tracker, "1234567890")
	}
	// Rate-limiting fields
	if got.MaxSrcNodes != "100" {
		t.Errorf("%s MaxSrcNodes = %q, want %q", prefix, got.MaxSrcNodes, "100")
	}
	if got.MaxSrcConn != "50" {
		t.Errorf("%s MaxSrcConn = %q, want %q", prefix, got.MaxSrcConn, "50")
	}
	if got.MaxSrcConnRate != "10/second" {
		t.Errorf("%s MaxSrcConnRate = %q, want %q", prefix, got.MaxSrcConnRate, "10/second")
	}
	if got.MaxSrcConnRates != "15" {
		t.Errorf("%s MaxSrcConnRates = %q, want %q", prefix, got.MaxSrcConnRates, "15")
	}
	// TCP/ICMP fields
	if got.TCPFlags1 != "S/SA" {
		t.Errorf("%s TCPFlags1 = %q, want %q", prefix, got.TCPFlags1, "S/SA")
	}
	if got.TCPFlags2 != "FSRPAUEW" {
		t.Errorf("%s TCPFlags2 = %q, want %q", prefix, got.TCPFlags2, "FSRPAUEW")
	}
	if !got.TCPFlagsAny {
		t.Errorf("%s TCPFlagsAny = %v, want true", prefix, got.TCPFlagsAny)
	}
	if got.ICMPType != "3,11,0" {
		t.Errorf("%s ICMPType = %q, want %q", prefix, got.ICMPType, "3,11,0")
	}
	if got.ICMP6Type != "128" {
		t.Errorf("%s ICMP6Type = %q, want %q", prefix, got.ICMP6Type, "128")
	}
	// State and advanced fields
	if got.StateTimeout != "3600" {
		t.Errorf("%s StateTimeout = %q, want %q", prefix, got.StateTimeout, "3600")
	}
	if !got.AllowOpts {
		t.Errorf("%s AllowOpts = %v, want true", prefix, got.AllowOpts)
	}
	if !got.DisableReplyTo {
		t.Errorf("%s DisableReplyTo = %v, want true", prefix, got.DisableReplyTo)
	}
	if !got.NoPfSync {
		t.Errorf("%s NoPfSync = %v, want true", prefix, got.NoPfSync)
	}
	if !got.NoSync {
		t.Errorf("%s NoSync = %v, want true", prefix, got.NoSync)
	}
	if got.Updated == nil {
		t.Fatalf("%s Updated is nil, want non-nil", prefix)
	}
	if got.Updated.Username != "admin@192.168.1.1" {
		t.Errorf("%s Updated.Username = %q, want %q", prefix, got.Updated.Username, "admin@192.168.1.1")
	}
	if got.Updated.Time != "1700000000" {
		t.Errorf("%s Updated.Time = %q, want %q", prefix, got.Updated.Time, "1700000000")
	}
	if got.Created == nil {
		t.Fatalf("%s Created is nil, want non-nil", prefix)
	}
	if got.Created.Username != "admin@192.168.1.1" {
		t.Errorf("%s Created.Username = %q, want %q", prefix, got.Created.Username, "admin@192.168.1.1")
	}
	if got.Created.Time != "1699000000" {
		t.Errorf("%s Created.Time = %q, want %q", prefix, got.Created.Time, "1699000000")
	}
}

func TestRule_CompleteRule_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	inputXML := `<rule uuid="a1b2c3d4-e5f6-7890-abcd-ef1234567890">` +
		`<type>pass</type>` +
		`<descr>Allow HTTPS from LAN to WAN</descr>` +
		`<interface>lan,wan</interface>` +
		`<ipprotocol>inet</ipprotocol>` +
		`<statetype>keep state</statetype>` +
		`<direction>in</direction>` +
		`<floating>yes</floating>` +
		`<quick/>` +
		`<protocol>tcp</protocol>` +
		`<source><network>lan</network><port>1024-65535</port></source>` +
		`<destination><any/><port>443</port></destination>` +
		`<target>10.0.0.1</target>` +
		`<gateway>WAN_GW</gateway>` +
		`<sourceport>1024-65535</sourceport>` +
		`<log/>` +
		`<tracker>1234567890</tracker>` +
		`<max-src-nodes>100</max-src-nodes>` +
		`<max-src-conn>50</max-src-conn>` +
		`<max-src-conn-rate>10/second</max-src-conn-rate>` +
		`<max-src-conn-rates>15</max-src-conn-rates>` +
		`<tcpflags1>S/SA</tcpflags1>` +
		`<tcpflags2>FSRPAUEW</tcpflags2>` +
		`<tcpflags_any/>` +
		`<icmptype>3,11,0</icmptype>` +
		`<icmp6-type>128</icmp6-type>` +
		`<statetimeout>3600</statetimeout>` +
		`<allowopts/>` +
		`<disablereplyto/>` +
		`<nopfsync/>` +
		`<nosync/>` +
		`<updated><username>admin@192.168.1.1</username><time>1700000000</time>` +
		`<description>/firewall_rules_edit.php made changes</description></updated>` +
		`<created><username>admin@192.168.1.1</username><time>1699000000</time>` +
		`<description>/firewall_rules_edit.php made changes</description></created>` +
		`</rule>`

	var got Rule
	if err := xml.Unmarshal([]byte(inputXML), &got); err != nil {
		t.Fatalf("xml.Unmarshal() error = %v", err)
	}

	t.Run("unmarshal", func(t *testing.T) {
		t.Parallel()
		verifyCompleteRuleFields(t, got, "unmarshal")
	})

	t.Run("round-trip", func(t *testing.T) {
		t.Parallel()

		// Use pointer so InterfaceList's custom MarshalXML (pointer receiver) is called
		marshaled, err := xml.Marshal(&got)
		if err != nil {
			t.Fatalf("xml.Marshal() error = %v", err)
		}
		var roundTripped Rule
		if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
			t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
		}
		verifyCompleteRuleFields(t, roundTripped, "round-trip")
	})
}

func TestNATRule_BoolFlagFields_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		xml          string
		wantDisabled BoolFlag
		wantLog      BoolFlag
	}{
		{
			name:         "both flags set",
			xml:          `<rule><disabled/><log/></rule>`,
			wantDisabled: true,
			wantLog:      true,
		},
		{
			name:         "no flags",
			xml:          `<rule></rule>`,
			wantDisabled: false,
			wantLog:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			var got NATRule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if got.Disabled != tt.wantDisabled {
				t.Errorf("Disabled = %v, want %v", got.Disabled, tt.wantDisabled)
			}
			if got.Log != tt.wantLog {
				t.Errorf("Log = %v, want %v", got.Log, tt.wantLog)
			}
		})
	}
}

//nolint:dupl // NATRule/Rule round-trip test loops are structurally similar by design
func TestNATRule_NewFields_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		xml                string
		wantStaticNatPort  BoolFlag
		wantNoNat          BoolFlag
		wantNatPort        string
		wantPoolOptsHshKey string
	}{
		{
			name:              "all BoolFlag fields present",
			xml:               `<rule><staticnatport/><nonat/></rule>`,
			wantStaticNatPort: true,
			wantNoNat:         true,
		},
		{
			name:              "no BoolFlag fields",
			xml:               `<rule></rule>`,
			wantStaticNatPort: false,
			wantNoNat:         false,
		},
		{
			name:               "string fields with values",
			xml:                `<rule><natport>8080-8090</natport><poolopts_sourcehashkey>key123</poolopts_sourcehashkey></rule>`,
			wantNatPort:        "8080-8090",
			wantPoolOptsHshKey: "key123",
		},
		{
			name:               "mixed BoolFlag and string fields",
			xml:                `<rule><staticnatport/><natport>443</natport><poolopts_sourcehashkey>abc</poolopts_sourcehashkey></rule>`,
			wantStaticNatPort:  true,
			wantNatPort:        "443",
			wantPoolOptsHshKey: "abc",
		},
		{
			name:              "only staticnatport",
			xml:               `<rule><staticnatport/></rule>`,
			wantStaticNatPort: true,
		},
		{
			name:      "only nonat",
			xml:       `<rule><nonat/></rule>`,
			wantNoNat: true,
		},
		{
			name:        "only natport",
			xml:         `<rule><natport>5000</natport></rule>`,
			wantNatPort: "5000",
		},
		{
			name:               "self-closing poolopts_sourcehashkey",
			xml:                `<rule><poolopts_sourcehashkey/></rule>`,
			wantPoolOptsHshKey: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got NATRule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if got.StaticNatPort != tt.wantStaticNatPort {
				t.Errorf("StaticNatPort = %v, want %v", got.StaticNatPort, tt.wantStaticNatPort)
			}
			if got.NoNat != tt.wantNoNat {
				t.Errorf("NoNat = %v, want %v", got.NoNat, tt.wantNoNat)
			}
			if got.NatPort != tt.wantNatPort {
				t.Errorf("NatPort = %q, want %q", got.NatPort, tt.wantNatPort)
			}
			if got.PoolOptsSrcHashKey != tt.wantPoolOptsHshKey {
				t.Errorf("PoolOptsSrcHashKey = %q, want %q", got.PoolOptsSrcHashKey, tt.wantPoolOptsHshKey)
			}

			// Round-trip: marshal → unmarshal → compare
			marshaled, err := xml.Marshal(got)
			if err != nil {
				t.Fatalf("xml.Marshal() error = %v", err)
			}
			var roundTripped NATRule
			if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
				t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
			}
			if roundTripped.StaticNatPort != tt.wantStaticNatPort {
				t.Errorf("round-trip StaticNatPort = %v, want %v", roundTripped.StaticNatPort, tt.wantStaticNatPort)
			}
			if roundTripped.NoNat != tt.wantNoNat {
				t.Errorf("round-trip NoNat = %v, want %v", roundTripped.NoNat, tt.wantNoNat)
			}
			if roundTripped.NatPort != tt.wantNatPort {
				t.Errorf("round-trip NatPort = %q, want %q", roundTripped.NatPort, tt.wantNatPort)
			}
			if roundTripped.PoolOptsSrcHashKey != tt.wantPoolOptsHshKey {
				t.Errorf(
					"round-trip PoolOptsSrcHashKey = %q, want %q",
					roundTripped.PoolOptsSrcHashKey,
					tt.wantPoolOptsHshKey,
				)
			}
		})
	}
}

//nolint:funlen,cyclop // per-field field-equality assertions; branch count tracks schema field count
func TestNATRule_CompleteWithNewFields_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	inputXML := `<rule uuid="nat-uuid-1234">` +
		`<interface>wan</interface>` +
		`<ipprotocol>inet</ipprotocol>` +
		`<protocol>tcp</protocol>` +
		`<source><any/></source>` +
		`<destination><network>wan</network><port>443</port></destination>` +
		`<target>192.168.1.100</target>` +
		`<sourceport>1024-65535</sourceport>` +
		`<natport>8443</natport>` +
		`<poolopts>round-robin</poolopts>` +
		`<poolopts_sourcehashkey>hashkey99</poolopts_sourcehashkey>` +
		`<staticnatport/>` +
		`<nonat/>` +
		`<disabled/>` +
		`<log/>` +
		`<descr>Complete NAT rule test</descr>` +
		`<category>test</category>` +
		`<tag>mytag</tag>` +
		`<tagged>mytagged</tagged>` +
		`<updated><username>admin@10.0.0.1</username><time>1700000000</time>` +
		`<description>test update</description></updated>` +
		`<created><username>admin@10.0.0.1</username><time>1699000000</time>` +
		`<description>test create</description></created>` +
		`</rule>`

	var got NATRule
	if err := xml.Unmarshal([]byte(inputXML), &got); err != nil {
		t.Fatalf("xml.Unmarshal() error = %v", err)
	}

	// Verify all fields
	if got.UUID != "nat-uuid-1234" {
		t.Errorf("UUID = %q, want %q", got.UUID, "nat-uuid-1234")
	}
	if got.Interface.String() != testWAN {
		t.Errorf("Interface = %q, want %q", got.Interface.String(), testWAN)
	}
	if got.IPProtocol != testInet {
		t.Errorf("IPProtocol = %q, want %q", got.IPProtocol, testInet)
	}
	if got.Protocol != testTCP {
		t.Errorf("Protocol = %q, want %q", got.Protocol, testTCP)
	}
	if !got.Source.IsAny() {
		t.Error("Source.IsAny() = false, want true")
	}
	if got.Destination.Network != testWAN {
		t.Errorf("Destination.Network = %q, want %q", got.Destination.Network, testWAN)
	}
	if got.Destination.Port != "443" {
		t.Errorf("Destination.Port = %q, want %q", got.Destination.Port, "443")
	}
	if got.Target != "192.168.1.100" {
		t.Errorf("Target = %q, want %q", got.Target, "192.168.1.100")
	}
	if got.SourcePort != testPortRange {
		t.Errorf("SourcePort = %q, want %q", got.SourcePort, testPortRange)
	}
	if got.NatPort != "8443" {
		t.Errorf("NatPort = %q, want %q", got.NatPort, "8443")
	}
	if got.PoolOpts != "round-robin" {
		t.Errorf("PoolOpts = %q, want %q", got.PoolOpts, "round-robin")
	}
	if got.PoolOptsSrcHashKey != "hashkey99" {
		t.Errorf("PoolOptsSrcHashKey = %q, want %q", got.PoolOptsSrcHashKey, "hashkey99")
	}
	if !got.StaticNatPort {
		t.Error("StaticNatPort = false, want true")
	}
	if !got.NoNat {
		t.Error("NoNat = false, want true")
	}
	if !got.Disabled {
		t.Error("Disabled = false, want true")
	}
	if !got.Log {
		t.Error("Log = false, want true")
	}
	if got.Descr != "Complete NAT rule test" {
		t.Errorf("Descr = %q, want %q", got.Descr, "Complete NAT rule test")
	}
	if got.Category != "test" {
		t.Errorf("Category = %q, want %q", got.Category, "test")
	}
	if got.Tag != "mytag" {
		t.Errorf("Tag = %q, want %q", got.Tag, "mytag")
	}
	if got.Tagged != "mytagged" {
		t.Errorf("Tagged = %q, want %q", got.Tagged, "mytagged")
	}
	if got.Updated == nil || got.Updated.Username != testAdminUser {
		t.Errorf("Updated.Username = %v, want %q", got.Updated, testAdminUser)
	}
	if got.Created == nil || got.Created.Username != testAdminUser {
		t.Errorf("Created.Username = %v, want %q", got.Created, testAdminUser)
	}

	// Round-trip
	marshaled, err := xml.Marshal(&got)
	if err != nil {
		t.Fatalf("xml.Marshal() error = %v", err)
	}
	var roundTripped NATRule
	if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
		t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
	}
	if roundTripped.UUID != got.UUID {
		t.Errorf("round-trip UUID = %q, want %q", roundTripped.UUID, got.UUID)
	}
	if roundTripped.NatPort != got.NatPort {
		t.Errorf("round-trip NatPort = %q, want %q", roundTripped.NatPort, got.NatPort)
	}
	if roundTripped.PoolOptsSrcHashKey != got.PoolOptsSrcHashKey {
		t.Errorf("round-trip PoolOptsSrcHashKey = %q, want %q", roundTripped.PoolOptsSrcHashKey, got.PoolOptsSrcHashKey)
	}
	if roundTripped.StaticNatPort != got.StaticNatPort {
		t.Errorf("round-trip StaticNatPort = %v, want %v", roundTripped.StaticNatPort, got.StaticNatPort)
	}
	if roundTripped.NoNat != got.NoNat {
		t.Errorf("round-trip NoNat = %v, want %v", roundTripped.NoNat, got.NoNat)
	}
}

func TestNATRule_BackwardCompatibility(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		xml  string
	}{
		{
			name: "minimal NAT rule",
			xml:  `<rule><source><any/></source><destination><any/></destination></rule>`,
		},
		{
			name: "legacy NAT rule without new fields",
			xml: `<rule><interface>wan</interface>` +
				`<ipprotocol>inet</ipprotocol><protocol>tcp</protocol>` +
				`<source><network>lan</network></source>` +
				`<destination><network>wan</network><port>443</port></destination>` +
				`<target>192.168.1.10</target>` +
				`<poolopts>round-robin</poolopts></rule>`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got NATRule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}

			// New BoolFlag fields default to false
			if got.StaticNatPort {
				t.Errorf("StaticNatPort = %v, want false", got.StaticNatPort)
			}
			if got.NoNat {
				t.Errorf("NoNat = %v, want false", got.NoNat)
			}

			// New string fields default to empty
			if got.NatPort != "" {
				t.Errorf("NatPort = %q, want empty", got.NatPort)
			}
			if got.PoolOptsSrcHashKey != "" {
				t.Errorf("PoolOptsSrcHashKey = %q, want empty", got.PoolOptsSrcHashKey)
			}
		})
	}
}

//nolint:dupl,funlen // InboundRule/Rule round-trip test loops are structurally similar; length is in data
func TestInboundRule_NewFields_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name                 string
		xml                  string
		wantNATReflection    string
		wantAssociatedRuleID string
		wantLocalPort        string
		wantNoRDR            BoolFlag
		wantNoSync           BoolFlag
	}{
		{
			name:       "all BoolFlag fields present",
			xml:        `<rule><nordr/><nosync/></rule>`,
			wantNoRDR:  true,
			wantNoSync: true,
		},
		{
			name:       "no BoolFlag fields",
			xml:        `<rule></rule>`,
			wantNoRDR:  false,
			wantNoSync: false,
		},
		{
			name: "string fields with values",
			xml: `<rule>` +
				`<natreflection>enable</natreflection>` +
				`<associated-rule-id>rule-123</associated-rule-id>` +
				`<local-port>443</local-port>` +
				`</rule>`,
			wantNATReflection:    "enable",
			wantAssociatedRuleID: "rule-123",
			wantLocalPort:        "443",
		},
		{
			name: "mixed BoolFlag and string fields",
			xml: `<rule>` +
				`<natreflection>purenat</natreflection>` +
				`<associated-rule-id>pass-456</associated-rule-id>` +
				`<local-port>8080</local-port>` +
				`<nordr/>` +
				`<nosync/>` +
				`</rule>`,
			wantNATReflection:    "purenat",
			wantAssociatedRuleID: "pass-456",
			wantLocalPort:        "8080",
			wantNoRDR:            true,
			wantNoSync:           true,
		},
		{
			name:      "only nordr",
			xml:       `<rule><nordr/></rule>`,
			wantNoRDR: true,
		},
		{
			name:       "only nosync",
			xml:        `<rule><nosync/></rule>`,
			wantNoSync: true,
		},
		{
			name:              "only natreflection",
			xml:               `<rule><natreflection>disable</natreflection></rule>`,
			wantNATReflection: "disable",
		},
		{
			name:              "reflection and natreflection both present",
			xml:               `<rule><reflection>enable</reflection><natreflection>purenat</natreflection></rule>`,
			wantNATReflection: "purenat",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got InboundRule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if got.NATReflection != tt.wantNATReflection {
				t.Errorf("NATReflection = %q, want %q", got.NATReflection, tt.wantNATReflection)
			}
			if got.AssociatedRuleID != tt.wantAssociatedRuleID {
				t.Errorf("AssociatedRuleID = %q, want %q", got.AssociatedRuleID, tt.wantAssociatedRuleID)
			}
			if got.LocalPort != tt.wantLocalPort {
				t.Errorf("LocalPort = %q, want %q", got.LocalPort, tt.wantLocalPort)
			}
			if got.NoRDR != tt.wantNoRDR {
				t.Errorf("NoRDR = %v, want %v", got.NoRDR, tt.wantNoRDR)
			}
			if got.NoSync != tt.wantNoSync {
				t.Errorf("NoSync = %v, want %v", got.NoSync, tt.wantNoSync)
			}

			// Round-trip: marshal → unmarshal → compare
			//nolint:gosec // G117: <pass> is the filter rule association, not a credential
			marshaled, err := xml.Marshal(got)
			if err != nil {
				t.Fatalf("xml.Marshal() error = %v", err)
			}
			var roundTripped InboundRule
			if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
				t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
			}
			if roundTripped.NATReflection != tt.wantNATReflection {
				t.Errorf("round-trip NATReflection = %q, want %q", roundTripped.NATReflection, tt.wantNATReflection)
			}
			if roundTripped.AssociatedRuleID != tt.wantAssociatedRuleID {
				t.Errorf(
					"round-trip AssociatedRuleID = %q, want %q",
					roundTripped.AssociatedRuleID,
					tt.wantAssociatedRuleID,
				)
			}
			if roundTripped.LocalPort != tt.wantLocalPort {
				t.Errorf("round-trip LocalPort = %q, want %q", roundTripped.LocalPort, tt.wantLocalPort)
			}
			if roundTripped.NoRDR != tt.wantNoRDR {
				t.Errorf("round-trip NoRDR = %v, want %v", roundTripped.NoRDR, tt.wantNoRDR)
			}
			if roundTripped.NoSync != tt.wantNoSync {
				t.Errorf("round-trip NoSync = %v, want %v", roundTripped.NoSync, tt.wantNoSync)
			}
		})
	}
}

//nolint:funlen,cyclop // per-field field-equality assertions; branch count tracks schema field count
func TestInboundRule_CompleteWithNewFields_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	inputXML := `<rule uuid="inbound-uuid-5678">` +
		`<interface>wan</interface>` +
		`<ipprotocol>inet</ipprotocol>` +
		`<protocol>tcp</protocol>` +
		`<source><not/><address>10.0.0.0/8</address><port>1024-65535</port></source>` +
		`<destination><network>wan</network><port>443</port></destination>` +
		`<externalport>443</externalport>` +
		`<internalip>192.168.1.50</internalip>` +
		`<internalport>8443</internalport>` +
		`<local-port>8443</local-port>` +
		`<reflection>enable</reflection>` +
		`<natreflection>purenat</natreflection>` +
		`<associated-rule-id>pass-rule-99</associated-rule-id>` +
		`<priority>100</priority>` +
		`<nordr/>` +
		`<nosync/>` +
		`<disabled/>` +
		`<log/>` +
		`<descr>Complete inbound rule test</descr>` +
		`<updated><username>admin@10.0.0.1</username><time>1700000000</time>` +
		`<description>test update</description></updated>` +
		`<created><username>admin@10.0.0.1</username><time>1699000000</time>` +
		`<description>test create</description></created>` +
		`</rule>`

	var got InboundRule
	if err := xml.Unmarshal([]byte(inputXML), &got); err != nil {
		t.Fatalf("xml.Unmarshal() error = %v", err)
	}

	// Verify all fields
	if got.UUID != "inbound-uuid-5678" {
		t.Errorf("UUID = %q, want %q", got.UUID, "inbound-uuid-5678")
	}
	if got.Interface.String() != testWAN {
		t.Errorf("Interface = %q, want %q", got.Interface.String(), testWAN)
	}
	if got.IPProtocol != testInet {
		t.Errorf("IPProtocol = %q, want %q", got.IPProtocol, testInet)
	}
	if got.Protocol != testTCP {
		t.Errorf("Protocol = %q, want %q", got.Protocol, testTCP)
	}
	if got.Source.Address != "10.0.0.0/8" {
		t.Errorf("Source.Address = %q, want %q", got.Source.Address, "10.0.0.0/8")
	}
	if got.Source.Port != testPortRange {
		t.Errorf("Source.Port = %q, want %q", got.Source.Port, testPortRange)
	}
	if !got.Source.Not {
		t.Error("Source.Not = false, want true")
	}
	if got.Destination.Network != testWAN {
		t.Errorf("Destination.Network = %q, want %q", got.Destination.Network, testWAN)
	}
	if got.Destination.Port != "443" {
		t.Errorf("Destination.Port = %q, want %q", got.Destination.Port, "443")
	}
	if got.ExternalPort != "443" {
		t.Errorf("ExternalPort = %q, want %q", got.ExternalPort, "443")
	}
	if got.InternalIP != "192.168.1.50" {
		t.Errorf("InternalIP = %q, want %q", got.InternalIP, "192.168.1.50")
	}
	if got.InternalPort != "8443" {
		t.Errorf("InternalPort = %q, want %q", got.InternalPort, "8443")
	}
	if got.LocalPort != "8443" {
		t.Errorf("LocalPort = %q, want %q", got.LocalPort, "8443")
	}
	if got.Reflection != "enable" {
		t.Errorf("Reflection = %q, want %q", got.Reflection, "enable")
	}
	if got.NATReflection != "purenat" {
		t.Errorf("NATReflection = %q, want %q", got.NATReflection, "purenat")
	}
	if got.AssociatedRuleID != "pass-rule-99" {
		t.Errorf("AssociatedRuleID = %q, want %q", got.AssociatedRuleID, "pass-rule-99")
	}
	if got.Priority != 100 {
		t.Errorf("Priority = %d, want %d", got.Priority, 100)
	}
	if !got.NoRDR {
		t.Error("NoRDR = false, want true")
	}
	if !got.NoSync {
		t.Error("NoSync = false, want true")
	}
	if !got.Disabled {
		t.Error("Disabled = false, want true")
	}
	if !got.Log {
		t.Error("Log = false, want true")
	}
	if got.Descr != "Complete inbound rule test" {
		t.Errorf("Descr = %q, want %q", got.Descr, "Complete inbound rule test")
	}
	if got.Updated == nil || got.Updated.Username != testAdminUser {
		t.Errorf("Updated.Username = %v, want %q", got.Updated, testAdminUser)
	}
	if got.Created == nil || got.Created.Username != testAdminUser {
		t.Errorf("Created.Username = %v, want %q", got.Created, testAdminUser)
	}

	// Round-trip
	//nolint:gosec // G117: <pass> is the filter rule association, not a credential
	marshaled, err := xml.Marshal(&got)
	if err != nil {
		t.Fatalf("xml.Marshal() error = %v", err)
	}
	var roundTripped InboundRule
	if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
		t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
	}
	if roundTripped.UUID != got.UUID {
		t.Errorf("round-trip UUID = %q, want %q", roundTripped.UUID, got.UUID)
	}
	if roundTripped.NATReflection != got.NATReflection {
		t.Errorf("round-trip NATReflection = %q, want %q", roundTripped.NATReflection, got.NATReflection)
	}
	if roundTripped.AssociatedRuleID != got.AssociatedRuleID {
		t.Errorf("round-trip AssociatedRuleID = %q, want %q", roundTripped.AssociatedRuleID, got.AssociatedRuleID)
	}
	if roundTripped.LocalPort != got.LocalPort {
		t.Errorf("round-trip LocalPort = %q, want %q", roundTripped.LocalPort, got.LocalPort)
	}
	if roundTripped.NoRDR != got.NoRDR {
		t.Errorf("round-trip NoRDR = %v, want %v", roundTripped.NoRDR, got.NoRDR)
	}
	if roundTripped.NoSync != got.NoSync {
		t.Errorf("round-trip NoSync = %v, want %v", roundTripped.NoSync, got.NoSync)
	}
}

func TestInboundRule_BackwardCompatibility(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		xml  string
	}{
		{
			name: "minimal inbound rule",
			xml:  `<rule><source><any/></source><destination><any/></destination></rule>`,
		},
		{
			name: "legacy inbound rule without new fields",
			xml: `<rule><interface>wan</interface>` +
				`<ipprotocol>inet</ipprotocol><protocol>tcp</protocol>` +
				`<source><any/></source>` +
				`<destination><network>wan</network><port>443</port></destination>` +
				`<externalport>443</externalport>` +
				`<internalip>192.168.1.10</internalip>` +
				`<internalport>443</internalport>` +
				`<reflection>enable</reflection></rule>`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got InboundRule
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}

			// New BoolFlag fields default to false
			if got.NoRDR {
				t.Errorf("NoRDR = %v, want false", got.NoRDR)
			}
			if got.NoSync {
				t.Errorf("NoSync = %v, want false", got.NoSync)
			}

			// New string fields default to empty
			if got.NATReflection != "" {
				t.Errorf("NATReflection = %q, want empty", got.NATReflection)
			}
			if got.AssociatedRuleID != "" {
				t.Errorf("AssociatedRuleID = %q, want empty", got.AssociatedRuleID)
			}
			if got.LocalPort != "" {
				t.Errorf("LocalPort = %q, want empty", got.LocalPort)
			}
		})
	}
}

func TestAlias_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		xml          string
		want         Alias
		wantElements []string
	}{
		{
			name: "host alias with newline-separated content",
			xml: `<alias uuid="11111111-1111-1111-1111-111111111111">` +
				`<name>WEB_SERVERS</name><type>host</type>` +
				"<content>10.20.30.40\n10.20.30.41</content>" +
				`<descr>Web server hosts</descr></alias>`,
			want: Alias{
				UUID:        "11111111-1111-1111-1111-111111111111",
				Name:        "WEB_SERVERS",
				Type:        "host",
				Content:     "10.20.30.40\n10.20.30.41",
				Description: "Web server hosts",
			},
			wantElements: []string{
				`uuid="11111111-1111-1111-1111-111111111111"`,
				"<name>WEB_SERVERS</name>",
				"<type>host</type>",
				"<descr>Web server hosts</descr>",
			},
		},
		{
			name: "network alias with CIDR content",
			xml: `<alias><name>INTERNAL_NET</name><type>network</type>` +
				`<content>10.20.0.0/16</content><descr>Internal network</descr></alias>`,
			want: Alias{
				Name:        "INTERNAL_NET",
				Type:        "network",
				Content:     "10.20.0.0/16",
				Description: "Internal network",
			},
			wantElements: []string{
				"<name>INTERNAL_NET</name>",
				"<type>network</type>",
				"<content>10.20.0.0/16</content>",
			},
		},
		{
			name: "legacy alias with address field instead of content",
			xml: `<alias><name>LEGACY_HOSTS</name><type>host</type>` +
				`<address>10.5.5.1 10.5.5.2</address></alias>`,
			want: Alias{
				Name:    "LEGACY_HOSTS",
				Type:    "host",
				Address: "10.5.5.1 10.5.5.2",
			},
			wantElements: []string{
				"<name>LEGACY_HOSTS</name>",
				"<address>10.5.5.1 10.5.5.2</address>",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var got Alias
			if err := xml.Unmarshal([]byte(tt.xml), &got); err != nil {
				t.Fatalf("xml.Unmarshal() error = %v", err)
			}
			if !aliasesEqual(got, tt.want) {
				t.Errorf("xml.Unmarshal() = %+v, want %+v", got, tt.want)
			}

			marshaled, err := xml.Marshal(tt.want)
			if err != nil {
				t.Fatalf("xml.Marshal() error = %v", err)
			}
			marshaledStr := string(marshaled)

			for _, elem := range tt.wantElements {
				if !strings.Contains(marshaledStr, elem) {
					t.Errorf("marshaled XML %q does not contain expected element %q", marshaledStr, elem)
				}
			}

			var roundTripped Alias
			if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
				t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
			}
			if !aliasesEqual(roundTripped, tt.want) {
				t.Errorf("round-trip result = %+v, want %+v", roundTripped, tt.want)
			}
		})
	}
}

func TestAliasList_XMLRoundTrip(t *testing.T) {
	t.Parallel()

	input := `<aliases>` +
		`<alias><name>WEB_SERVERS</name><type>host</type><content>10.20.30.40</content></alias>` +
		`<alias><name>WEB_PORTS</name><type>port</type><content>80&#10;443</content></alias>` +
		`</aliases>`

	var got AliasList
	if err := xml.Unmarshal([]byte(input), &got); err != nil {
		t.Fatalf("xml.Unmarshal() error = %v", err)
	}

	if len(got.Alias) != 2 {
		t.Fatalf("len(Alias) = %d, want 2", len(got.Alias))
	}
	if got.Alias[0].Name != "WEB_SERVERS" || got.Alias[0].Content != "10.20.30.40" {
		t.Errorf("Alias[0] = %+v, want name=WEB_SERVERS content=10.20.30.40", got.Alias[0])
	}
	if got.Alias[1].Name != "WEB_PORTS" || got.Alias[1].Content != "80\n443" {
		t.Errorf("Alias[1] = %+v, want name=WEB_PORTS content=80\\n443", got.Alias[1])
	}

	marshaled, err := xml.Marshal(got)
	if err != nil {
		t.Fatalf("xml.Marshal() error = %v", err)
	}

	var roundTripped AliasList
	if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
		t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
	}
	if len(roundTripped.Alias) != 2 ||
		roundTripped.Alias[0].Name != "WEB_SERVERS" ||
		roundTripped.Alias[1].Content != "80\n443" {
		t.Errorf("round-trip result = %+v, want equivalent to input", roundTripped)
	}
}

// TestFirewallAlias_EmptyAliases_RoundTrip pins the pre-existing behavior
// that an empty <aliases/> element (the shape every current fixture uses,
// see GOTCHAS-worthy note in the U2 plan) still round-trips cleanly after
// retyping Firewall.Alias.Aliases from a plain string to AliasList.
func TestFirewallAlias_EmptyAliases_RoundTrip(t *testing.T) {
	t.Parallel()

	input := `<Firewall><Alias version="1.0.1"><geoip><url/></geoip><aliases/></Alias></Firewall>`

	var got Firewall
	if err := xml.Unmarshal([]byte(input), &got); err != nil {
		t.Fatalf("xml.Unmarshal() error = %v", err)
	}
	if len(got.Alias.Aliases.Alias) != 0 {
		t.Errorf("Alias.Aliases.Alias = %+v, want empty", got.Alias.Aliases.Alias)
	}

	marshaled, err := xml.Marshal(got)
	if err != nil {
		t.Fatalf("xml.Marshal() error = %v", err)
	}

	var roundTripped Firewall
	if err := xml.Unmarshal(marshaled, &roundTripped); err != nil {
		t.Fatalf("round-trip xml.Unmarshal() error = %v", err)
	}
	if len(roundTripped.Alias.Aliases.Alias) != 0 {
		t.Errorf("round-trip Alias.Aliases.Alias = %+v, want empty", roundTripped.Alias.Aliases.Alias)
	}
}

// derefString returns the string a *string points to, or "" for nil.
func derefString(s *string) string {
	if s == nil {
		return ""
	}

	return *s
}
