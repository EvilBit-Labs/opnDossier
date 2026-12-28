// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package formatters

import (
	"testing"

	common "github.com/EvilBit-Labs/opnDossier/pkg/model"
)

func TestAssessRiskLevel(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		severity string
		want     string
	}{
		{"critical", "critical", "🔴 Critical Risk"},
		{"critical uppercase", "CRITICAL", "🔴 Critical Risk"},
		{"critical with spaces", " critical ", "🔴 Critical Risk"},
		{"high", "high", "🟠 High Risk"},
		{"high uppercase", "HIGH", "🟠 High Risk"},
		{"medium", "medium", "🟡 Medium Risk"},
		{"low", "low", "🟢 Low Risk"},
		{"info", "info", "ℹ️ Informational"},
		{"informational", "informational", "ℹ️ Informational"},
		{"informational uppercase", "INFORMATIONAL", "ℹ️ Informational"},
		{"unknown", "unknown", "⚪ Unknown Risk"},
		{"empty", "", "⚪ Unknown Risk"},
		{"random", "random", "⚪ Unknown Risk"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := AssessRiskLevel(tt.severity)
			if got != tt.want {
				t.Errorf("AssessRiskLevel(%q) = %q, want %q", tt.severity, got, tt.want)
			}
		})
	}
}

func TestCalculateSecurityScore(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data *common.CommonDevice
		want int
	}{
		{
			name: "nil document",
			data: nil,
			want: 0,
		},
		{
			name: "empty document - no firewall rules",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{},
				Users:         []common.User{},
				Sysctl:        []common.SysctlItem{},
			},
			want: 60, // 100 - 20 (no firewall rules) - 20 (4 missing tunables × 5)
		},
		{
			name: "document with firewall rules",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{{Type: common.RuleTypePass}},
				Users:         []common.User{},
				Sysctl:        []common.SysctlItem{},
			},
			want: 80, // 100 - 20 (4 missing tunables × 5)
		},
		{
			name: "document with management on WAN",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.DirectionIn,
						Destination: common.RuleEndpoint{Port: "443"},
					},
				},
				Users:  []common.User{},
				Sysctl: []common.SysctlItem{},
			},
			want: 50, // 100 - 30 (management on WAN) - 20 (4 missing tunables × 5)
		},
		{
			name: "document with default user",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{{Type: common.RuleTypePass}},
				Users: []common.User{
					{Name: "admin"},
				},
				Sysctl: []common.SysctlItem{},
			},
			want: 65, // 100 - 15 (default user) - 20 (4 missing tunables × 5)
		},
		{
			name: "document with insecure tunable",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{{Type: common.RuleTypePass}},
				Users:         []common.User{},
				Sysctl: []common.SysctlItem{
					{Tunable: "net.inet.ip.forwarding", Value: "1"}, // Should be "0"
				},
			},
			want: 80, // 100 - 5 (insecure tunable) - 15 (3 missing tunables × 5)
		},
		{
			name: "document with secure tunable",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{{Type: common.RuleTypePass}},
				Users:         []common.User{},
				Sysctl: []common.SysctlItem{
					{Tunable: "net.inet.ip.forwarding", Value: "0"}, // Correct value
				},
			},
			want: 85, // 100 - 15 (3 missing tunables × 5)
		},
		{
			name: "document with all secure tunables",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{{Type: common.RuleTypePass}},
				Users:         []common.User{},
				Sysctl: []common.SysctlItem{
					{Tunable: "net.inet.ip.forwarding", Value: "0"},
					{Tunable: "net.inet6.ip6.forwarding", Value: "0"},
					{Tunable: "net.inet.tcp.blackhole", Value: "2"},
					{Tunable: "net.inet.udp.blackhole", Value: "1"},
				},
			},
			want: 100, // No penalties
		},
		{
			name: "document with multiple penalties",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{}, // No rules: -20
				Users: []common.User{
					{Name: "admin"}, // Default user: -15
					{Name: "root"},  // Another default user: -15
				},
				Sysctl: []common.SysctlItem{
					{Tunable: "net.inet.ip.forwarding", Value: "1"},   // Wrong: -5
					{Tunable: "net.inet6.ip6.forwarding", Value: "1"}, // Wrong: -5
					// Missing 2 other tunables: -10 (2 × 5)
				},
			},
			want: 30,
		},
		{
			name: "document with extreme penalties - score clamps to 0",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{}, // No rules: -20
				Users: []common.User{
					{Name: "admin"}, // Default user: -15
					{Name: "root"},  // Default user: -15
					{Name: "user"},  // Default user: -15
					// Add more default users to force negative
					{Name: "admin"}, // Default user: -15
					{Name: "root"},  // Default user: -15
					{Name: "user"},  // Default user: -15
					{Name: "admin"}, // Default user: -15
				},
				Sysctl: []common.SysctlItem{
					{Tunable: "net.inet.ip.forwarding", Value: "1"},   // Wrong: -5
					{Tunable: "net.inet6.ip6.forwarding", Value: "1"}, // Wrong: -5
					{Tunable: "net.inet.tcp.blackhole", Value: "1"},   // Wrong: -5
					{Tunable: "net.inet.udp.blackhole", Value: "0"},   // Wrong: -5
				},
			},
			want: 0, // 100 - 20 - (7*15) - (4*5) = 100 - 20 - 105 - 20 = -45, clamped to 0
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := CalculateSecurityScore(tt.data)
			if got != tt.want {
				t.Errorf("CalculateSecurityScore() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestAssessServiceRisk(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		service string
		want    string
	}{
		{
			name:    "telnet service",
			service: "telnet",
			want:    "🔴 Critical Risk",
		},
		{
			name:    "ftp service",
			service: "ftp",
			want:    "🟠 High Risk",
		},
		{
			name:    "vnc service",
			service: "vnc-server",
			want:    "🟠 High Risk",
		},
		{
			name:    "rdp service",
			service: "rdp",
			want:    "🟡 Medium Risk",
		},
		{
			name:    "ssh service",
			service: "ssh",
			want:    "🟢 Low Risk",
		},
		{
			name:    "https service",
			service: "https",
			want:    "ℹ️ Informational",
		},
		{
			name:    "unknown service",
			service: "unknown",
			want:    "ℹ️ Informational",
		},
		{
			name:    "case insensitive matching",
			service: "TELNET",
			want:    "🔴 Critical Risk",
		},
		{
			name:    "service name contains pattern",
			service: "openssh",
			want:    "🟢 Low Risk",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := AssessServiceRisk(tt.service)
			if got != tt.want {
				t.Errorf("AssessServiceRisk(%v) = %q, want %q", tt.service, got, tt.want)
			}
		})
	}
}

//nolint:funlen // test table or data declaration; length is in data not logic
func TestHasManagementOnWAN(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data *common.CommonDevice
		want bool
	}{
		{
			name: "no rules",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{},
			},
			want: false,
		},
		{
			name: "rule on LAN interface",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"lan"},
						Direction:   common.DirectionIn,
						Destination: common.RuleEndpoint{Port: "443"},
					},
				},
			},
			want: false,
		},
		{
			name: "rule on WAN but outbound",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.DirectionOut,
						Destination: common.RuleEndpoint{Port: "443"},
					},
				},
			},
			want: false,
		},
		{
			name: "rule on WAN with non-management port",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.DirectionIn,
						Destination: common.RuleEndpoint{Port: "9999"},
					},
				},
			},
			want: false,
		},
		{
			name: "rule on WAN with HTTPS port",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.DirectionIn,
						Destination: common.RuleEndpoint{Port: "443"},
					},
				},
			},
			want: true,
		},
		{
			name: "rule on WAN with mixed-case interface name",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"WAN"},
						Direction:   common.DirectionIn,
						Destination: common.RuleEndpoint{Port: "443"},
					},
				},
			},
			want: true,
		},
		{
			name: "rule on WAN with HTTP port",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.DirectionIn,
						Destination: common.RuleEndpoint{Port: "80"},
					},
				},
			},
			want: true,
		},
		{
			name: "rule on WAN with SSH port",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.DirectionIn,
						Destination: common.RuleEndpoint{Port: "22"},
					},
				},
			},
			want: true,
		},
		{
			name: "rule on WAN with alternative HTTP port",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.DirectionIn,
						Destination: common.RuleEndpoint{Port: "8080"},
					},
				},
			},
			want: true,
		},
		{
			name: "rule on WAN with empty direction (defaults to inbound)",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   "",
						Destination: common.RuleEndpoint{Port: "443"},
					},
				},
			},
			want: true,
		},
		{
			name: "rule on WAN with direction any also matches inbound",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.DirectionAny,
						Destination: common.RuleEndpoint{Port: "443"},
					},
				},
			},
			want: true,
		},
		{
			name: "rule on WAN with an unrecognized direction counts as inbound",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.FirewallDirection("sideways"),
						Destination: common.RuleEndpoint{Port: "443"},
					},
				},
			},
			want: true,
		},
		{
			name: "disabled rule on WAN exposes nothing",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Type:        common.RuleTypePass,
						Disabled:    true,
						Destination: common.RuleEndpoint{Port: "443"},
					},
				},
			},
			want: false,
		},
		{
			name: "block rule on WAN exposes nothing",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Type:        common.RuleTypeBlock,
						Destination: common.RuleEndpoint{Port: "22"},
					},
				},
			},
			want: false,
		},
		{
			name: "rule on WAN with a port range holding a management port",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.DirectionIn,
						Destination: common.RuleEndpoint{Port: "80-90"},
					},
				},
			},
			want: true,
		},
		{
			name: "rule on WAN with a port list holding a management port",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.DirectionIn,
						Destination: common.RuleEndpoint{Port: "8443,443"},
					},
				},
			},
			want: true,
		},
		{
			name: "rule on WAN with a port that only holds a management port's digits",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.DirectionIn,
						Destination: common.RuleEndpoint{Port: "1443"},
					},
				},
			},
			want: false,
		},
		{
			name: "rule on WAN with no destination port matches every port",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{
					{
						Interfaces:  []string{"wan"},
						Direction:   common.DirectionIn,
						Destination: common.RuleEndpoint{Address: "any"},
					},
				},
			},
			want: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := hasManagementOnWAN(tt.data)
			if got != tt.want {
				t.Errorf("hasManagementOnWAN() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCheckTunable(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		deviceType  common.DeviceType
		tunables    []common.SysctlItem
		tunableName string
		expected    string
		want        bool
	}{
		{
			name:        "empty tunables",
			tunables:    []common.SysctlItem{},
			tunableName: "net.inet.ip.forwarding",
			expected:    "0",
			want:        false,
		},
		{
			name: "tunable found with correct value",
			tunables: []common.SysctlItem{
				{Tunable: "net.inet.ip.forwarding", Value: "0"},
			},
			tunableName: "net.inet.ip.forwarding",
			expected:    "0",
			want:        true,
		},
		{
			name: "tunable found with incorrect value",
			tunables: []common.SysctlItem{
				{Tunable: "net.inet.ip.forwarding", Value: "1"},
			},
			tunableName: "net.inet.ip.forwarding",
			expected:    "0",
			want:        false,
		},
		{
			name: "tunable not found",
			tunables: []common.SysctlItem{
				{Tunable: "net.inet.ip.forwarding", Value: "0"},
			},
			tunableName: "net.inet6.ip6.forwarding",
			expected:    "0",
			want:        false,
		},
		{
			name: "multiple tunables",
			tunables: []common.SysctlItem{
				{Tunable: "net.inet.ip.forwarding", Value: "0"},
				{Tunable: "net.inet6.ip6.forwarding", Value: "0"},
				{Tunable: "net.inet.tcp.blackhole", Value: "2"},
			},
			tunableName: "net.inet.tcp.blackhole",
			expected:    "2",
			want:        true,
		},
		{
			name:       "opnsense keyword reads as the firewall default",
			deviceType: common.DeviceTypeOPNsense,
			tunables: []common.SysctlItem{
				{Tunable: "net.inet.ip.forwarding", Value: "0"},
				{Tunable: "net.inet.tcp.blackhole", Value: "default"},
			},
			tunableName: "net.inet.tcp.blackhole",
			expected:    "2",
			want:        true,
		},
		{
			name:       "opnsense empty blackhole depends on the release",
			deviceType: common.DeviceTypeOPNsense,
			tunables: []common.SysctlItem{
				{Tunable: "net.inet.ip.forwarding", Value: "0"},
				{Tunable: "net.inet.udp.blackhole", Value: ""},
			},
			tunableName: "net.inet.udp.blackhole",
			expected:    "1",
			want:        false,
		},
		{
			name:        "keyword on a device of unknown type is read as written",
			tunables:    []common.SysctlItem{{Tunable: "net.inet.tcp.blackhole", Value: "default"}},
			tunableName: "net.inet.tcp.blackhole",
			expected:    "2",
			want:        false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			device := &common.CommonDevice{DeviceType: tt.deviceType, Sysctl: tt.tunables}
			got := checkTunable(device, tt.tunableName, tt.expected)
			if got != tt.want {
				t.Errorf("checkTunable(%s, %s) = %v, want %v", tt.tunableName, tt.expected, got, tt.want)
			}
		})
	}
}

// TestCheckTunable_PaddedRowReadsAsBefore pins checkTunable on OPNsense when a
// padded row names the tunable. OPNsense 16.7 to 20.1 apply that row and later
// releases skip it, so nothing is resolved: the first row naming it exactly
// must hold the expected value as written, and so must every padded row.
func TestCheckTunable_PaddedRowReadsAsBefore(t *testing.T) {
	t.Parallel()

	const tb = "net.inet.tcp.blackhole"

	tests := []struct {
		name string
		rows []common.SysctlItem
		want bool
	}{
		{
			"expected value then padded row holding another",
			[]common.SysctlItem{{Tunable: tb, Value: "2"}, {Tunable: tb + " ", Value: "0"}},
			false,
		},
		{
			"expected value then padded row holding it too",
			[]common.SysctlItem{{Tunable: tb, Value: "2"}, {Tunable: tb + " ", Value: "2"}},
			true,
		},
		{
			"first exact row decides",
			[]common.SysctlItem{{Tunable: tb, Value: "0"}, {Tunable: tb + " ", Value: "2"}, {Tunable: tb, Value: "2"}},
			false,
		},
		{
			"keyword read as written",
			[]common.SysctlItem{{Tunable: tb, Value: "default"}, {Tunable: tb + ".", Value: "2"}},
			false,
		},
		{"padded row only", []common.SysctlItem{{Tunable: tb + " ", Value: "2"}}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			device := &common.CommonDevice{DeviceType: common.DeviceTypeOPNsense, Sysctl: tt.rows}
			if got := checkTunable(device, tb, "2"); got != tt.want {
				t.Errorf("checkTunable(%s, 2) = %v, want %v", tb, got, tt.want)
			}
		})
	}
}

// TestCalculateSecurityScore_Tunables pins the tunable penalty at the score
// level: the device type reaches checkTunable, so the keyword resolves on
// OPNsense only, and the later of two rows decides.
func TestCalculateSecurityScore_Tunables(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		data *common.CommonDevice
		want int
	}{
		{
			name: "opnsense blackhole tunables at the keyword take no penalty",
			data: &common.CommonDevice{
				DeviceType:    common.DeviceTypeOPNsense,
				FirewallRules: []common.FirewallRule{{Type: common.RuleTypePass}},
				Sysctl: []common.SysctlItem{
					{Tunable: "net.inet.tcp.blackhole", Value: "default"},
					{Tunable: "net.inet.udp.blackhole", Value: "default"},
				},
			},
			want: 90, // 100 - 10 (2 forwarding tunables × 5)
		},
		{
			name: "the keyword is read as written off opnsense",
			data: &common.CommonDevice{
				FirewallRules: []common.FirewallRule{{Type: common.RuleTypePass}},
				Sysctl: []common.SysctlItem{
					{Tunable: "net.inet.tcp.blackhole", Value: "default"},
					{Tunable: "net.inet.udp.blackhole", Value: "default"},
				},
			},
			want: 80, // 100 - 20 (4 tunables × 5)
		},
		{
			name: "the later of two rows decides",
			data: &common.CommonDevice{
				DeviceType:    common.DeviceTypeOPNsense,
				FirewallRules: []common.FirewallRule{{Type: common.RuleTypePass}},
				Sysctl: []common.SysctlItem{
					{Tunable: "net.inet.tcp.blackhole", Value: "2"},
					{Tunable: "net.inet.tcp.blackhole", Value: "0"},
					{Tunable: "net.inet.udp.blackhole", Value: "0"},
					{Tunable: "net.inet.udp.blackhole", Value: "1"},
				},
			},
			want: 85, // 100 - 15 (2 forwarding tunables and TCP blackhole × 5)
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := CalculateSecurityScore(tt.data); got != tt.want {
				t.Errorf("CalculateSecurityScore() = %d, want %d", got, tt.want)
			}
		})
	}
}

func TestIsDefaultUser(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		user common.User
		want bool
	}{
		{"admin user", common.User{Name: "admin"}, true},
		{"root user", common.User{Name: "root"}, true},
		{"user user", common.User{Name: "user"}, true},
		{"admin uppercase", common.User{Name: "ADMIN"}, true},
		{"root mixed case", common.User{Name: "Root"}, true},
		{"custom user", common.User{Name: "customuser"}, false},
		{"empty name", common.User{Name: ""}, false},
		{"similar name", common.User{Name: "administrator"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := isDefaultUser(tt.user)
			if got != tt.want {
				t.Errorf("isDefaultUser(%v) = %v, want %v", tt.user, got, tt.want)
			}
		})
	}
}
