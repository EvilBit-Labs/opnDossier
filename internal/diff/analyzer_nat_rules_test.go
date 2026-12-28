// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package diff

import (
	"strings"
	"testing"

	common "github.com/EvilBit-Labs/opnDossier/pkg/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNATRulesEqual_ComparesEveryField guards the under-reporting that
// motivated per-rule NAT comparison. A field missing from the equality helper
// does not weaken a diff entry, it removes the entry.
func TestNATRulesEqual_ComparesEveryField(t *testing.T) {
	t.Parallel()

	assertEqualityCoversEveryField(t, natRulesEqual, map[string]string{
		"UUID": "identity; the pairing keys on it",
	})
}

// TestInboundNATRulesEqual_ComparesEveryField is the same guard for port
// forwards, where InternalIP is the translation target.
func TestInboundNATRulesEqual_ComparesEveryField(t *testing.T) {
	t.Parallel()

	assertEqualityCoversEveryField(t, inboundNATRulesEqual, map[string]string{
		"UUID": "identity; the pairing keys on it",
	})
}

// TestCompareNAT_DetectsContentChanges is the end-to-end half: CompareNAT
// compared only len(OutboundRules) and len(InboundRules), so any edit that left
// the counts intact reported nothing at all. Only port forwards saved by
// OPNsense 26.1 or later carry a UUID, so this is the path most real configs
// take.
func TestCompareNAT_DetectsContentChanges(t *testing.T) {
	t.Parallel()

	base := common.NATConfig{
		OutboundMode: common.OutboundAdvanced,
		OutboundRules: []common.NATRule{{
			Interfaces: []string{"wan"}, Protocol: "tcp", Description: "lan egress",
			Source: common.RuleEndpoint{Address: "192.168.1.0/24"},
			Target: "203.0.113.1",
		}},
		InboundRules: []common.InboundNATRule{{
			Interfaces: []string{"wan"}, Protocol: "tcp", Description: "web",
			ExternalPort: "443", InternalIP: "192.168.1.10", InternalPort: "443",
		}},
	}

	tests := []struct {
		name    string
		mutate  func(*common.NATConfig)
		wantHit string
	}{
		{"outbound target retargeted", func(c *common.NATConfig) {
			c.OutboundRules[0].Target = "203.0.113.99"
		}, "outbound NAT rule"},
		{"outbound moved to another interface", func(c *common.NATConfig) {
			c.OutboundRules[0].Interfaces = []string{"opt1"}
		}, "outbound NAT rule"},
		{"outbound disabled", func(c *common.NATConfig) {
			c.OutboundRules[0].Disabled = true
		}, "outbound NAT rule"},
		{"outbound source negated", func(c *common.NATConfig) {
			c.OutboundRules[0].Source.Negated = true
		}, "outbound NAT rule"},
		{"port forward retargeted to another host", func(c *common.NATConfig) {
			c.InboundRules[0].InternalIP = "192.168.1.66"
		}, "port forward"},
		{"port forward internal port changed", func(c *common.NATConfig) {
			c.InboundRules[0].InternalPort = "8443"
		}, "port forward"},
		{"port forward logging turned off", func(c *common.NATConfig) {
			c.InboundRules[0].Log = false
			c.InboundRules[0].NoRDR = true
		}, "port forward"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			oldCfg := deepCopyNAT(base)
			newCfg := deepCopyNAT(base)
			tt.mutate(&newCfg)

			changes := NewAnalyzer().CompareNAT(oldCfg, newCfg)

			require.NotEmpty(t, changes, "a NAT content change must produce a diff entry")

			var found bool
			for _, c := range changes {
				if c.Type == ChangeModified && strings.Contains(c.Description, tt.wantHit) {
					found = true
				}
			}
			assert.True(t, found, "expected a modified %s entry, got %+v", tt.wantHit, changes)
		})
	}
}

// TestCompareNAT_PortForwardResequence_ShowsBothValues covers a port forward
// moved within the ruleset. OPNsense 26.1 and later record its place as a
// sequence, which reaches the model as Priority, and a change there must not
// read as an entry with identical old and new values.
func TestCompareNAT_PortForwardResequence_ShowsBothValues(t *testing.T) {
	t.Parallel()

	oldCfg := common.NATConfig{InboundRules: []common.InboundNATRule{{
		UUID: "b2b2b2b2-0000-4000-8000-000000000001", Interfaces: []string{"wan"}, Protocol: "tcp",
		Description: "web", InternalIP: "192.168.1.10", LocalPort: "8443", Priority: 100,
	}}}
	newCfg := deepCopyNAT(oldCfg)
	newCfg.InboundRules[0].Priority = 300

	changes := NewAnalyzer().CompareNAT(oldCfg, newCfg)
	require.Len(t, changes, 1)
	assert.Equal(t, ChangeModified, changes[0].Type)
	assert.Contains(t, changes[0].OldValue, "priority=100")
	assert.Contains(t, changes[0].NewValue, "priority=300")
}

// TestCompareNAT_LabelAndPoolChanges_ShowBothValues covers the fields the
// equality helpers compare but the formatters used to omit. Without them a
// category-only or pool-option-only edit produced a Modified entry whose old
// and new text read the same, so the operator could not tell what changed.
func TestCompareNAT_LabelAndPoolChanges_ShowBothValues(t *testing.T) {
	t.Parallel()

	base := common.NATConfig{
		OutboundMode: common.OutboundAdvanced,
		OutboundRules: []common.NATRule{{
			Interfaces: []string{"wan"}, Protocol: "tcp", Description: "lan egress",
			Source: common.RuleEndpoint{Address: "192.168.1.0/24"}, Target: "203.0.113.1",
			Category: "Egress", PoolOpts: "round-robin",
		}},
		InboundRules: []common.InboundNATRule{{
			UUID: "b2b2b2b2-0000-4000-8000-000000000002", Interfaces: []string{"wan"}, Protocol: "tcp",
			Description: "mail", InternalIP: "192.168.1.20", LocalPort: "25",
			Category: "Mail", PoolOpts: "round-robin",
		}},
	}

	tests := []struct {
		name    string
		mutate  func(*common.NATConfig)
		wantOld string
		wantNew string
	}{
		{"port forward recategorized", func(c *common.NATConfig) {
			c.InboundRules[0].Category = "Legacy"
		}, "category=Mail", "category=Legacy"},
		{"port forward pool option changed", func(c *common.NATConfig) {
			c.InboundRules[0].PoolOpts = "source-hash"
		}, "poolopts=round-robin", "poolopts=source-hash"},
		{"outbound rule recategorized", func(c *common.NATConfig) {
			c.OutboundRules[0].Category = "Legacy"
		}, "category=Egress", "category=Legacy"},
		{"outbound pool option changed", func(c *common.NATConfig) {
			c.OutboundRules[0].PoolOpts = "source-hash"
		}, "poolopts=round-robin", "poolopts=source-hash"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			oldCfg := deepCopyNAT(base)
			newCfg := deepCopyNAT(base)
			tt.mutate(&newCfg)

			changes := NewAnalyzer().CompareNAT(oldCfg, newCfg)
			require.Len(t, changes, 1)
			assert.Equal(t, ChangeModified, changes[0].Type)
			assert.Contains(t, changes[0].OldValue, tt.wantOld)
			assert.Contains(t, changes[0].NewValue, tt.wantNew)
			assert.NotEqual(t, changes[0].OldValue, changes[0].NewValue,
				"a Modified entry must show what changed")
		})
	}
}

// TestFormatNATRules_OmitEmptyLabelAndPool pins that the two optional fields
// stay out of the text when unset, so unchanged rules keep their short form.
func TestFormatNATRules_OmitEmptyLabelAndPool(t *testing.T) {
	t.Parallel()

	in := formatInboundNATRule(common.InboundNATRule{Interfaces: []string{"wan"}, InternalIP: "10.0.0.1"})
	assert.NotContains(t, in, "category=")
	assert.NotContains(t, in, "poolopts=")

	out := formatNATRule(common.NATRule{Interfaces: []string{"wan"}, Target: "10.0.0.1"})
	assert.NotContains(t, out, "category=")
	assert.NotContains(t, out, "poolopts=")
}

// deepCopyNAT clones the slices so table cases cannot mutate each other.
func deepCopyNAT(c common.NATConfig) common.NATConfig {
	out := c
	out.OutboundRules = make([]common.NATRule, len(c.OutboundRules))
	copy(out.OutboundRules, c.OutboundRules)
	for i := range out.OutboundRules {
		out.OutboundRules[i].Interfaces = append([]string(nil), c.OutboundRules[i].Interfaces...)
	}
	out.InboundRules = make([]common.InboundNATRule, len(c.InboundRules))
	copy(out.InboundRules, c.InboundRules)
	for i := range out.InboundRules {
		out.InboundRules[i].Interfaces = append([]string(nil), c.InboundRules[i].Interfaces...)
	}
	return out
}

// TestNatRuleDescription covers the heading for an outbound NAT rule. A rule
// with no description is named by its source and target, and a negated source
// carries the marker as the firewall-rule heading does (#930). The heading has
// no any-fallback: an empty source reads as unknown whether or not it is
// negated.
func TestNatRuleDescription(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		rule common.NATRule
		want string
	}{
		{
			name: "description wins",
			rule: common.NATRule{
				Description: "NAT MGMT to WAN1",
				Source:      common.RuleEndpoint{Address: "lan", Negated: true},
			},
			want: "NAT MGMT to WAN1",
		},
		{
			name: "negated source",
			rule: common.NATRule{Source: common.RuleEndpoint{Address: "lan", Negated: true}, Target: "11.22.33.44"},
			want: "!lan -> 11.22.33.44",
		},
		{
			name: "negated any stays any",
			rule: common.NATRule{Source: common.RuleEndpoint{Address: "any", Negated: true}, Target: "11.22.33.44"},
			want: "any -> 11.22.33.44",
		},
		{
			name: "empty source",
			rule: common.NATRule{Target: "11.22.33.44"},
			want: "unknown -> 11.22.33.44",
		},
		{
			name: "negated empty source",
			rule: common.NATRule{Source: common.RuleEndpoint{Negated: true}, Target: "11.22.33.44"},
			want: "unknown -> 11.22.33.44",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, natRuleDescription(tt.rule))
		})
	}
}
