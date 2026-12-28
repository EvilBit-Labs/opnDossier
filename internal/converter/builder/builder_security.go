// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package builder

import (
	"bytes"
	"strconv"
	"strings"

	"github.com/EvilBit-Labs/opnDossier/internal/converter/formatters"
	common "github.com/EvilBit-Labs/opnDossier/pkg/model"
	"github.com/nao1215/markdown"
)

// writeSecuritySection writes the security configuration section to the markdown instance.
func (b *MarkdownBuilder) writeSecuritySection(md *markdown.Markdown, data *common.CommonDevice) {
	md.H2("Security Configuration")
	writePacketFilterWarning(md, data.System)
	md.H3("NAT Configuration")

	natSummary := data.NATSummary()
	if natSummary.Mode != "" || data.NAT.OutboundMode != "" {
		md.H4("NAT Summary")
		mode := natSummary.Mode
		if mode == "" {
			mode = data.NAT.OutboundMode
		}
		md.PlainTextf("%s: %s", markdown.Bold("NAT Mode"), formatters.EscapeMarkdownValue(string(mode))).LF().
			PlainTextf("%s: %s", markdown.Bold("NAT Reflection Disabled (global and port forwards)"), formatters.FormatBool(natSummary.ReflectionDisabled)).
			LF().
			PlainTextf(
				"%s: %s",
				markdown.Bold("Port Forward State Sharing"),
				formatters.FormatBool(natSummary.PfShareForward),
			).LF().
			PlainTextf("%s: %d", markdown.Bold("Outbound Rules"), len(natSummary.OutboundRules)).LF().
			PlainTextf("%s: %d", markdown.Bold("Inbound Rules"), len(natSummary.InboundRules))

		if natSummary.ReflectionDisabled {
			md.Note(
				"NAT reflection is properly disabled, preventing potential security issues where internal clients can access internal services via external IP addresses.",
			)
		} else {
			md.Warning(
				"NAT reflection is enabled, which may allow internal clients to access internal services via external IP addresses. Consider disabling if not needed.",
			)
		}
	}

	b.WriteOutboundNATTable(md.H4("Outbound NAT (Source Translation)"), natSummary.OutboundRules)
	b.WriteInboundNATTable(md.H4("Inbound NAT (Port Forwarding)"), natSummary.InboundRules)

	if len(natSummary.InboundRules) > 0 {
		md.Warning(
			"Inbound NAT rules (port forwarding) increase the attack surface by exposing internal services to external networks. Ensure these rules are necessary and properly secured.",
		)
	}

	if len(data.FirewallRules) > 0 {
		b.WriteFirewallRulesTable(md.H3("Firewall Rules"), data.FirewallRules)
	}

	// IDS/Suricata Configuration
	b.writeIDSSection(md, data)
}

// BuildSecuritySection builds the security configuration section.
func (b *MarkdownBuilder) BuildSecuritySection(data *common.CommonDevice) string {
	var buf bytes.Buffer
	md := markdown.NewMarkdown(&buf)
	b.writeSecuritySection(md, data)
	return renderMarkdown(md)
}

// writeIDSSection writes the IDS/Suricata configuration section to the markdown instance.
func (b *MarkdownBuilder) writeIDSSection(md *markdown.Markdown, data *common.CommonDevice) {
	ids := data.IDS
	if ids == nil || !ids.Enabled {
		return
	}

	md.H3("Intrusion Detection System (IDS/Suricata)")

	// Detection mode
	detectionMode := "IDS"
	if ids.IPSMode {
		detectionMode = "IPS"
	}

	// Configuration summary table
	configRows := [][]string{
		{"**Status**", labelEnabled},
		{"**Mode**", detectionMode},
	}

	if ids.Detect.Profile != "" {
		configRows = append(
			configRows,
			[]string{"**Detection Profile**", formatters.EscapeTableContent(ids.Detect.Profile)},
		)
	}

	if ids.MPMAlgo != "" {
		configRows = append(
			configRows,
			[]string{"**Pattern Matching Algorithm**", formatters.EscapeTableContent(ids.MPMAlgo)},
		)
	}

	configRows = append(
		configRows,
		[]string{"**Promiscuous Mode**", formatters.FormatBoolStatus(ids.Promiscuous)},
	)

	if ids.DefaultPacketSize != "" {
		configRows = append(
			configRows,
			[]string{"**Default Packet Size**", formatters.EscapeTableContent(ids.DefaultPacketSize)},
		)
	}

	md.H4("Configuration Summary").
		Table(markdown.TableSet{
			Header: []string{colSetting, colValue},
			Rows:   configRows,
		})

	// Monitored interfaces
	if len(ids.Interfaces) > 0 {
		md.H4("Monitored Interfaces")
		interfaceItems := make([]string, 0, len(ids.Interfaces))
		for _, iface := range ids.Interfaces {
			interfaceItems = append(interfaceItems, formatters.CodeSpan(iface))
		}
		md.BulletList(interfaceItems...)
	}

	// Home networks
	if len(ids.HomeNetworks) > 0 {
		md.H4("Home Networks")
		netItems := make([]string, 0, len(ids.HomeNetworks))
		for _, net := range ids.HomeNetworks {
			netItems = append(netItems, formatters.CodeSpan(net))
		}
		md.BulletList(netItems...)
	}

	// Logging configuration
	logRows := [][]string{
		{"**Syslog**", formatters.FormatBoolStatus(ids.SyslogEnabled)},
		{"**EVE Syslog**", formatters.FormatBoolStatus(ids.SyslogEveEnabled)},
	}

	if ids.LogPayload != "" {
		logRows = append(logRows, []string{"**Payload Logging**", formatters.EscapeTableContent(ids.LogPayload)})
	}

	if ids.Verbosity != "" {
		logRows = append(logRows, []string{"**Verbosity**", formatters.EscapeTableContent(ids.Verbosity)})
	}

	if ids.AlertLogrotate != "" {
		logRows = append(logRows, []string{"**Log Rotation**", formatters.EscapeTableContent(ids.AlertLogrotate)})
	}

	if ids.AlertSaveLogs != "" {
		logRows = append(logRows, []string{"**Log Retention**", formatters.EscapeTableContent(ids.AlertSaveLogs)})
	}

	md.H4("Logging Configuration").
		Table(markdown.TableSet{
			Header: []string{colSetting, colValue},
			Rows:   logRows,
		})

	// Security notes
	if !ids.IPSMode {
		md.Tip(
			"Consider enabling IPS mode for active threat prevention. IDS mode only detects threats without blocking them.",
		)
	} else {
		md.Note(
			"IPS mode is active. Suricata will actively block detected threats based on configured rules.",
		)
	}

	if ids.SyslogEveEnabled {
		md.Note(
			"EVE JSON logging is enabled via syslog, which supports SIEM integration for centralized threat monitoring.",
		)
	}
}

// BuildIDSSection builds the IDS/Suricata configuration section.
func (b *MarkdownBuilder) BuildIDSSection(data *common.CommonDevice) string {
	var buf bytes.Buffer
	md := markdown.NewMarkdown(&buf)
	b.writeIDSSection(md, data)
	return renderMarkdown(md)
}

// WriteFirewallRulesTable writes a firewall rules table and returns md for chaining.
func (b *MarkdownBuilder) WriteFirewallRulesTable(
	md *markdown.Markdown,
	rules []common.FirewallRule,
) *markdown.Markdown {
	return md.Table(*BuildFirewallRulesTableSet(rules))
}

// BuildFirewallRulesTableSet builds the table data for firewall rules.
func BuildFirewallRulesTableSet(rules []common.FirewallRule) *markdown.TableSet {
	headers := []string{
		"#",
		colInterface,
		"Action",
		"IP Ver",
		"Proto",
		"Source",
		"Destination",
		"Target",
		"Source Port",
		"Dest Port",
		colEnabled,
		colDescription,
	}

	rows := make([][]string, 0, len(rules))
	for i, rule := range rules {
		source := endpointAddress(rule.Source)
		dest := endpointAddress(rule.Destination)

		interfaceLinks := formatters.FormatInterfacesAsLinks(rule.Interfaces)

		rows = append(rows, []string{
			strconv.Itoa(i + 1),
			interfaceLinks,
			formatters.EscapeTableContent(string(rule.Type)),
			formatters.EscapeTableContent(string(rule.IPProtocol)),
			formatters.EscapeTableContent(rule.Protocol),
			formatters.EscapeTableContent(source),
			formatters.EscapeTableContent(dest),
			formatters.EscapeTableContent(rule.Target),
			formatters.EscapeTableContent(rule.Source.Port),
			formatters.EscapeTableContent(rule.Destination.Port),
			formatters.FormatBoolInverted(rule.Disabled),
			formatters.EscapeTableContent(rule.Description),
		})
	}

	return &markdown.TableSet{
		Header: headers,
		Rows:   rows,
	}
}

// endpointAddress returns the address shown for a rule endpoint, "any" when it
// has none, prefixed with "!" when the endpoint is negated as OPNsense lists it.
// Both firewalls ignore negation on any, so a negated any is shown as any; a
// network such as 0.0.0.0/0 keeps the marker, because they do negate it.
func endpointAddress(ep common.RuleEndpoint) string {
	address := ep.Address
	if address == "" {
		address = destinationAny
	}

	if ep.Negated && !strings.EqualFold(address, destinationAny) {
		return "!" + address
	}

	return address
}

// writePacketFilterWarning leads the security section with a warning when
// packet filtering is disabled: the NAT and firewall rules listed below it
// describe nothing the firewall enforces, and a reader of the tables alone would
// take them for the live policy.
func writePacketFilterWarning(md *markdown.Markdown, sys common.System) {
	if !sys.PacketFilterDisabled {
		return
	}

	md.Warning(
		"All packet filtering is disabled. The firewall loads none of the NAT or firewall rules below, applies no block option, and every service it runs is reachable from every interface, the WAN included.",
	)
}
