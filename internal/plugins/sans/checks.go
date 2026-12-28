// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package sans

import (
	"slices"
	"strings"

	"github.com/EvilBit-Labs/opnDossier/internal/analysis"
	common "github.com/EvilBit-Labs/opnDossier/pkg/model"
)

// Service ports the checks look for.
const (
	telnetPort     = 23
	dnsPort        = 53
	smtpPort       = 25
	submissionPort = 587
	smtpsPort      = 465
)

// dangerousPorts lists service ports that should never be exposed on WAN.
var dangerousPorts = []int{
	telnetPort,
	135,  // MS RPC
	136,  // Profile Naming System
	137,  // NetBIOS Name Service
	138,  // NetBIOS Datagram Service
	139,  // NetBIOS Session Service
	161,  // SNMP
	162,  // SNMP Trap
	445,  // SMB/CIFS
	2049, // NFS
}

// smtpPorts lists the mail submission and relay ports.
var smtpPorts = []int{smtpPort, submissionPort, smtpsPort}

// Protocol values that pass TCP and ICMP. Both vendors' legacy stores write
// tcp/udp for a rule that passes TCP and UDP, and convertFilterModelRule
// lower-cases the filter model's TCP/UDP to it. The filter model can also name
// ICMPv6 as IPV6-ICMP, its protocol list being /etc/protocols, and both
// firewalls load icmp with inet6 as that same protocol (FilterRule.php
// L317-L319, filter.inc L4488-L4489), so the two spellings count alike.
var (
	tcpProtocols  = []string{"tcp", "tcp/udp"}
	icmpProtocols = []string{"icmp", "ipv6-icmp"}
)

// defaultUsernames contains factory-default account names that indicate
// credentials have not been customized. Comparisons are case-insensitive.
var defaultUsernames = []string{"admin", "root"}

// appLayerProxyPackages lists package names that provide application-layer filtering.
var appLayerProxyPackages = []string{
	"os-haproxy",
	"os-squid",
	"os-nginx",
	"os-postfix",
	"os-ftp-proxy",
	"haproxy",
	"squid",
}

// isDMZOrOPTInterface reports whether the interface name represents a DMZ or OPT interface.
func isDMZOrOPTInterface(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, "dmz") ||
		strings.HasPrefix(lower, "opt")
}

// enabledPassRules returns all enabled pass rules from the device.
func enabledPassRules(device *common.CommonDevice) []common.FirewallRule {
	var rules []common.FirewallRule
	for _, r := range device.FirewallRules {
		if !r.Disabled && r.Type == common.RuleTypePass {
			rules = append(rules, r)
		}
	}
	return rules
}

// ruleMatchesProtocol reports whether r passes one of protocols, compared
// without regard to case, or has an empty or any protocol, which passes every
// protocol (analysis.IsAnyProtocol).
func ruleMatchesProtocol(r common.FirewallRule, protocols []string) bool {
	if analysis.IsAnyProtocol(r.Protocol) {
		return true
	}

	return slices.ContainsFunc(protocols, func(p string) bool {
		return strings.EqualFold(r.Protocol, p)
	})
}

// ruleAppliesToWAN reports whether a firewall rule applies to any WAN
// interface. It delegates to the shared RuleReachability helper so unscoped
// floating rules (empty interface list, resolved against the device's live
// interfaces) are not missed.
func ruleAppliesToWAN(rule common.FirewallRule, device *common.CommonDevice) bool {
	return analysis.RuleReachability(rule, device) == analysis.WANReachable
}

// portMatch is what endpointPortMatch finds out about an endpoint's ports.
type portMatch int

const (
	// portNotNamed: the ports are known and include none of those asked about.
	portNotNamed portMatch = iota
	// portNamed: the ports include at least one of those asked about.
	portNamed
	// portUnknown: the ports that could be read include none of those asked
	// about, and some could not be read, so the answer is not known.
	portUnknown
)

// fullRange says how endpointPortMatch reads a set that spans every port.
type fullRange int

const (
	// fullRangeNamesPort: a range such as 1-65535 names every port in it, as
	// SANS-FW-014 has always read it.
	fullRangeNamesPort fullRange = iota
	// fullRangeIsAnyPort: a set spanning every port reads as the any-port
	// wildcard, which the check does not count. pfSense writes no port
	// statement at all for 1-65535, so the two are the same rule.
	fullRangeIsAnyPort
)

// endpointPortMatch reports whether an endpoint's port names any of ports, as
// a number, a range or a service name. A port alias is resolved through the
// device's named objects, nested aliases included, since a rule in either
// store can name one and the alias then decides what the rule passes. A port
// the readable part names decides the answer even when another part cannot be
// read, such as a cyclic member or a service name the analysis does not know.
// An any-port endpoint names no port in particular.
func endpointPortMatch(
	ep common.RuleEndpoint,
	objects common.NamedObjects,
	full fullRange,
	ports ...int,
) portMatch {
	set := analysis.EndpointPorts(ep, objects)

	if full == fullRangeIsAnyPort && set.CoversEveryPort() {
		return portNotNamed
	}

	switch {
	case set.ContainsAny(ports...):
		return portNamed
	case !set.Complete():
		return portUnknown
	default:
		return portNotNamed
	}
}

// matchesNoPort reports whether either endpoint of r resolves to a port set
// read in full that holds no port, as a disabled port alias or one with no
// members does. Such a rule matches no traffic: a disabled alias loads as a
// port that matches nothing (filter.inc L607-L611), and the ruleset skips a
// rule whose port alias has no content (Rule.php L113-L123). A set known only in part
// is never treated this way.
func matchesNoPort(r common.FirewallRule, objects common.NamedObjects) bool {
	return analysis.EndpointPorts(r.Source, objects).MatchesNothing() ||
		analysis.EndpointPorts(r.Destination, objects).MatchesNothing()
}

// checkDefaultDeny verifies the firewall has a default deny policy.
// If no rules exist, OPNsense/pfSense default deny is assumed compliant.
// If pass rules exist without any block/reject rules, it fails.
func (sp *Plugin) checkDefaultDeny(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	rules := device.FirewallRules
	if len(rules) == 0 {
		// No rules — default deny is implicit on OPNsense/pfSense.
		return checkResult{Result: true, Known: true}
	}

	hasBlock := false
	hasAnyAnyPass := false

	for _, r := range rules {
		if r.Disabled {
			continue
		}
		if r.Type == common.RuleTypeBlock || r.Type == common.RuleTypeReject {
			hasBlock = true
		}
		if r.Type == common.RuleTypePass &&
			analysis.IsAnyEndpoint(r.Source) &&
			analysis.IsAnyEndpoint(r.Destination) {
			hasAnyAnyPass = true
		}
	}

	// Fail if there is an any-any pass without any block rules.
	if hasAnyAnyPass && !hasBlock {
		return checkResult{Result: false, Known: true}
	}

	return checkResult{Result: true, Known: true}
}

// checkExplicitRules verifies all enabled pass rules have non-empty descriptions.
func (sp *Plugin) checkExplicitRules(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	passRules := enabledPassRules(device)
	if len(passRules) == 0 {
		return checkResult{Result: true, Known: true}
	}

	for _, r := range passRules {
		if strings.TrimSpace(r.Description) == "" {
			return checkResult{Result: false, Known: true}
		}
	}

	return checkResult{Result: true, Known: true}
}

// checkZoneSeparation verifies the device has at least 2 enabled network
// interfaces for network zone separation. Loopback, interface groups and the
// other pseudo-interfaces OPNsense registers are not zones
// (analysis.IsNetworkZone).
func (sp *Plugin) checkZoneSeparation(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	//nolint:mnd // Zone separation requires at minimum 2 interfaces (e.g., WAN + LAN)
	return checkResult{Result: analysis.CountNetworkZones(device) >= 2, Known: true}
}

// checkComprehensiveLogging verifies syslog is enabled with at least
// filter or auth logging active.
func (sp *Plugin) checkComprehensiveLogging(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	if !device.Syslog.Enabled {
		return checkResult{Result: false, Known: true}
	}

	hasSubLogging := device.Syslog.FilterLogging || device.Syslog.AuthLogging
	return checkResult{Result: hasSubLogging, Known: true}
}

// checkRulesetOrdering verifies that block/reject rules appear before pass rules.
// This ensures anti-spoofing protections are evaluated first.
func (sp *Plugin) checkRulesetOrdering(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	rules := device.FirewallRules
	if len(rules) == 0 {
		return checkResult{Result: true, Known: true}
	}

	seenPass := false

	for _, r := range rules {
		if r.Disabled {
			continue
		}
		if r.Type == common.RuleTypePass {
			seenPass = true
		}
	}

	// Check whether ALL block rules come before the first pass rule.
	firstPassIdx := -1
	lastBlockIdx := -1

	for i, r := range rules {
		if r.Disabled {
			continue
		}
		if r.Type == common.RuleTypePass && firstPassIdx == -1 {
			firstPassIdx = i
		}
		if r.Type == common.RuleTypeBlock || r.Type == common.RuleTypeReject {
			lastBlockIdx = i
		}
	}

	// No block rules at all — can't verify ordering, but no anti-spoofing present.
	if lastBlockIdx == -1 {
		// If there are pass rules but no blocks, we cannot confirm ordering.
		if seenPass {
			return checkResult{Result: false, Known: true}
		}
		return checkResult{Result: true, Known: true}
	}

	// No pass rules — ordering is trivially correct.
	if firstPassIdx == -1 {
		return checkResult{Result: true, Known: true}
	}

	// If all block rules appear before the first pass rule.
	return checkResult{Result: lastBlockIdx < firstPassIdx, Known: true}
}

// checkAppLayerFiltering checks for installed proxy packages that provide
// application-layer filtering. This is a PARTIAL check.
func (sp *Plugin) checkAppLayerFiltering(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	for _, pkg := range device.Packages {
		if !pkg.Installed {
			continue
		}
		pkgLower := strings.ToLower(pkg.Name)
		if slices.Contains(appLayerProxyPackages, pkgLower) {
			return checkResult{Result: true, Known: true}
		}
	}

	// Also check firmware plugins string.
	for plugin := range strings.SplitSeq(device.System.Firmware.Plugins, ",") {
		pluginLower := strings.ToLower(strings.TrimSpace(plugin))
		if slices.Contains(appLayerProxyPackages, pluginLower) {
			return checkResult{Result: true, Known: true}
		}
	}

	return checkResult{Result: false, Known: true}
}

// checkStatefulInspection verifies all pass rules that pass TCP, tcp/udp and
// any-protocol rules included, have a StateType containing "state" (e.g.,
// "keep state", "sloppy state").
func (sp *Plugin) checkStatefulInspection(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	hasTCPPass := false
	for _, r := range enabledPassRules(device) {
		if !ruleMatchesProtocol(r, tcpProtocols) {
			continue
		}
		hasTCPPass = true
		if !strings.Contains(strings.ToLower(r.StateType), "state") {
			return checkResult{Result: false, Known: true}
		}
	}

	if !hasTCPPass {
		// No TCP pass rules — cannot evaluate.
		return unknown
	}

	return checkResult{Result: true, Known: true}
}

// checkDMZConfiguration verifies a DMZ or OPT interface is configured.
func (sp *Plugin) checkDMZConfiguration(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	for _, iface := range device.Interfaces {
		if iface.Enabled && isDMZOrOPTInterface(iface.Name) {
			return checkResult{Result: true, Known: true}
		}
	}

	return checkResult{Result: false, Known: true}
}

// checkAntiSpoofing verifies WAN interfaces have BlockPrivate and BlockBogons enabled.
func (sp *Plugin) checkAntiSpoofing(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	hasWAN := false
	for _, iface := range device.Interfaces {
		if analysis.InterfaceReachability(iface, device) != analysis.WANReachable {
			continue
		}
		hasWAN = true
		if !iface.BlockPrivate || !iface.BlockBogons {
			return checkResult{Result: false, Known: true}
		}
	}

	if !hasWAN {
		return unknown
	}

	return checkResult{Result: true, Known: true}
}

// sysctlSourceRoute and sysctlAcceptSourceRoute are the tunables SANS-FW-013
// reads.
const (
	sysctlSourceRoute       = "net.inet.ip.sourceroute"
	sysctlAcceptSourceRoute = "net.inet.ip.accept_sourceroute"
)

// checkSourceRouting verifies sysctl settings disable IP source routing. A
// tunable left at its default reads as the value in effect on the firewall
// (analysis.EffectiveSysctl). When a padded row names either tunable
// (analysis.SysctlNamePadded), the check reads both as written
// (checkSourceRoutingAsWritten).
func (sp *Plugin) checkSourceRouting(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	if analysis.SysctlNamePadded(device, sysctlSourceRoute) ||
		analysis.SysctlNamePadded(device, sysctlAcceptSourceRoute) {
		return checkSourceRoutingAsWritten(device)
	}

	sourceRoute, sourceRouteKnown := analysis.EffectiveSysctl(device, sysctlSourceRoute)
	acceptSourceRoute, acceptSourceRouteKnown := analysis.EffectiveSysctl(device, sysctlAcceptSourceRoute)

	// If neither tunable can be read, we cannot evaluate.
	if !sourceRouteKnown && !acceptSourceRouteKnown {
		return unknown
	}

	// Both must be known and set to 0 for full compliance.
	result := sourceRouteKnown && acceptSourceRouteKnown &&
		sourceRoute == "0" && acceptSourceRoute == "0"

	return checkResult{Result: result, Known: true}
}

// checkSourceRoutingAsWritten is SANS-FW-013 with nothing resolved: the last
// row naming each tunable exactly, as written. A padded row makes the value in
// effect depend on the release, so the check reads the rows this way while one
// names either tunable. A reading that passes is unknown unless every padded
// row holds 0 as well (analysis.SysctlPaddedRowsHold), since a release that
// applies the padded row would run its value.
func checkSourceRoutingAsWritten(device *common.CommonDevice) checkResult {
	sourceRouteFound := false
	acceptSourceRouteFound := false
	sourceRouteDisabled := false
	acceptSourceRouteDisabled := false

	for _, item := range device.Sysctl {
		switch item.Tunable {
		case sysctlSourceRoute:
			sourceRouteFound = true
			sourceRouteDisabled = item.Value == "0"
		case sysctlAcceptSourceRoute:
			acceptSourceRouteFound = true
			acceptSourceRouteDisabled = item.Value == "0"
		}
	}

	// If neither tunable is found, we cannot evaluate.
	if !sourceRouteFound && !acceptSourceRouteFound {
		return unknown
	}

	// Both must be found and set to 0 for full compliance.
	result := sourceRouteFound && acceptSourceRouteFound &&
		sourceRouteDisabled && acceptSourceRouteDisabled

	if result &&
		(!analysis.SysctlPaddedRowsHold(device, sysctlSourceRoute, "0") || !analysis.SysctlPaddedRowsHold(device, sysctlAcceptSourceRoute, "0")) {
		return unknown
	}

	return checkResult{Result: result, Known: true}
}

// checkDangerousPorts checks whether any WAN pass rules allow dangerous ports.
// Returns true (Result) if dangerous ports ARE allowed — callers emit a finding
// when Result is true.
func (sp *Plugin) checkDangerousPorts(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	unresolved := false

	for _, r := range enabledPassRules(device) {
		if !ruleAppliesToWAN(r, device) {
			continue
		}

		if matchesNoPort(r, device.NamedObjects) {
			continue
		}

		for _, ep := range []common.RuleEndpoint{r.Destination, r.Source} {
			switch endpointPortMatch(ep, device.NamedObjects, fullRangeNamesPort, dangerousPorts...) {
			case portNamed:
				return checkResult{Result: true, Known: true}
			case portUnknown:
				unresolved = true
			case portNotNamed:
			}
		}
	}

	// A port that cannot be read may hold a dangerous one, so the control is
	// not decided rather than passed.
	if unresolved {
		return unknown
	}

	return checkResult{Result: false, Known: true}
}

// checkSecureRemoteAccess verifies SSH is enabled and no telnet pass rules exist.
func (sp *Plugin) checkSecureRemoteAccess(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	if !device.System.SSH.Enabled {
		return checkResult{Result: false, Known: true}
	}

	// Check for telnet pass rules (port 23).
	unresolved := false

	for _, r := range enabledPassRules(device) {
		if matchesNoPort(r, device.NamedObjects) {
			continue
		}

		switch endpointPortMatch(r.Destination, device.NamedObjects, fullRangeIsAnyPort, telnetPort) {
		case portNamed:
			return checkResult{Result: false, Known: true}
		case portUnknown:
			unresolved = true
		case portNotNamed:
		}
	}

	if unresolved {
		return unknown
	}

	return checkResult{Result: true, Known: true}
}

// checkFTPIsolation checks whether FTP inbound NAT rules route to DMZ interfaces.
// This is a PARTIAL check.
func (sp *Plugin) checkFTPIsolation(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	hasFTPRules := false
	for _, r := range device.NAT.InboundRules {
		if r.Disabled {
			continue
		}
		// FTP uses ports 20-21.
		if r.Destination.Port == "21" || r.Destination.Port == "20" ||
			r.Destination.Port == "20-21" || r.ExternalPort == "21" ||
			r.ExternalPort == "20" || r.ExternalPort == "20-21" {
			hasFTPRules = true
			// Check if the rule routes to a DMZ interface.
			if slices.ContainsFunc(r.Interfaces, isDMZOrOPTInterface) {
				return checkResult{Result: true, Known: true}
			}
		}
	}

	if !hasFTPRules {
		return unknown
	}

	return checkResult{Result: false, Known: true}
}

// checkMailRestriction verifies SMTP pass rules target specific destination IPs
// rather than "any".
func (sp *Plugin) checkMailRestriction(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	hasSMTPRules := false
	// unresolvedOpen records a rule to any destination whose ports cannot be
	// read: it may be an unrestricted SMTP rule.
	unresolvedOpen := false

	for _, r := range enabledPassRules(device) {
		if matchesNoPort(r, device.NamedObjects) {
			continue
		}

		switch endpointPortMatch(r.Destination, device.NamedObjects, fullRangeIsAnyPort, smtpPorts...) {
		case portNamed:
			hasSMTPRules = true
			if analysis.IsAnyEndpoint(r.Destination) {
				return checkResult{Result: false, Known: true}
			}
		case portUnknown:
			unresolvedOpen = unresolvedOpen || analysis.IsAnyEndpoint(r.Destination)
		case portNotNamed:
		}
	}

	if !hasSMTPRules || unresolvedOpen {
		return unknown
	}

	return checkResult{Result: true, Known: true}
}

// checkICMPFiltering checks whether ICMP pass rules exist on WAN interfaces.
// Returns true (Result) if ICMP IS allowed on WAN — callers emit a finding
// when Result is true. An empty or any protocol passes ICMP too. pfSense
// compiles an empty protocol with a port as proto tcp (filter.inc
// L4497-L4499), which passes no ICMP; its GUI clears the ports of such a
// rule, and a hand-written one is counted, the over-report direction.
func (sp *Plugin) checkICMPFiltering(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	for _, r := range enabledPassRules(device) {
		if ruleMatchesProtocol(r, icmpProtocols) && ruleAppliesToWAN(r, device) {
			return checkResult{Result: true, Known: true}
		}
	}

	return checkResult{Result: false, Known: true}
}

// checkNATMasquerading verifies outbound NAT is enabled.
func (sp *Plugin) checkNATMasquerading(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	mode := device.NAT.OutboundMode
	if mode == "" || mode == common.OutboundDisabled {
		return checkResult{Result: false, Known: true}
	}

	return checkResult{Result: true, Known: true}
}

// checkDNSZoneTransfer checks whether TCP port 53 is unrestricted on WAN.
// Returns true (Result) if unrestricted TCP 53 IS found — callers emit a
// finding when Result is true.
func (sp *Plugin) checkDNSZoneTransfer(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	unresolved := false

	for _, r := range enabledPassRules(device) {
		if !ruleAppliesToWAN(r, device) {
			continue
		}
		// A tcp/udp rule's port applies as a tcp rule's does. An empty or any
		// protocol passes TCP too, but neither firewall applies its port:
		// OPNsense keeps a legacy rule's port only for tcp, udp and tcp/udp
		// (Rule.php L379-L385) and its filter model refuses a port on any
		// other protocol (Filter.php L72-L83); pfSense writes a port only for
		// get_ipprotocols('portsonly') (filter.inc L3929-L3930) and compiles
		// an empty protocol with a port as proto tcp (L4497-L4499). Such a
		// rule passes TCP to every port. The control still reads it by the
		// port it names, as it reads a tcp rule: one naming 53 counts, and
		// one naming another port is left out, as a tcp rule open to every
		// port is. Its source port is read the same way, so an any-protocol
		// rule whose source port names an empty or disabled alias is skipped
		// here although OPNsense drops that port; no editor writes one.
		if !ruleMatchesProtocol(r, tcpProtocols) || !analysis.IsAnyEndpoint(r.Source) ||
			matchesNoPort(r, device.NamedObjects) {
			continue
		}

		switch endpointPortMatch(r.Destination, device.NamedObjects, fullRangeIsAnyPort, dnsPort) {
		case portNamed:
			return checkResult{Result: true, Known: true}
		case portUnknown:
			unresolved = true
		case portNotNamed:
		}
	}

	if unresolved {
		return unknown
	}

	return checkResult{Result: false, Known: true}
}

// checkEgressFiltering verifies outbound pass rules restrict their source
// addresses (not "any").
func (sp *Plugin) checkEgressFiltering(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	hasOutbound := false
	for _, r := range enabledPassRules(device) {
		if r.Direction != common.DirectionOut {
			continue
		}
		hasOutbound = true
		if analysis.IsAnyEndpoint(r.Source) {
			return checkResult{Result: false, Known: true}
		}
	}

	if !hasOutbound {
		return unknown
	}

	return checkResult{Result: true, Known: true}
}

// checkCriticalServerProtection verifies WAN-to-LAN deny rules exist.
// This is a PARTIAL check — it confirms presence of protective rules.
func (sp *Plugin) checkCriticalServerProtection(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	for _, r := range device.FirewallRules {
		if r.Disabled {
			continue
		}
		if r.Type != common.RuleTypeBlock && r.Type != common.RuleTypeReject {
			continue
		}
		if ruleAppliesToWAN(r, device) {
			return checkResult{Result: true, Known: true}
		}
	}

	return checkResult{Result: false, Known: true}
}

// checkDefaultCredentials checks for active default user accounts.
// Returns true (Result) if default accounts ARE active — callers emit a
// finding when Result is true.
func (sp *Plugin) checkDefaultCredentials(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	if len(device.Users) == 0 {
		return unknown
	}

	for _, user := range device.Users {
		if user.Disabled {
			continue
		}
		nameLower := strings.ToLower(user.Name)
		if slices.Contains(defaultUsernames, nameLower) {
			return checkResult{Result: true, Known: true}
		}
	}

	return checkResult{Result: false, Known: true}
}

// checkTCPStateEnforcement verifies all TCP pass rules have a StateType set.
// It reads tcp rules only, not tcp/udp or any-protocol rules as
// checkStatefulInspection does: it fails only on an empty StateType, which
// both converters fill with keep state, so it cannot see a none state, and
// widening the protocol would turn a stateless tcp/udp or any-protocol rule
// that is the only rule passing TCP from not evaluated into a pass. The wider
// protocol belongs with a fix that reads none.
func (sp *Plugin) checkTCPStateEnforcement(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	hasTCPPass := false
	for _, r := range enabledPassRules(device) {
		if !strings.EqualFold(r.Protocol, "tcp") {
			continue
		}
		hasTCPPass = true
		if strings.TrimSpace(r.StateType) == "" {
			return checkResult{Result: false, Known: true}
		}
	}

	if !hasTCPPass {
		return unknown
	}

	return checkResult{Result: true, Known: true}
}

// checkFirewallHA verifies CARP/pfsync high availability is configured.
func (sp *Plugin) checkFirewallHA(device *common.CommonDevice) checkResult {
	if device == nil {
		return checkResult{Result: false, Known: true}
	}

	ha := device.HighAvailability
	hasHA := ha.PfsyncPeerIP != "" || ha.SynchronizeToIP != ""
	return checkResult{Result: hasHA, Known: true}
}
