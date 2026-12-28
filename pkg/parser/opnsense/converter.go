// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package opnsense

import (
	"cmp"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	common "github.com/EvilBit-Labs/opnDossier/pkg/model"
	schema "github.com/EvilBit-Labs/opnDossier/pkg/schema/opnsense"
	"github.com/EvilBit-Labs/opnDossier/pkg/schema/shared"
)

// ErrNilDocument is returned when ToCommonDevice receives a nil document.
var ErrNilDocument = errors.New("opnsense converter: received nil document")

// converter transforms a schema.OpnSenseDocument into a common.CommonDevice.
// A converter is stateful (it accumulates warnings) and is NOT safe for
// concurrent use. Create a new instance per conversion via newConverter().
type converter struct {
	warnings []common.ConversionWarning
	// namedObjects is the alias registry for the document being converted, set
	// at the top of ToCommonDevice before any sub-converter runs. Sub-converters
	// read it to populate ObjectRef fields for unused-object detection (#203).
	namedObjects common.NamedObjects
}

// newConverter returns a new converter.
func newConverter() *converter {
	return &converter{}
}

// ConvertDocument transforms a parsed OpnSenseDocument into a platform-agnostic
// CommonDevice along with any non-fatal conversion warnings. This is a
// convenience function that creates a fresh converter internally.
func ConvertDocument(doc *schema.OpnSenseDocument) (*common.CommonDevice, []common.ConversionWarning, error) {
	return newConverter().ToCommonDevice(doc)
}

// addWarning records a non-fatal conversion issue.
func (c *converter) addWarning(field, value, message string, severity common.Severity) {
	c.warnings = append(c.warnings, common.ConversionWarning{
		Field:    field,
		Value:    value,
		Message:  message,
		Severity: severity,
	})
}

// ToCommonDevice converts an OPNsense schema document into a platform-agnostic CommonDevice.
// Returns ErrNilDocument if doc is nil.
func (c *converter) ToCommonDevice(
	doc *schema.OpnSenseDocument,
) (*common.CommonDevice, []common.ConversionWarning, error) {
	c.warnings = nil

	if doc == nil {
		return nil, nil, fmt.Errorf("ToCommonDevice: %w", ErrNilDocument)
	}

	namedObjects := c.convertNamedObjects(doc)
	// Make the registry available to every sub-converter (routing, NAT, etc.)
	// so they can populate ObjectRef fields without threading it through each
	// signature. Must be set before the device literal below is evaluated.
	c.namedObjects = namedObjects

	// The IDS conversion needs to know whether a rule feeds Suricata, which only
	// the rule pass can tell; see divertsToSuricata.
	firewallRules, idsDivertRule := c.convertFirewallRules(doc)

	device := &common.CommonDevice{
		DeviceType:       common.DeviceTypeOPNsense,
		Version:          doc.Version,
		Theme:            doc.Theme,
		System:           c.convertSystem(doc),
		Interfaces:       c.convertInterfaces(doc),
		VLANs:            c.convertVLANs(doc),
		Bridges:          c.convertBridges(doc),
		PPPs:             c.convertPPPs(doc),
		GIFs:             c.convertGIFs(doc),
		GREs:             c.convertGREs(doc),
		LAGGs:            c.convertLAGGs(doc),
		VirtualIPs:       c.convertVirtualIPs(doc),
		InterfaceGroups:  c.convertInterfaceGroups(doc),
		NamedObjects:     namedObjects,
		FirewallRules:    firewallRules,
		NAT:              c.convertNAT(doc),
		DHCP:             c.convertAllDHCPScopes(doc),
		DNS:              c.convertDNS(doc),
		NTP:              c.convertNTP(doc),
		SNMP:             c.convertSNMP(doc),
		LoadBalancer:     c.convertLoadBalancer(doc),
		VPN:              c.convertVPN(doc),
		Routing:          c.convertRouting(doc),
		HighAvailability: c.convertHA(doc),
		IDS:              c.convertIDs(doc, idsDivertRule),
		Syslog:           c.convertSyslog(doc),
		Users:            c.convertUsers(doc),
		Groups:           c.convertGroups(doc),
		Sysctl:           c.convertSysctl(doc),
		Revision:         c.convertRevision(doc),
		Certificates:     c.convertCertificates(doc),
		CAs:              c.convertCAs(doc),
		Packages:         c.convertPackages(doc),
		Monit:            c.convertMonit(doc),
		Netflow:          c.convertNetflow(doc),
		TrafficShaper:    c.convertTrafficShaper(doc),
		CaptivePortal:    c.convertCaptivePortal(doc),
		Cron:             c.convertCron(doc),
		Trust:            c.convertTrust(doc),
		KeaDHCP:          c.convertKeaDHCP(doc),
	}

	return device, c.warnings, nil
}

// knownInterfaceSettingsVersions lists the <OPNsense><Interfaces><settings
// version="..."> values this converter has been checked against.
var knownInterfaceSettingsVersions = map[string]struct{}{
	"":      {},
	"1.0.0": {},
}

// convertSystem maps doc.System to common.System.
// NOTE: SSH and WebGUI sub-structs are partially mapped; some fields
// (SSH.Enabled, SSH.Port, WebGUI.LoginAutocomplete, etc.) are not yet populated.
func (c *converter) convertSystem(doc *schema.OpnSenseDocument) common.System {
	sys := doc.System

	system := common.System{
		Hostname:                      sys.Hostname,
		Domain:                        sys.Domain,
		Optimization:                  sys.Optimization,
		Language:                      sys.Language,
		Timezone:                      sys.Timezone,
		DNSServers:                    fieldsOfEach(sys.DNSServers),
		TimeServers:                   strings.Fields(sys.TimeServers),
		DNSAllowOverride:              bool(sys.DNSAllowOverride),
		DisableNATReflection:          shared.IsValueTrue(sys.DisableNATReflection),
		DisableConsoleMenu:            bool(sys.DisableConsoleMenu),
		DisableVLANHWFilter:           bool(sys.DisableVLANHWFilter),
		DisableChecksumOffloading:     bool(sys.DisableChecksumOffloading),
		DisableSegmentationOffloading: bool(sys.DisableSegmentationOffloading),
		DisableLargeReceiveOffloading: bool(sys.DisableLargeReceiveOffloading),
		IPv6Allow:                     sys.IPv6Allow != nil,
		PfShareForward:                bool(sys.PfShareForward),
		LbUseSticky:                   bool(sys.LbUseSticky),
		RrdBackup:                     c.periodicBackupConfigured("System.RrdBackup", sys.RrdBackup),
		NetflowBackup:                 c.periodicBackupConfigured("System.NetflowBackup", sys.NetflowBackup),
		UseVirtualTerminal:            bool(sys.UseVirtualTerminal),
		NextUID:                       sys.NextUID,
		NextGID:                       sys.NextGID,
		PowerdACMode:                  sys.PowerdACMode,
		PowerdBatteryMode:             sys.PowerdBatteryMode,
		PowerdNormalMode:              sys.PowerdNormalMode,
		Bogons:                        common.Bogons{Interval: sys.Bogons.Interval},
		Notes:                         sys.Notes,
		PacketFilterDisabled:          sys.DisableFilter != nil,
		WebGUI: common.WebGUI{
			Protocol:          sys.WebGUI.Protocol,
			NoAntiLockout:     sys.WebGUI.NoAntiLockout != nil,
			Port:              sys.WebGUI.Port,
			SSLCertRef:        sys.WebGUI.SSLCertRef,
			LoginAutocomplete: bool(sys.WebGUI.LoginAutocomplete),
			MaxProcesses:      sys.WebGUI.MaxProcesses,

			NoDNSRebindCheck: sys.WebGUI.NoDNSRebindCheck != nil,
		},
		SSH: common.SSH{
			Enabled: bool(sys.SSH.Enabled),
			Port:    sys.SSH.Port,
			Group:   sys.SSH.Group,
		},
		// The version attribute on <firmware> is not copied into Version. BaseModel
		// writes the Firmware model's schema version there (1.0.0 or 1.0.1
		// so far), not the installed release, and reports showed it as the
		// platform release ("OPNsense 1.0.1"). config.xml records no release.
		Firmware: common.Firmware{
			Mirror:  sys.Firmware.Mirror,
			Flavour: sys.Firmware.Flavour,
			Plugins: sys.Firmware.Plugins,
		},
	}

	if settings := doc.OPNsense.Interfaces.Settings; settings != nil {
		c.applyInterfaceSettings(&system, settings)
	}

	return system
}

// applyInterfaceSettings sets the IPv6 and hardware offload fields from the
// OPNsense 26.1 <OPNsense><Interfaces><settings> block. Migration SET1_0_0
// deletes the <system> elements they were read from, and OPNsense 26.1 and
// later read only this block, so it wins over anything left in <system>.
func (c *converter) applyInterfaceSettings(sys *common.System, settings *schema.InterfaceSettings) {
	if _, ok := knownInterfaceSettingsVersions[settings.Version]; !ok {
		c.addWarning(
			"OPNsense.Interfaces.Settings.Version",
			settings.Version,
			"unrecognized OPNsense interface settings model version; element mapping may be stale",
			common.SeverityMedium,
		)
	}

	// OPNsense negates the field so that IPv6 is allowed by default.
	sys.IPv6Allow = !shared.IsValueTrue(settings.DisableIPv6)
	sys.DisableChecksumOffloading = shared.IsValueTrue(settings.DisableChecksumOffloading)
	sys.DisableSegmentationOffloading = shared.IsValueTrue(settings.DisableSegmentationOffloading)
	sys.DisableLargeReceiveOffloading = shared.IsValueTrue(settings.DisableLargeReceiveOffloading)
	// "2" leaves the driver default, so only "1" disables the filter.
	sys.DisableVLANHWFilter = shared.IsValueTrue(settings.DisableVLANHWFilter)
}

// periodicBackupConfigured reports whether an OPNsense periodic backup field
// holds an hour interval. Any positive whole number of hours is a periodic
// backup (the GUI offers 1 to 24); -1, 0 and a missing element are not. The
// vendor's cron check accepts any value above 0, so a value that is not a
// whole number is warned about and treated as not configured.
func (c *converter) periodicBackupConfigured(field, value string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}

	hours, err := strconv.Atoi(value)
	if err != nil {
		c.addWarning(field, value, "periodic backup interval is not a whole number of hours", common.SeverityLow)

		return false
	}

	return hours > 0
}

// convertInterfaces maps doc.Interfaces.Items to []common.Interface.
func (c *converter) convertInterfaces(doc *schema.OpnSenseDocument) []common.Interface {
	items := doc.Interfaces.Items
	if len(items) == 0 {
		return nil
	}

	// Collect-then-sort uses a single allocation. slices.Sorted(maps.Keys)
	// allocates the iter.Seq closure plus grows the result slice during
	// collect — measured 7-11 allocs vs 1 across 8-128 entry maps.
	keys := make([]string, 0, len(items))
	for k := range items {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	result := make([]common.Interface, 0, len(items))
	for _, key := range keys {
		iface := items[key]
		result = append(result, common.Interface{
			Name:           key,
			PhysicalIf:     iface.If,
			Description:    iface.Descr,
			Enabled:        iface.Enable == xmlBoolTrue,
			IPAddress:      iface.IPAddr,
			IPv6Address:    iface.IPAddrv6,
			Subnet:         iface.Subnet,
			SubnetV6:       iface.Subnetv6,
			Gateway:        iface.Gateway,
			GatewayV6:      iface.Gatewayv6,
			BlockPrivate:   iface.BlockPriv == xmlBoolTrue,
			BlockBogons:    iface.BlockBogons == xmlBoolTrue,
			Type:           iface.Type,
			MTU:            iface.MTU,
			SpoofMAC:       iface.Spoofmac,
			DHCPHostname:   iface.DHCPHostname,
			Media:          iface.Media,
			MediaOpt:       iface.MediaOpt,
			Virtual:        iface.Virtual != 0,
			Lock:           iface.Lock != 0,
			DHCPAdvancedV4: c.buildInterfaceDHCPAdvancedV4(iface),
			DHCPAdvancedV6: c.buildInterfaceDHCPAdvancedV6(iface),
		})
	}

	return result
}

// convertVLANs maps doc.VLANs.VLAN to []common.VLAN.
//
// Empty <vlan/> placeholders are skipped; see GOTCHAS.md section 3.4. The result
// is grown on demand rather than preallocated because the loop may skip entries.
func (c *converter) convertVLANs(doc *schema.OpnSenseDocument) []common.VLAN {
	var result []common.VLAN

	for _, v := range doc.VLANs.VLAN {
		if v.IsPlaceholder() {
			continue
		}

		result = append(result, common.VLAN{
			PhysicalIf:  v.If,
			Tag:         v.Tag,
			Description: v.Descr,
			VLANIf:      v.Vlanif,
			Created:     v.Created,
			Updated:     v.Updated,
		})
	}

	return result
}

// convertFirewallRules maps the rules of both stores, <filter> and the firewall
// filter model, to []common.FirewallRule in the order the firewall evaluates
// them (see filterRulesInOrder). The index of a rule in the result addresses
// its warnings.
//
// The second result reports whether a rule of the filter model sends traffic to
// Suricata: an enabled pass rule that divertsToSuricata. pf diverts a packet only
// when the rule passes it, and the model refuses divert-to on any other action
// (Filter.php). convertIDs reads it to settle divert mode.
func (c *converter) convertFirewallRules(doc *schema.OpnSenseDocument) ([]common.FirewallRule, bool) {
	sources := c.filterRulesInOrder(doc)
	if len(sources) == 0 {
		return nil, false
	}

	divertRule := false
	result := make([]common.FirewallRule, 0, len(sources))
	for i, source := range sources {
		if source.model == nil {
			result = append(result, c.convertLegacyFirewallRule(i, *source.legacy))
			continue
		}

		converted := c.convertFilterModelRule(i, *source.model, doc)
		if !converted.Disabled && converted.Type == common.RuleTypePass && divertsToSuricata(*source.model, doc) {
			divertRule = true
		}
		result = append(result, converted)
	}

	return result, divertRule
}

// ruleType casts a stored rule action and warns about one it does not know.
func (c *converter) ruleType(i int, stored string) common.FirewallRuleType {
	ruleType := common.FirewallRuleType(stored)
	if stored != "" && !ruleType.IsValid() {
		c.addWarning(
			fmt.Sprintf("FirewallRules[%d].Type", i),
			stored,
			"unrecognized firewall rule type",
			common.SeverityLow,
		)
	}

	return ruleType
}

// ruleDirection casts a stored direction and warns about one it does not know.
func (c *converter) ruleDirection(i int, stored string) common.FirewallDirection {
	direction := common.FirewallDirection(stored)
	if stored != "" && !direction.IsValid() {
		c.addWarning(
			fmt.Sprintf("FirewallRules[%d].Direction", i),
			stored,
			"unrecognized firewall direction",
			common.SeverityLow,
		)
	}

	return direction
}

// ruleFamily casts a stored address family and warns about one it does not
// know.
func (c *converter) ruleFamily(i int, stored string) common.IPProtocol {
	family := common.IPProtocol(stored)
	if stored != "" && !family.IsValid() {
		c.addWarning(
			fmt.Sprintf("FirewallRules[%d].IPProtocol", i),
			stored,
			"unrecognized IP protocol family",
			common.SeverityLow,
		)
	}

	return family
}

// convertLegacyFirewallRule maps a rule under <filter> to the common rule. i is
// its index in the rule list.
//
// The alias registry is consulted so that an endpoint whose Address or Port
// equals a known alias name gets AddressRef/PortRef set (ADR-0002); the
// resolved inline Address/Port value is kept regardless, so existing consumers
// keep working unmodified. AddressRef is derived from Source/Destination's
// AliasAddress (not EffectiveAddress) so an interface/network macro (e.g.
// "lan") or the "any" wildcard is never mistaken for an alias reference,
// even when an alias happens to share that name.
//
// An absent <type>, <direction>, <statetype> or <quick> takes the firewall's
// default (FilterRule.php: pass, in, keep state, and quick unless floating), which
// is what the filter model writes out, so a rule reads alike in both stores and a
// diff across a migration is quiet on them. Up to 24.7 the port forward page wrote
// its companion rule with no <type>. <floating> is tested for presence, as the firewall
// does (filter.lib.inc isset) and as legacyRulePriority ranks it.
//
// <disabled> is not tested for presence. From 17.7 the firewall comments a rule
// out when the element is not empty in PHP's sense (Rule.php parseIsComment),
// which is modelFlagSet's test, so an empty element is a live rule. Through 17.1
// it tested isset(). An empty element is read as the later releases read it, so
// at worst a rule one of those older releases skipped is reported as live, with
// a warning, since the config says disabled and the firewall loads the rule.
func (c *converter) convertLegacyFirewallRule(i int, rule schema.Rule) common.FirewallRule {
	c.warnOnIncompleteFirewallRule(i, rule)
	c.warnOnLiveDisabledElement(i, rule)

	return common.FirewallRule{
		UUID:        rule.UUID,
		Type:        c.ruleType(i, legacyRuleType(rule.Type)),
		Description: rule.Descr,
		Interfaces:  []string(rule.Interface),
		Direction:   c.ruleDirection(i, cmp.Or(rule.Direction, string(common.DirectionIn))),
		IPProtocol:  c.ruleFamily(i, rule.IPProtocol),
		StateType:   legacyStateType(rule.StateType),
		Floating:    rule.Floating != nil,
		Quick:       legacyQuick(rule),
		Protocol:    rule.Protocol,
		Source: common.RuleEndpoint{
			Address:     rule.Source.EffectiveAddress(),
			AddressRef:  c.namedObjects.Ref(rule.Source.AliasAddress()),
			AddressRefs: c.legacyListRefs(rule.Source.AliasAddress()),
			Port:        rule.Source.Port,
			PortRef:     c.namedObjects.Ref(rule.Source.Port),
			Negated:     bool(rule.Source.Not),
		},
		Destination: common.RuleEndpoint{
			Address:     rule.Destination.EffectiveAddress(),
			AddressRef:  c.namedObjects.Ref(rule.Destination.AliasAddress()),
			AddressRefs: c.legacyListRefs(rule.Destination.AliasAddress()),
			Port:        rule.Destination.Port,
			PortRef:     c.namedObjects.Ref(rule.Destination.Port),
			Negated:     bool(rule.Destination.Not),
		},
		Target:          rule.Target,
		TargetRef:       c.namedObjects.Ref(rule.Target),
		Gateway:         rule.Gateway,
		Log:             bool(rule.Log),
		Disabled:        rule.Disabled != nil && modelFlagSet(*rule.Disabled),
		Tracker:         rule.Tracker,
		MaxSrcNodes:     rule.MaxSrcNodes,
		MaxSrcConn:      rule.MaxSrcConn,
		MaxSrcConnRate:  rule.MaxSrcConnRate,
		MaxSrcConnRates: rule.MaxSrcConnRates,
		TCPFlags1:       rule.TCPFlags1,
		TCPFlags2:       rule.TCPFlags2,
		TCPFlagsAny:     bool(rule.TCPFlagsAny),
		ICMPType:        rule.ICMPType,
		ICMP6Type:       rule.ICMP6Type,
		StateTimeout:    rule.StateTimeout,
		AllowOpts:       bool(rule.AllowOpts),
		DisableReplyTo:  bool(rule.DisableReplyTo),
		NoPfSync:        bool(rule.NoPfSync),
		NoSync:          bool(rule.NoSync),
		Tag:             rule.Tag,
		Tagged:          rule.Tagged,
		// Set on the pass rule a port forward stores for itself.
		AssociatedRuleID: rule.AssociatedRuleID,
	}
}

// legacyQuick reads <quick> on a legacy rule as FilterRule.php does: an absent
// element takes the default, quick unless floating (L220-L222), and a present
// one goes through parseBool, which is !empty(), so <quick>0</quick>, which the
// legacy rules page writes for an unticked box, and <quick/> are not quick on
// any rule.
func legacyQuick(rule schema.Rule) bool {
	if rule.Quick == nil {
		return rule.Floating == nil
	}

	return modelFlagSet(*rule.Quick)
}

// warnOnLiveDisabledElement reports a <disabled> element the firewall does not
// act on. OPNsense from 17.7 comments a rule out only when the element is not
// empty in PHP's sense, so an empty element or a 0 leaves the rule live, which
// is also the shape pfSense writes for a disabled rule. OPNsense through 17.1
// skipped such a rule. The rule is reported as the current firewall loads it,
// and the operator is told the element did nothing.
func (c *converter) warnOnLiveDisabledElement(i int, rule schema.Rule) {
	if rule.Disabled == nil || modelFlagSet(*rule.Disabled) {
		return
	}

	c.addWarning(
		fmt.Sprintf("FirewallRules[%d].Disabled", i),
		*rule.Disabled,
		"<disabled> is empty or 0; OPNsense 17.7 and later load the rule, so it is reported as enabled",
		common.SeverityMedium,
	)
}

// legacyRuleType returns the type the firewall compiles for a stored legacy
// <type>. parseType in FilterRule.php tests it with empty(), the same test
// modelFlagSet makes, so 0 takes the default as an empty element does. Any other
// value goes to pf as written.
func legacyRuleType(stored string) string {
	if modelFlagSet(stored) {
		return stored
	}

	return string(common.RuleTypePass)
}

// warnOnIncompleteFirewallRule records a conversion warning for each
// required field rule leaves empty. Split out of convertLegacyFirewallRule to
// keep that function inside the length limit; i is the rule index used to
// address the warning.
func (c *converter) warnOnIncompleteFirewallRule(i int, rule schema.Rule) {
	if rule.Source.EffectiveAddress() == "" {
		c.addWarning(
			fmt.Sprintf("FirewallRules[%d].Source", i),
			rule.UUID,
			"firewall rule has no source address",
			common.SeverityMedium,
		)
	}
	if rule.Destination.EffectiveAddress() == "" {
		c.addWarning(
			fmt.Sprintf("FirewallRules[%d].Destination", i),
			rule.UUID,
			"firewall rule has no destination address",
			common.SeverityMedium,
		)
	}
	if rule.Interface.IsEmpty() {
		c.addWarning(
			fmt.Sprintf("FirewallRules[%d].Interface", i),
			rule.UUID,
			"firewall rule has no interface assigned",
			common.SeverityMedium,
		)
	}
}

// convertNAT maps doc.Nat and system fields to common.NATConfig.
func (c *converter) convertNAT(doc *schema.OpnSenseDocument) common.NATConfig {
	outboundMode := common.NATOutboundMode(doc.Nat.Outbound.Mode)
	if doc.Nat.Outbound.Mode != "" && !outboundMode.IsValid() {
		c.addWarning(
			"NAT.OutboundMode",
			doc.Nat.Outbound.Mode,
			"unrecognized NAT outbound mode",
			common.SeverityLow,
		)
	}

	inbound := c.convertInboundNATRules(doc.Nat.Inbound)
	nat := common.NATConfig{
		OutboundMode: outboundMode,
		ReflectionDisabled: natReflectionDisabled(
			inbound,
			shared.IsValueTrue(doc.System.DisableNATReflection),
		),
		PfShareForward: bool(doc.System.PfShareForward),
		OutboundRules:  c.convertOutboundNATRules(doc.Nat.Outbound.Rule),
		InboundRules:   inbound,
	}

	return nat
}

// convertOutboundNATRules maps []schema.NATRule to []common.NATRule.
//
// Unlike a firewall rule, an outbound NAT rule keeps an alias in <network>
// (firewall_nat_out_edit.php), so the source and destination look it up on
// EffectiveAddress; see Source.AliasAddress.
func (c *converter) convertOutboundNATRules(rules []schema.NATRule) []common.NATRule {
	if len(rules) == 0 {
		return nil
	}

	result := make([]common.NATRule, 0, len(rules))
	for i, r := range rules {
		if r.Interface.IsEmpty() {
			c.addWarning(
				fmt.Sprintf("NAT.OutboundRules[%d].Interface", i),
				r.UUID,
				"outbound NAT rule has no interface assigned",
				common.SeverityMedium,
			)
		}

		ipProto := common.IPProtocol(r.IPProtocol)
		if r.IPProtocol != "" && !ipProto.IsValid() {
			c.addWarning(
				fmt.Sprintf("NAT.OutboundRules[%d].IPProtocol", i),
				r.IPProtocol,
				"unrecognized IP protocol family",
				common.SeverityLow,
			)
		}

		result = append(result, common.NATRule{
			UUID:       r.UUID,
			Interfaces: []string(r.Interface),
			IPProtocol: ipProto,
			Protocol:   r.Protocol,
			Source: common.RuleEndpoint{
				Address:    r.Source.EffectiveAddress(),
				Port:       r.Source.Port,
				AddressRef: c.namedObjects.Ref(r.Source.EffectiveAddress()),
				PortRef:    c.namedObjects.Ref(r.Source.Port),
				Negated:    bool(r.Source.Not),
			},
			Destination: common.RuleEndpoint{
				Address:    r.Destination.EffectiveAddress(),
				Port:       r.EffectiveDestinationPort(),
				AddressRef: c.namedObjects.Ref(r.Destination.EffectiveAddress()),
				PortRef:    c.namedObjects.Ref(r.EffectiveDestinationPort()),
				Negated:    bool(r.Destination.Not),
			},
			Target:        r.Target,
			TargetRef:     c.namedObjects.Ref(r.Target),
			SourcePort:    r.SourcePort,
			SourcePortRef: c.namedObjects.Ref(r.SourcePort),
			NatPort:       r.NatPort,
			NatPortRef:    c.namedObjects.Ref(r.NatPort),
			PoolOpts:      r.PoolOpts,
			StaticNatPort: bool(r.StaticNatPort),
			NoNat:         bool(r.NoNat),
			Disabled:      bool(r.Disabled),
			Log:           bool(r.Log),
			Description:   r.Descr,
			Category:      r.Category,
			Tag:           r.Tag,
			Tagged:        r.Tagged,
		})
	}

	return result
}

// convertInboundNATRules maps []schema.InboundRule to []common.InboundNATRule.
//
// Empty <rule/> placeholders are skipped and the rest are returned in the order
// the firewall evaluates them, so a warning's index addresses the entry in the
// converted output.
func (c *converter) convertInboundNATRules(rules []schema.InboundRule) []common.InboundNATRule {
	ordered := portForwardsInOrder(rules)
	if len(ordered) == 0 {
		return nil
	}

	result := make([]common.InboundNATRule, 0, len(ordered))
	for i, r := range ordered {
		// The vendor writes <target>. No release writes <internalip>; it is read
		// for XML this tool marshalled before the schema bound <target>.
		internalIP := cmp.Or(r.Target, r.InternalIP)
		// A no-RDR rule exempts traffic from redirection and has no target.
		if internalIP == "" && !bool(r.NoRDR) {
			c.addWarning(
				fmt.Sprintf("NAT.InboundRules[%d].InternalIP", i),
				r.UUID,
				"inbound NAT rule has no internal IP",
				common.SeverityHigh,
			)
		}
		if r.Interface.IsEmpty() {
			c.addWarning(
				fmt.Sprintf("NAT.InboundRules[%d].Interface", i),
				r.UUID,
				"inbound NAT rule has no interface assigned",
				common.SeverityMedium,
			)
		}

		ipProto := common.IPProtocol(r.IPProtocol)
		if r.IPProtocol != "" && !ipProto.IsValid() {
			c.addWarning(
				fmt.Sprintf("NAT.InboundRules[%d].IPProtocol", i),
				r.IPProtocol,
				"unrecognized IP protocol family",
				common.SeverityLow,
			)
		}

		priority := r.Priority
		if r.numbered {
			priority = r.sequence
		} else if r.invalid {
			c.addWarning(
				fmt.Sprintf("NAT.InboundRules[%d].Priority", i),
				r.Sequence,
				"inbound NAT rule sequence is not a number; the port forwards are reported in document order",
				common.SeverityMedium,
			)
		}

		if !slices.Contains(portForwardPassValues, r.Pass) {
			c.addWarning(
				fmt.Sprintf("NAT.InboundRules[%d].AssociatedRuleID", i),
				r.Pass,
				"unrecognized port forward filter rule association",
				common.SeverityLow,
			)
		}

		result = append(result, common.InboundNATRule{
			UUID:       r.UUID,
			Interfaces: []string(r.Interface),
			IPProtocol: ipProto,
			Protocol:   r.Protocol,
			Source: c.portForwardEndpoint(
				r.Source.EffectiveAddress(),
				r.Source.Port,
				bool(r.Source.Not),
			),
			Destination: c.portForwardEndpoint(
				r.Destination.EffectiveAddress(),
				r.Destination.Port,
				bool(r.Destination.Not),
			),
			ExternalPort:    r.ExternalPort,
			ExternalPortRef: c.namedObjects.Ref(r.ExternalPort),
			InternalIP:      internalIP,
			InternalIPRef:   c.namedObjects.Ref(internalIP),
			InternalPort:    r.InternalPort,
			InternalPortRef: c.namedObjects.Ref(r.InternalPort),
			LocalPort:       r.LocalPort,
			LocalPortRef:    c.namedObjects.Ref(r.LocalPort),
			Reflection:      r.Reflection,
			NATReflection:   r.NATReflection,
			// From 26.1 the association is in <pass> and <associated-rule-id>
			// is written empty.
			AssociatedRuleID: cmp.Or(r.AssociatedRuleID, r.Pass),
			Priority:         priority,
			NoRDR:            bool(r.NoRDR),
			NoSync:           bool(r.NoSync),
			Disabled:         bool(r.Disabled),
			Log:              bool(r.Log),
			Description:      r.Descr,
			Category:         r.Category,
			PoolOpts:         r.PoolOpts,
			Tag:              r.Tag,
			Tagged:           r.Tagged,
		})
	}

	return result
}

// sequenceStep is the gap OPNsense leaves between the sequences it assigns.
const sequenceStep = 100

// sortKeyWidth is the width OPNsense pads a sort field to, on the left when it
// is a number and on the right otherwise.
const sortKeyWidth = 30

// portForwardPassValues are the values <pass> takes from 26.1 on: empty for a
// stored filter rule, pass for a redirect that passes its own traffic, and
// rule for a filter rule the firewall generates without storing.
var portForwardPassValues = []string{"", "pass", "rule"}

// sequencedRule pairs a port forward with its place in the ruleset. numbered
// reports that the document gave the rule a <sequence>, and invalid that it
// gave one that is not a number. sortKey is the key the firewall sorts the
// rule by: the sequence as stored, or as assigned, then the uuid.
type sequencedRule struct {
	*schema.InboundRule

	sequence int
	numbered bool
	invalid  bool
	sortKey  string
}

// portForwardsInOrder drops empty <rule/> placeholders and returns the rest in
// the order the firewall evaluates them. Legacy rules carry no <sequence> and
// are evaluated in document order. From 26.1 the ruleset is built sorted by
// <sequence>, which need not match document order, and a rule without one is
// numbered after the highest, as the firewall numbers it on load.
//
// Rules are ordered by the key the firewall's sortedBy builds from the stored
// sequence and the uuid, compared as it compares them. The text is not
// trimmed or parsed first: a sign sorts ahead of every digit, and trailing
// whitespace on a tie sorts ahead of the uuid, as on the firewall. Only the
// reported priority reads the number. A sequence that is not a number leaves
// the whole set in document order.
func portForwardsInOrder(rules []schema.InboundRule) []sequencedRule {
	var kept []sequencedRule

	highest := 0
	sortable := true
	for i := range rules {
		r := &rules[i]
		if r.IsPlaceholder() {
			continue
		}

		entry := sequencedRule{InboundRule: r}
		if text := strings.TrimSpace(r.Sequence); text != "" {
			sequence, err := strconv.Atoi(text)
			if err != nil {
				entry.invalid = true
				sortable = false
			} else {
				entry.sequence, entry.numbered = sequence, true
				entry.sortKey = sequenceSortKey(r.Sequence, r.UUID)
				highest = max(highest, sequence)
			}
		}

		kept = append(kept, entry)
	}

	if !sortable {
		return kept
	}

	for i := range kept {
		if !kept[i].numbered {
			highest += sequenceStep
			kept[i].sequence = highest
			kept[i].sortKey = sequenceSortKey(strconv.Itoa(highest), kept[i].UUID)
		}
	}

	slices.SortStableFunc(kept, func(a, b sequencedRule) int {
		return naturalCompareFold(a.sortKey, b.sortKey)
	})

	return kept
}

// sequenceSortKey builds the key the firewall's sortedBy sorts a numeric
// sequence by: the value as stored, padded on the left, then the uuid.
func sequenceSortKey(sequence, uuid string) string {
	return fmt.Sprintf("%*s,%s", sortKeyWidth, sequence, uuid)
}

// portForwardEndpoint builds one side of a port forward from its effective
// address. An endpoint with no address matches everything: 26.x writes an
// empty <network/> for it where the legacy page wrote <any>, so both are
// reported as any.
//
// The address is looked up as an alias whichever element held it. The legacy
// page keeps aliases in <address>, and the 26.x model keeps aliases, literal
// addresses and interface macros alike in <network>. A value that names no
// alias has no reference, and OPNsense resolves a name that is both an
// interface and an alias to the alias.
func (c *converter) portForwardEndpoint(address, port string, negated bool) common.RuleEndpoint {
	return common.RuleEndpoint{
		Address:    cmp.Or(address, schema.NetworkAny),
		Port:       port,
		AddressRef: c.namedObjects.Ref(address),
		PortRef:    c.namedObjects.Ref(port),
		Negated:    negated,
	}
}
