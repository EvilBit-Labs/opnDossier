// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package pfsense

import (
	"cmp"
	"fmt"
	"strings"

	common "github.com/EvilBit-Labs/opnDossier/pkg/model"
	opnsense "github.com/EvilBit-Labs/opnDossier/pkg/schema/opnsense"
	"github.com/EvilBit-Labs/opnDossier/pkg/schema/pfsense"
)

// convertFirewallRules maps doc.Filter.Rule to []common.FirewallRule.
// namedObjects is consulted so that an endpoint whose Address or Port equals
// a known alias name gets AddressRef/PortRef set (ADR-0002); the resolved
// inline Address/Port value is kept regardless, so existing consumers keep
// working unmodified. AddressRef is derived from Source/Destination's
// AliasAddress (not EffectiveAddress) so an interface/network macro (e.g.
// "lan") or the "any" wildcard is never mistaken for an alias reference,
// even when an alias happens to share that name.
//
// There is no IsPlaceholder guard here (GOTCHAS 3.4), although an empty <rule/>
// would read as an enabled pass rule from any to any, because pfSense's own
// writer never produces one under <filter>. firewall_rules.php (RELENG_2_7_2,
// lines 142-183) deletes a rule from the list init_config_arr made, and rule is
// a list tag in xmlparse.inc (dump_xml_config_sub, RELENG_2_7_2), so a
// list left empty emits nothing and the box writes <filter></filter>. See
// convertInboundNATRules for the same reading of <nat>. Because the loop never
// skips an append, the preallocation below is correct.
func (c *converter) convertFirewallRules(
	doc *pfsense.Document,
	namedObjects common.NamedObjects,
) []common.FirewallRule {
	if len(doc.Filter.Rule) == 0 {
		return nil
	}

	result := make([]common.FirewallRule, 0, len(doc.Filter.Rule))
	for i, rule := range doc.Filter.Rule {
		c.warnOnAnyBesideAddress(i, rule)
		rule = withAnyFirst(rule)
		c.warnOnIncompleteFirewallRule(i, rule)

		ruleType := c.ruleType(i, rule.Type)
		direction := common.FirewallDirection(rule.Direction)
		if rule.Direction != "" && !direction.IsValid() {
			c.addWarning(
				fmt.Sprintf("FirewallRules[%d].Direction", i),
				rule.Direction,
				"unrecognized firewall direction",
				common.SeverityLow,
			)
		}
		// The warning reads the element, and the rule carries what pfSense compiles.
		direction = compiledDirection(rule)
		c.warnOnIgnoredDirection(i, rule, direction)
		c.warnOnIgnoredFlagBody(i, "Floating", rule.Floating)
		c.warnOnIgnoredFlagBody(i, "Quick", rule.Quick)
		c.warnOnIgnoredFlagBody(i, "Disabled", rule.Disabled)
		ipProto := common.IPProtocol(rule.IPProtocol)
		if rule.IPProtocol != "" && !ipProto.IsValid() {
			c.addWarning(
				fmt.Sprintf("FirewallRules[%d].IPProtocol", i),
				rule.IPProtocol,
				"unrecognized IP protocol family",
				common.SeverityLow,
			)
		}

		result = append(result, common.FirewallRule{
			UUID:        rule.UUID,
			Type:        ruleType,
			Description: rule.Descr,
			Interfaces:  []string(rule.Interface),
			IPProtocol:  ipProto,
			StateType:   ruleStateType(ruleType, rule.StateType),
			Direction:   direction,
			// pfSense decides whether a rule is floating, and whether it is
			// quick, with isset(), whatever <floating> and <quick> hold, and
			// makes every rule that is not floating quick (filter.inc L3387,
			// L4295). Only its direction check also requires "yes"
			// (compiledDirection).
			Floating: rule.Floating != nil,
			Quick:    rule.Quick != nil || rule.Floating == nil,
			Protocol: rule.Protocol,
			Source: common.RuleEndpoint{
				Address:    rule.Source.EffectiveAddress(),
				AddressRef: namedObjects.Ref(rule.Source.AliasAddress()),
				Port:       rule.Source.Port,
				PortRef:    namedObjects.Ref(rule.Source.Port),
				Negated:    bool(rule.Source.Not),
			},
			Destination: common.RuleEndpoint{
				Address:    rule.Destination.EffectiveAddress(),
				AddressRef: namedObjects.Ref(rule.Destination.AliasAddress()),
				Port:       rule.Destination.Port,
				PortRef:    namedObjects.Ref(rule.Destination.Port),
				Negated:    bool(rule.Destination.Not),
			},
			Target:          rule.Target,
			TargetRef:       namedObjects.Ref(rule.Target),
			Gateway:         rule.Gateway,
			Log:             bool(rule.Log),
			Disabled:        rule.Disabled != nil,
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
		})
	}

	return result
}

// withAnyFirst returns rule with the address cleared from an endpoint that holds
// <any>. filter_generate_address in filter.inc tests isset(any) before network
// and address, so pf gets any for such an endpoint whatever else it holds, while
// EffectiveAddress and AliasAddress follow the OPNsense order, which prefers the
// address. No pfSense page writes both: only a hand edit or a generator does.
func withAnyFirst(rule pfsense.FilterRule) pfsense.FilterRule {
	if rule.Source.IsAny() {
		rule.Source.Network, rule.Source.Address = "", ""
	}

	if rule.Destination.IsAny() {
		rule.Destination.Network, rule.Destination.Address = "", ""
	}

	return rule
}

// warnOnAnyBesideAddress records a Low warning for each endpoint of rule i that
// holds <any> beside a network or address. pf reads any (withAnyFirst), so the
// address reaches no output and an alias named there gets no reference, which
// the unused-object check would otherwise read as unused (GOTCHAS 3.6, 23.3).
func (c *converter) warnOnAnyBesideAddress(i int, rule pfsense.FilterRule) {
	const message = "endpoint holds <any> beside an address; pfSense compiles it as any"

	source := cmp.Or(rule.Source.Network, rule.Source.Address)
	if source != "" && rule.Source.IsAny() {
		c.addWarning(fmt.Sprintf("FirewallRules[%d].Source", i), source, message, common.SeverityLow)
	}

	destination := cmp.Or(rule.Destination.Network, rule.Destination.Address)
	if destination != "" && rule.Destination.IsAny() {
		c.addWarning(fmt.Sprintf("FirewallRules[%d].Destination", i), destination, message, common.SeverityLow)
	}
}

// ruleType reads a stored type as filter_generate_user_rule in filter.inc does:
// pass, block, reject and match stand, and pfSense compiles anything else as
// pass. That covers the empty type of the companion rule the port forward page
// writes, which needs no warning, and a value no pfSense page writes, which is
// reported as pass with one. The common model has no type for match, so it stays
// as stored with a Low warning. pfSense's parser trims tab, newline and carriage
// return from element text (cData in xmlparse.inc) and encoding/xml does not, so
// the test trims them too. A space survives on the firewall, so " block" really
// compiles as pass.
func (c *converter) ruleType(i int, stored string) common.FirewallRuleType {
	trimmed := strings.Trim(stored, "\t\n\r")

	ruleType := common.FirewallRuleType(trimmed)
	if trimmed == "" || ruleType.IsValid() {
		return cmp.Or(ruleType, common.RuleTypePass)
	}

	field := fmt.Sprintf("FirewallRules[%d].Type", i)
	if trimmed == ruleTypeMatch {
		c.addWarning(field, stored, "unrecognized firewall rule type", common.SeverityLow)

		return ruleType
	}

	c.addWarning(field, stored,
		"unrecognized firewall rule type, which pfSense compiles as pass; it is reported as pass",
		common.SeverityMedium,
	)

	return common.RuleTypePass
}

// ruleStateType reads a stored state type as filter_generate_user_rule in
// filter.inc does: a pass rule whose state type is empty() in PHP, an absent or
// empty element or 0, keeps state. The port forward page never writes one, so
// without this every TCP forward's rule would read as stateless. pf applies no
// state option to any other type, so nothing is filled in there.
func ruleStateType(ruleType common.FirewallRuleType, stored string) string {
	if ruleType == common.RuleTypePass && (stored == "" || stored == "0") {
		return stateTypeKeep
	}

	return stored
}

// warnOnIncompleteFirewallRule records a conversion warning for each
// required field rule leaves empty. Split out of convertFirewallRules to
// keep that function inside the length limit; i is the rule index used to
// address the warning.
func (c *converter) warnOnIncompleteFirewallRule(i int, rule pfsense.FilterRule) {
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

// warnOnIgnoredDirection reports a <direction> pfSense does not compile. A rule
// whose <floating> does not hold exactly yes compiles as in whatever the element
// holds (filter.inc L3376-L3383), so a hand-written out or any on it changes
// nothing on the firewall, and the operator who wrote it should hear that.
func (c *converter) warnOnIgnoredDirection(i int, rule pfsense.FilterRule, compiled common.FirewallDirection) {
	if compiled != "" || rule.Direction == "" || rule.Direction == string(common.DirectionIn) {
		return
	}

	c.addWarning(
		fmt.Sprintf("FirewallRules[%d].Direction", i),
		rule.Direction,
		"direction is ignored; pfSense compiles a rule whose <floating> is not yes as in",
		common.SeverityMedium,
	)
}

// warnOnIgnoredFlagBody reports a body pfSense does not read. It tests
// <floating>, <quick> and <disabled> with isset(), so <disabled>0</disabled>
// disables the rule as surely as an empty element does. The GUI writes only an
// empty element or yes; any other body is a hand edit or a generator whose
// author likely meant the opposite of what the firewall does.
func (c *converter) warnOnIgnoredFlagBody(i int, name string, body *string) {
	if body == nil || *body == "" || *body == xmlBoolYes {
		return
	}

	c.addWarning(
		fmt.Sprintf("FirewallRules[%d].%s", i, name),
		*body,
		"pfSense tests this element for presence and ignores its value",
		common.SeverityLow,
	)
}

// compiledDirection returns the direction pfSense compiles rule with, which is
// not always what <direction> holds (filter.inc L3376-L3383, the same since
// RELENG_2_2). Only a rule whose <floating> holds exactly yes keeps its
// direction, and with none it gets no direction keyword and matches both ways.
// Every other rule compiles as in whatever the element holds, so the field stays
// empty, which reads as in, and a hand-written <direction> on one does not move
// it to another evaluation group.
func compiledDirection(rule pfsense.FilterRule) common.FirewallDirection {
	if rule.Floating == nil || *rule.Floating != xmlBoolYes {
		return ""
	}

	if rule.Direction == "" {
		return common.DirectionAny
	}

	return common.FirewallDirection(rule.Direction)
}

// convertNAT maps doc.Nat and system fields to common.NATConfig.
func (c *converter) convertNAT(doc *pfsense.Document) common.NATConfig {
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

	return common.NATConfig{
		OutboundMode: outboundMode,
		ReflectionDisabled: natReflectionDisabled(
			inbound,
			strings.EqualFold(doc.System.DisableNATReflection, xmlBoolYes),
		),
		OutboundRules: c.convertOutboundNATRules(doc.Nat.Outbound.Rule),
		InboundRules:  inbound,
	}
}

// convertOutboundNATRules maps []opnsense.NATRule to []common.NATRule.
//
// Unlike a firewall rule or a port forward, an outbound NAT rule keeps an alias
// in <network> (firewall_nat_out.inc), and filter.inc tests that value with
// is_alias first, so the source and destination look it up on EffectiveAddress;
// see opnsense.Source.AliasAddress.
func (c *converter) convertOutboundNATRules(rules []opnsense.NATRule) []common.NATRule {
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

// convertInboundNATRules maps []pfsense.InboundRule to []common.InboundNATRule.
// The redirect address is in <target>; <internalip> is read for XML this tool
// marshalled before the schema bound <target>.
//
// There is no IsPlaceholder guard here (GOTCHAS 3.4), because pfSense's own
// writer never produces an empty <rule/> under <nat>. In src/etc/inc/xmlparse.inc
// (RELENG_2_7_2, dump_xml_config_sub, lines 256-291) rule is a list tag: an
// empty list iterates zero times and emits nothing, so a box with no port
// forwards writes <nat></nat>. firewall_nat.php line 43 creates that list with
// init_config_arr. <rule></rule> is emitted only when a list element is itself
// an empty array or empty string, which no pfSense page writes; a hand-planted
// one round-trips rather than self-heals. Because the loop never skips an
// append, the preallocation below is correct.
func (c *converter) convertInboundNATRules(rules []pfsense.InboundRule) []common.InboundNATRule {
	if len(rules) == 0 {
		return nil
	}

	result := make([]common.InboundNATRule, 0, len(rules))
	for i, r := range rules {
		internalIP := r.Target
		if internalIP == "" {
			internalIP = r.InternalIP
		}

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

		result = append(result, common.InboundNATRule{
			UUID:       r.UUID,
			Interfaces: []string(r.Interface),
			IPProtocol: ipProto,
			Protocol:   r.Protocol,
			// An endpoint with no address matches everything and is reported
			// as any, as the OPNsense converter reports it. The alias lookup
			// stays on <address>, which is where pfSense keeps aliases.
			Source: common.RuleEndpoint{
				Address:    cmp.Or(r.Source.EffectiveAddress(), opnsense.NetworkAny),
				Port:       r.Source.Port,
				AddressRef: c.namedObjects.Ref(r.Source.AliasAddress()),
				PortRef:    c.namedObjects.Ref(r.Source.Port),
				Negated:    bool(r.Source.Not),
			},
			Destination: common.RuleEndpoint{
				Address:    cmp.Or(r.Destination.EffectiveAddress(), opnsense.NetworkAny),
				Port:       r.Destination.Port,
				AddressRef: c.namedObjects.Ref(r.Destination.AliasAddress()),
				PortRef:    c.namedObjects.Ref(r.Destination.Port),
				Negated:    bool(r.Destination.Not),
			},
			ExternalPort:     r.ExternalPort,
			ExternalPortRef:  c.namedObjects.Ref(r.ExternalPort),
			InternalIP:       internalIP,
			InternalIPRef:    c.namedObjects.Ref(internalIP),
			InternalPort:     r.InternalPort,
			InternalPortRef:  c.namedObjects.Ref(r.InternalPort),
			LocalPort:        r.LocalPort,
			LocalPortRef:     c.namedObjects.Ref(r.LocalPort),
			Reflection:       r.Reflection,
			NATReflection:    r.NATReflection,
			AssociatedRuleID: r.AssociatedRuleID,
			Priority:         r.Priority,
			NoRDR:            bool(r.NoRDR),
			NoSync:           bool(r.NoSync),
			Disabled:         bool(r.Disabled),
			Log:              bool(r.Log),
			Description:      r.Descr,
		})
	}

	return result
}

// convertCertificates maps doc.Certs to []common.Certificate.
func (c *converter) convertCertificates(doc *pfsense.Document) []common.Certificate {
	if len(doc.Certs) == 0 {
		return nil
	}

	result := make([]common.Certificate, 0, len(doc.Certs))
	for i, cert := range doc.Certs {
		if cert.Crt == "" {
			c.addWarning(
				fmt.Sprintf("Certificates[%d].Certificate", i),
				cert.Descr,
				"certificate has empty PEM data",
				common.SeverityHigh,
			)
		}

		result = append(result, common.Certificate{
			RefID:       cert.Refid,
			Description: cert.Descr,
			Certificate: cert.Crt,
			PrivateKey:  cert.Prv,
		})
	}

	return result
}

// convertCAs maps doc.CAs to []common.CertificateAuthority.
func (c *converter) convertCAs(doc *pfsense.Document) []common.CertificateAuthority {
	if len(doc.CAs) == 0 {
		return nil
	}

	result := make([]common.CertificateAuthority, 0, len(doc.CAs))
	for _, ca := range doc.CAs {
		result = append(result, common.CertificateAuthority{
			RefID:       ca.Refid,
			Description: ca.Descr,
			Certificate: ca.Crt,
			PrivateKey:  ca.Prv,
			Serial:      ca.Serial,
		})
	}

	return result
}
