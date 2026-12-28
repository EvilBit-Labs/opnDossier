// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package opnsense

import (
	"encoding/xml"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// InterfaceList represents a comma-separated list of interfaces that can be unmarshaled from XML.
type InterfaceList []string

// UnmarshalXML implements custom XML unmarshaling for comma-separated interface lists.
func (il *InterfaceList) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var content string
	if err := d.DecodeElement(&content, &start); err != nil {
		return err
	}

	// Handle empty content
	if content == "" {
		*il = InterfaceList{}
		return nil
	}

	// Split by comma and trim whitespace
	parts := strings.Split(content, ",")
	interfaces := make([]string, 0, len(parts))

	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			interfaces = append(interfaces, trimmed)
		}
	}

	*il = InterfaceList(interfaces)
	return nil
}

// MarshalXML implements custom XML marshaling for comma-separated interface lists.
func (il *InterfaceList) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	content := ""
	if len(*il) > 0 {
		content = strings.Join([]string(*il), ",")
	}
	return e.EncodeElement(content, start)
}

// String returns the comma-separated string representation.
func (il *InterfaceList) String() string {
	return strings.Join([]string(*il), ",")
}

// Contains checks if the interface list contains a specific interface.
func (il *InterfaceList) Contains(iface string) bool {
	return slices.Contains(*il, iface)
}

// IsEmpty returns true if the interface list is empty.
func (il *InterfaceList) IsEmpty() bool {
	return len(*il) == 0
}

// SecurityConfig groups security-related configuration, combining NAT and firewall filter settings.
type SecurityConfig struct {
	Nat    Nat    `json:"nat"    yaml:"nat,omitempty"`
	Filter Filter `json:"filter" yaml:"filter,omitempty"`
}

// NATSummary provides a flattened view of NAT configuration for security analysis,
// combining outbound mode, reflection settings, and both inbound and outbound rule sets.
type NATSummary struct {
	Mode               string        `json:"mode"                    yaml:"mode"`
	ReflectionDisabled bool          `json:"reflectionDisabled"      yaml:"reflectionDisabled"`
	PfShareForward     bool          `json:"pfShareForward"          yaml:"pfShareForward"`
	OutboundRules      []NATRule     `json:"outboundRules,omitempty" yaml:"outboundRules,omitempty"`
	InboundRules       []InboundRule `json:"inboundRules,omitempty"  yaml:"inboundRules,omitempty"`
}

// Nat represents the complete NAT configuration, including outbound NAT rules and inbound port-forwarding rules.
//
// Port forwards are <rule> elements directly under <nat>. The legacy page wrote
// them there, and from 26.1 the Destination NAT model is mounted on the same
// path, so no release nests them in a container.
type Nat struct {
	Outbound Outbound      `xml:"outbound" json:"outbound"          yaml:"outbound"`
	Inbound  []InboundRule `xml:"rule"     json:"inbound,omitempty" yaml:"inbound,omitempty"`
}

// Outbound represents outbound NAT configuration, including the NAT mode
// (automatic, hybrid, advanced, or disabled) and the list of outbound NAT rules.
type Outbound struct {
	Mode string    `xml:"mode" json:"mode"            yaml:"mode"`
	Rule []NATRule `xml:"rule" json:"rules,omitempty" yaml:"rules,omitempty"`
}

// Filter represents the legacy firewall filter configuration containing an ordered list of firewall rules.
// Rules of the firewall filter model are in [Firewall], see [FirewallFilterRule].
type Filter struct {
	Rule []Rule `xml:"rule"`
}

// NATRule represents an outbound NAT rule. The Target field specifies the NAT target address.
type NATRule struct {
	XMLName            xml.Name      `xml:"rule"`
	Interface          InterfaceList `xml:"interface,omitempty"              json:"interface,omitempty"          yaml:"interface,omitempty"`
	IPProtocol         string        `xml:"ipprotocol,omitempty"             json:"ipProtocol,omitempty"         yaml:"ipProtocol,omitempty"`
	Protocol           string        `xml:"protocol,omitempty"               json:"protocol,omitempty"           yaml:"protocol,omitempty"`
	Source             Source        `xml:"source"                           json:"source"                       yaml:"source"`
	Destination        Destination   `xml:"destination"                      json:"destination"                  yaml:"destination"`
	Target             string        `xml:"target,omitempty"                 json:"target,omitempty"             yaml:"target,omitempty"`
	SourcePort         string        `xml:"sourceport,omitempty"             json:"sourcePort,omitempty"         yaml:"sourcePort,omitempty"`
	DstPort            string        `xml:"dstport,omitempty"                json:"dstPort,omitempty"            yaml:"dstPort,omitempty"`
	NatPort            string        `xml:"natport,omitempty"                json:"natPort,omitempty"            yaml:"natPort,omitempty"`
	PoolOpts           string        `xml:"poolopts,omitempty"               json:"poolOpts,omitempty"           yaml:"poolOpts,omitempty"`
	PoolOptsSrcHashKey string        `xml:"poolopts_sourcehashkey,omitempty" json:"poolOptsSrcHashKey,omitempty" yaml:"poolOptsSrcHashKey,omitempty"`
	StaticNatPort      BoolFlag      `xml:"staticnatport,omitempty"          json:"staticNatPort,omitempty"      yaml:"staticNatPort,omitempty"`
	NoNat              BoolFlag      `xml:"nonat,omitempty"                  json:"noNat,omitempty"              yaml:"noNat,omitempty"`
	Disabled           BoolFlag      `xml:"disabled,omitempty"               json:"disabled,omitempty"           yaml:"disabled,omitempty"`
	Log                BoolFlag      `xml:"log,omitempty"                    json:"log,omitempty"                yaml:"log,omitempty"`
	Descr              string        `xml:"descr,omitempty"                  json:"description,omitempty"        yaml:"description,omitempty"`
	Category           string        `xml:"category,omitempty"               json:"category,omitempty"           yaml:"category,omitempty"`
	Tag                string        `xml:"tag,omitempty"                    json:"tag,omitempty"                yaml:"tag,omitempty"`
	Tagged             string        `xml:"tagged,omitempty"                 json:"tagged,omitempty"             yaml:"tagged,omitempty"`
	Updated            *Updated      `xml:"updated,omitempty"                json:"updated,omitempty"            yaml:"updated,omitempty"`
	Created            *Created      `xml:"created,omitempty"                json:"created,omitempty"            yaml:"created,omitempty"`
	UUID               string        `xml:"uuid,attr,omitempty"              json:"uuid,omitempty"               yaml:"uuid,omitempty"`
}

// EffectiveDestinationPort returns the destination port this rule matches on.
//
// Outbound NAT rules record the destination port in a <dstport> sibling of
// <destination> rather than in <destination><port>, so reading only
// Destination.Port made every port-scoped outbound rule look like it matched
// all ports. Inbound and filter rules use the nested form, hence the
// preference order.
func (r NATRule) EffectiveDestinationPort() string {
	if r.Destination.Port != "" {
		return r.Destination.Port
	}

	return r.DstPort
}

// InboundRule represents an inbound NAT rule (port forwarding). The redirect
// address is in Target and the redirect port in LocalPort; the port the rule
// matches on is Destination.Port.
//
// Sequence and Pass are written from 26.1 on, where Pass replaces the
// association the legacy page kept in AssociatedRuleID; both are empty when
// the forward stores its own filter rule, and only that rule's
// AssociatedRuleID keeps the link. Audit is written from
// 26.7.4 on, in place of Created and Updated. InternalIP, ExternalPort,
// InternalPort, Reflection and Priority bind elements no OPNsense release
// writes.
type InboundRule struct {
	XMLName          xml.Name      `xml:"rule"`
	Sequence         string        `xml:"sequence,omitempty"           json:"sequence,omitempty"         yaml:"sequence,omitempty"`
	Interface        InterfaceList `xml:"interface,omitempty"          json:"interface,omitempty"        yaml:"interface,omitempty"`
	IPProtocol       string        `xml:"ipprotocol,omitempty"         json:"ipProtocol,omitempty"       yaml:"ipProtocol,omitempty"`
	Protocol         string        `xml:"protocol,omitempty"           json:"protocol,omitempty"         yaml:"protocol,omitempty"`
	Source           Source        `xml:"source"                       json:"source"                     yaml:"source"`
	Destination      Destination   `xml:"destination"                  json:"destination"                yaml:"destination"`
	Target           string        `xml:"target,omitempty"             json:"target,omitempty"           yaml:"target,omitempty"`
	ExternalPort     string        `xml:"externalport,omitempty"       json:"externalPort,omitempty"     yaml:"externalPort,omitempty"`
	InternalIP       string        `xml:"internalip,omitempty"         json:"internalIP,omitempty"       yaml:"internalIP,omitempty"`
	InternalPort     string        `xml:"internalport,omitempty"       json:"internalPort,omitempty"     yaml:"internalPort,omitempty"`
	LocalPort        string        `xml:"local-port,omitempty"         json:"localPort,omitempty"        yaml:"localPort,omitempty"`
	PoolOpts         string        `xml:"poolopts,omitempty"           json:"poolOpts,omitempty"         yaml:"poolOpts,omitempty"`
	Reflection       string        `xml:"reflection,omitempty"         json:"reflection,omitempty"       yaml:"reflection,omitempty"`
	NATReflection    string        `xml:"natreflection,omitempty"      json:"natReflection,omitempty"    yaml:"natReflection,omitempty"`
	Pass             string        `xml:"pass,omitempty"               json:"pass,omitempty"             yaml:"pass,omitempty"`
	AssociatedRuleID string        `xml:"associated-rule-id,omitempty" json:"associatedRuleID,omitempty" yaml:"associatedRuleID,omitempty"`
	Priority         int           `xml:"priority,omitempty"           json:"priority,omitempty"         yaml:"priority,omitempty"`
	NoRDR            BoolFlag      `xml:"nordr,omitempty"              json:"noRDR,omitempty"            yaml:"noRDR,omitempty"`
	NoSync           BoolFlag      `xml:"nosync,omitempty"             json:"noSync,omitempty"           yaml:"noSync,omitempty"`
	Disabled         BoolFlag      `xml:"disabled,omitempty"           json:"disabled,omitempty"         yaml:"disabled,omitempty"`
	Log              BoolFlag      `xml:"log,omitempty"                json:"log,omitempty"              yaml:"log,omitempty"`
	Descr            string        `xml:"descr,omitempty"              json:"description,omitempty"      yaml:"description,omitempty"`
	Category         string        `xml:"category,omitempty"           json:"category,omitempty"         yaml:"category,omitempty"`
	Tag              string        `xml:"tag,omitempty"                json:"tag,omitempty"              yaml:"tag,omitempty"`
	Tagged           string        `xml:"tagged,omitempty"             json:"tagged,omitempty"           yaml:"tagged,omitempty"`
	Audit            string        `xml:"audit,omitempty"              json:"audit,omitempty"            yaml:"audit,omitempty"`
	Updated          *Updated      `xml:"updated,omitempty"            json:"updated,omitempty"          yaml:"updated,omitempty"`
	Created          *Created      `xml:"created,omitempty"            json:"created,omitempty"          yaml:"created,omitempty"`
	UUID             string        `xml:"uuid,attr,omitempty"          json:"uuid,omitempty"             yaml:"uuid,omitempty"`
}

// IsPlaceholder reports whether r is an empty <rule/> marker rather than a
// configured port forward. From 18.7.10 to 25.7 OPNsense leaves one under <nat>
// once the last port forward is deleted, and a config upgraded to 26.x can
// still carry it.
//
// An entry is dropped only when every field is zero; see
// [StaticRoute.IsPlaceholder] for why the check is conservative and why the
// fields are compared by name.
func (r InboundRule) IsPlaceholder() bool {
	return r.matchIsUnset() && r.redirectIsUnset() && r.optionsAreUnset()
}

// matchIsUnset reports whether r names no traffic to match.
func (r InboundRule) matchIsUnset() bool {
	return r.Sequence == "" &&
		r.Interface.IsEmpty() &&
		r.IPProtocol == "" &&
		r.Protocol == "" &&
		r.Source == (Source{}) &&
		r.Destination == (Destination{}) &&
		r.ExternalPort == ""
}

// redirectIsUnset reports whether r says nothing about where traffic goes.
func (r InboundRule) redirectIsUnset() bool {
	return r.Target == "" &&
		r.InternalIP == "" &&
		r.InternalPort == "" &&
		r.LocalPort == "" &&
		r.PoolOpts == "" &&
		r.Reflection == "" &&
		r.NATReflection == "" &&
		r.Pass == "" &&
		r.AssociatedRuleID == "" &&
		r.Priority == 0 &&
		!bool(r.NoRDR)
}

// optionsAreUnset reports whether r carries no flag, label or bookkeeping.
func (r InboundRule) optionsAreUnset() bool {
	return !bool(r.NoSync) &&
		!bool(r.Disabled) &&
		!bool(r.Log) &&
		r.Descr == "" &&
		r.Category == "" &&
		r.Tag == "" &&
		r.Tagged == "" &&
		r.Audit == "" &&
		r.Updated == nil &&
		r.Created == nil &&
		r.UUID == ""
}

// Rule represents a firewall filter rule with full source/destination specification,
// protocol matching, rate limiting, TCP flag filtering, and state tracking options.
type Rule struct {
	XMLName     xml.Name      `xml:"rule"`
	Type        string        `xml:"type"`
	Descr       string        `xml:"descr,omitempty"`
	Interface   InterfaceList `xml:"interface,omitempty"`
	IPProtocol  string        `xml:"ipprotocol,omitempty"`
	StateType   string        `xml:"statetype,omitempty"`
	Direction   string        `xml:"direction,omitempty"`
	Floating    *string       `xml:"floating,omitempty"` // tested with isset(): any element is floating (GOTCHAS 3.8)
	Quick       *string       `xml:"quick,omitempty"`    // absent takes the default; a present one is tested with !empty()
	Protocol    string        `xml:"protocol,omitempty"`
	Source      Source        `xml:"source"`
	Destination Destination   `xml:"destination"`
	Target      string        `xml:"target,omitempty"`
	Gateway     string        `xml:"gateway,omitempty"`
	SourcePort  string        `xml:"sourceport,omitempty"`
	Log         BoolFlag      `xml:"log,omitempty"`
	Disabled    *string       `xml:"disabled,omitempty"` // tested with !empty(), not for presence (GOTCHAS 15.0)
	Tracker     string        `xml:"tracker,omitempty"`
	// Rate-limiting fields (DoS protection)
	MaxSrcNodes     string `xml:"max-src-nodes,omitempty"`
	MaxSrcConn      string `xml:"max-src-conn,omitempty"`
	MaxSrcConnRate  string `xml:"max-src-conn-rate,omitempty"`
	MaxSrcConnRates string `xml:"max-src-conn-rates,omitempty"`
	// TCP/ICMP fields
	TCPFlags1   string   `xml:"tcpflags1,omitempty"`
	TCPFlags2   string   `xml:"tcpflags2,omitempty"`
	TCPFlagsAny BoolFlag `xml:"tcpflags_any,omitempty"`
	ICMPType    string   `xml:"icmptype,omitempty"`
	ICMP6Type   string   `xml:"icmp6-type,omitempty"`
	// State and advanced fields
	StateTimeout   string   `xml:"statetimeout,omitempty"`
	AllowOpts      BoolFlag `xml:"allowopts,omitempty"`
	DisableReplyTo BoolFlag `xml:"disablereplyto,omitempty"`
	NoPfSync       BoolFlag `xml:"nopfsync,omitempty"`
	NoSync         BoolFlag `xml:"nosync,omitempty"`
	Tag            string   `xml:"tag,omitempty"`
	Tagged         string   `xml:"tagged,omitempty"`
	Updated        *Updated `xml:"updated,omitempty"`
	Created        *Created `xml:"created,omitempty"`
	UUID           string   `xml:"uuid,attr,omitempty"`
	// AssociatedRuleID is set on the pass rule a port forward stores for itself.
	// Up to 25.7 the forward carries the same value; from 26.1 only this rule
	// keeps it.
	AssociatedRuleID string `xml:"associated-rule-id,omitempty"`
}

// IsPlaceholder reports whether r is an empty <rule/> marker rather than a
// configured firewall rule. From 18.7.10 to 26.1 OPNsense leaves one under
// <filter> once the last legacy rule is deleted, since the rules page empties
// the list and Config::fromArray writes an empty list as one childless element.
// A config upgraded to 26.7 can still carry it. The firewall loads no rule from
// it; read as a rule it would take every default and become an enabled pass rule
// from any to any.
//
// An entry is dropped only when every field is zero; see
// [StaticRoute.IsPlaceholder] for why the check is conservative. It compares with
// the zero value rather than naming fields, as [FirewallFilterRule.IsPlaceholder]
// does, once XMLName, which the decoder always sets, and the non-nil empty slice
// an <interface/> child decodes to are cleared. No <type> is not enough, since
// the rule a port forward stored for itself up to 24.7 has none. The test is on
// content, so a rule whose only children are empty elements of string fields, or
// elements the type does not bind, is dropped too, although OPNsense loads it. No
// release writes one. The converter warns on the one shape the firewall does
// load, a leading <rule/> that another rule follows (GOTCHAS 3.4).
func (r Rule) IsPlaceholder() bool {
	r.XMLName = xml.Name{}
	if r.Interface.IsEmpty() {
		r.Interface = nil
	}

	return reflect.DeepEqual(r, Rule{})
}

// Source represents a firewall rule source.
// Any is a pointer to distinguish XML element presence (<any/> → non-nil "")
// from absence (nil), since Go's encoding/xml produces "" for both self-closing
// tags and absent elements when using a plain string.
//
// Any, Network, and Address are mutually exclusive per OPNsense semantics.
// Resolution priority: Network > Address > Any (per legacyMoveAddressFields).
type Source struct {
	Any     *string  `xml:"any,omitempty"     json:"any,omitempty"     yaml:"any,omitempty"`
	Network string   `xml:"network,omitempty" json:"network,omitempty" yaml:"network,omitempty"`
	Address string   `xml:"address,omitempty" json:"address,omitempty" yaml:"address,omitempty"`
	Port    string   `xml:"port,omitempty"    json:"port,omitempty"    yaml:"port,omitempty"`
	Not     BoolFlag `xml:"not,omitempty"     json:"not,omitempty"     yaml:"not,omitempty"`
}

// IsAny returns true if the source represents "any" (the <any> element is present).
// OPNsense treats <any> as a presence-based flag; the element's value is irrelevant.
func (s Source) IsAny() bool {
	return s.Any != nil
}

// EffectiveAddress returns the resolved address target following OPNsense priority:
// Network > Address > "any" (if Any is present) > "" (empty).
func (s Source) EffectiveAddress() string {
	if s.Network != "" {
		return s.Network
	}
	if s.Address != "" {
		return s.Address
	}
	if s.IsAny() {
		return NetworkAny
	}
	return ""
}

// AliasAddress returns the literal <address> value, following the same
// Network > Address precedence as EffectiveAddress: it returns "" when the
// effective address came from an interface/network macro (e.g. "lan"), and
// otherwise returns Address (which is itself "" for a bare "any" wildcard,
// since <any/> carries no address). Matching EffectiveAddress's precedence
// is deliberate — an endpoint that sets both <address> and <any/> resolves
// to its Address under EffectiveAddress, so its AddressRef must resolve to
// that same alias rather than being dropped. That is OPNsense's order. A pfSense
// filter rule tests <any> first, so the pfSense converter clears the address of
// such an endpoint before it reads either method.
//
// This exists for named-object (alias) resolution on firewall rules and pfSense
// port forwards, which keep an alias in <address>: there a value in <network> is
// a macro, and a macro must not be looked up against the alias table even if an
// alias happens to share the same name (e.g. an alias literally named "lan").
//
// Do not use it for an endpoint that keeps aliases in <network>, because it
// returns "" for every such alias. Both GUIs write an outbound NAT alias there
// (firewall_nat_out_edit.php, firewall_nat_out.inc), and the 26.x port forward
// model does too, so those converters look the alias up on EffectiveAddress.
// That is what the firewalls do with that value: pfSense tests is_alias first
// and OPNsense's Rule.php lets an alias replace an interface of the same name.
// On pfSense, where an alias may be named "any", a bare <any/> then reads as a
// reference to it, which at worst rates that alias as in use.
func (s Source) AliasAddress() string {
	if s.Network != "" {
		return ""
	}
	return s.Address
}

// Equal reports whether two Source values are semantically equal.
// Any is compared by presence only (nil vs non-nil), not by value,
// because OPNsense treats <any> as a presence-based flag.
func (s Source) Equal(other Source) bool {
	if (s.Any != nil) != (other.Any != nil) {
		return false
	}
	return s.Network == other.Network &&
		s.Address == other.Address &&
		s.Port == other.Port &&
		s.Not == other.Not
}

// Destination represents a firewall rule destination.
// Any is a pointer for the same reason as Source.Any.
//
// Any, Network, and Address are mutually exclusive per OPNsense semantics.
// Resolution priority: Network > Address > Any (per legacyMoveAddressFields).
type Destination struct {
	Any     *string  `xml:"any,omitempty"     json:"any,omitempty"     yaml:"any,omitempty"`
	Network string   `xml:"network,omitempty" json:"network,omitempty" yaml:"network,omitempty"`
	Address string   `xml:"address,omitempty" json:"address,omitempty" yaml:"address,omitempty"`
	Port    string   `xml:"port,omitempty"    json:"port,omitempty"    yaml:"port,omitempty"`
	Not     BoolFlag `xml:"not,omitempty"     json:"not,omitempty"     yaml:"not,omitempty"`
}

// IsAny returns true if the destination represents "any" (the <any> element is present).
// OPNsense treats <any> as a presence-based flag; the element's value is irrelevant.
func (d Destination) IsAny() bool {
	return d.Any != nil
}

// EffectiveAddress returns the resolved address target following OPNsense priority:
// Network > Address > "any" (if Any is present) > "" (empty).
func (d Destination) EffectiveAddress() string {
	if d.Network != "" {
		return d.Network
	}
	if d.Address != "" {
		return d.Address
	}
	if d.IsAny() {
		return NetworkAny
	}
	return ""
}

// AliasAddress returns the literal <address> value, following the same
// Network > Address precedence as EffectiveAddress: it returns "" when the
// effective address came from an interface/network macro (e.g. "lan"), and
// otherwise returns Address (itself "" for a bare "any" wildcard).
//
// See Source.AliasAddress for the full rationale, including the endpoints that
// keep aliases in <network> and so must not use it.
func (d Destination) AliasAddress() string {
	if d.Network != "" {
		return ""
	}
	return d.Address
}

// Equal reports whether two Destination values are semantically equal.
// Any is compared by presence only (nil vs non-nil), not by value,
// because OPNsense treats <any> as a presence-based flag.
func (d Destination) Equal(other Destination) bool {
	if (d.Any != nil) != (other.Any != nil) {
		return false
	}
	return d.Network == other.Network &&
		d.Address == other.Address &&
		d.Port == other.Port &&
		d.Not == other.Not
}

// Updated records the user, timestamp, and description of the most recent modification to a rule or configuration item.
type Updated struct {
	Username    string `xml:"username"`
	Time        string `xml:"time"`
	Description string `xml:"description"`
}

// Created records the user, timestamp, and description from when a rule or configuration item was first created.
type Created struct {
	Username    string `xml:"username"`
	Time        string `xml:"time"`
	Description string `xml:"description"`
}

// Alias represents a single OPNsense firewall alias definition (a "named
// object" in ADR-0002 terms), as it appears both under the MVC-model path
// (<Firewall><Alias><aliases><alias>) and the legacy top-level path
// (<aliases><alias>, see OpnSenseDocument.Aliases).
//
// Type is one of host|network|port|url|geoip|external per
// common.NamedObjectType, plus vendor variants (e.g. urltable, networkgroup,
// mac, dynipv6host, authgroup) that the converter treats as unrecognized and
// warns on rather than silently dropping (GOTCHAS §5.2).
//
// The two paths share this struct but not their elements, so it binds both sets
// and the converter reads whichever a config holds.
//
// The model (Alias.xml) writes Content, with members newline-separated (mirrors
// KeaSubnet.Pools, see GOTCHAS §18.2), and ModelDescription. Enabled,
// PathExpression, Interface and Expire exist only there. Expire is the seconds
// after which OPNsense purges an unused address from an external alias's table
// (core.inc runs pfctl -T expire), so it changes what that alias holds; the
// firewall reads it on no other type. The model's other elements are left
// unbound: updatefreq sets how often a list is fetched, authtype, username and
// password how it is fetched, and counters and categories concern neither.
//
// The legacy block writes Description (<descr>) and keeps members by type: URL for
// a urltable alias (one entry), AliasURLs for a url alias (the element repeats),
// Address otherwise. An old url alias also holds what it last fetched in Address,
// which OPNsense loads up to 17.7 in place of AliasURLs, so the converter keeps
// both. Proto can appear on either path.
//
// Enabled is a pointer so that an absent element stays distinct from an empty one
// and from 0 (GOTCHAS §3.2). See convertNamedObjects for how each is read.
type Alias struct {
	UUID             string   `xml:"uuid,attr,omitempty"       json:"uuid,omitempty"             yaml:"uuid,omitempty"`
	Enabled          *string  `xml:"enabled"                   json:"enabled,omitempty"          yaml:"enabled,omitempty"`
	Name             string   `xml:"name"                      json:"name,omitempty"             yaml:"name,omitempty"`
	Type             string   `xml:"type"                      json:"type,omitempty"             yaml:"type,omitempty"`
	PathExpression   string   `xml:"path_expression,omitempty" json:"pathExpression,omitempty"   yaml:"pathExpression,omitempty"`
	Proto            string   `xml:"proto,omitempty"           json:"proto,omitempty"            yaml:"proto,omitempty"`
	Interface        string   `xml:"interface,omitempty"       json:"interface,omitempty"        yaml:"interface,omitempty"`
	Content          string   `xml:"content,omitempty"         json:"content,omitempty"          yaml:"content,omitempty"`
	Expire           string   `xml:"expire,omitempty"          json:"expire,omitempty"           yaml:"expire,omitempty"`
	Address          string   `xml:"address,omitempty"         json:"address,omitempty"          yaml:"address,omitempty"`
	URL              string   `xml:"url,omitempty"             json:"url,omitempty"              yaml:"url,omitempty"`
	AliasURLs        []string `xml:"aliasurl,omitempty"        json:"aliasUrls,omitempty"        yaml:"aliasUrls,omitempty"`
	Description      string   `xml:"descr,omitempty"           json:"description,omitempty"      yaml:"description,omitempty"`
	ModelDescription string   `xml:"description,omitempty"     json:"modelDescription,omitempty" yaml:"modelDescription,omitempty"`
}

// AliasList is the container for a set of firewall alias definitions. It is
// shared by both the MVC-model path (<Firewall><Alias><aliases>) and the
// legacy top-level path (<opnsense><aliases>, see OpnSenseDocument.Aliases)
// since both use the same <alias> child-element shape.
type AliasList struct {
	Alias []Alias `xml:"alias,omitempty" json:"alias,omitempty" yaml:"alias,omitempty"`
}

// FirewallFilterRule is a firewall rule kept in the firewall filter model, under
// <OPNsense><Firewall><Filter><rules>. OPNsense loads these rules together with
// the ones under <filter>, and the 26.7 rules page writes only here.
//
// The fields follow the 26.7.5 model; earlier releases write fewer of them. An
// element a rule leaves out takes the model's default, so Enabled, Quick,
// IPProtocol, SourceNet and DestinationNet are pointers: nil stands for the
// default (enabled, quick, inet, any, any) and an empty element does not. The
// model writes its flags as 0 or 1, and the firewall takes anything but an
// empty element and 0 as set.
//
// The type has no XMLName, so IsPlaceholder can compare it with its zero value.
type FirewallFilterRule struct {
	Enabled           *string `xml:"enabled"`
	StateType         string  `xml:"statetype,omitempty"`
	StatePolicy       string  `xml:"state-policy,omitempty"`
	Sequence          string  `xml:"sequence,omitempty"`
	Action            string  `xml:"action,omitempty"`
	Quick             *string `xml:"quick"`
	InterfaceNot      string  `xml:"interfacenot,omitempty"`
	Interface         string  `xml:"interface,omitempty"`
	ReceivedOnNot     string  `xml:"received-on-not,omitempty"`
	ReceivedOn        string  `xml:"received-on,omitempty"`
	Direction         string  `xml:"direction,omitempty"`
	IPProtocol        *string `xml:"ipprotocol"`
	Protocol          string  `xml:"protocol,omitempty"`
	ICMPType          string  `xml:"icmptype,omitempty"`
	ICMP6Type         string  `xml:"icmp6type,omitempty"`
	SourceNet         *string `xml:"source_net"`
	SourceNot         string  `xml:"source_not,omitempty"`
	SourcePort        string  `xml:"source_port,omitempty"`
	DestinationNet    *string `xml:"destination_net"`
	DestinationNot    string  `xml:"destination_not,omitempty"`
	DestinationPort   string  `xml:"destination_port,omitempty"`
	DivertTo          string  `xml:"divert-to,omitempty"`
	Gateway           string  `xml:"gateway,omitempty"`
	ReplyTo           string  `xml:"replyto,omitempty"`
	DisableReplyTo    string  `xml:"disablereplyto,omitempty"`
	Log               string  `xml:"log,omitempty"`
	AllowOpts         string  `xml:"allowopts,omitempty"`
	NoSync            string  `xml:"nosync,omitempty"`
	NoPfSync          string  `xml:"nopfsync,omitempty"`
	StateTimeout      string  `xml:"statetimeout,omitempty"`
	UDPFirst          string  `xml:"udp-first,omitempty"`
	UDPMultiple       string  `xml:"udp-multiple,omitempty"`
	UDPSingle         string  `xml:"udp-single,omitempty"`
	MaxSrcNodes       string  `xml:"max-src-nodes,omitempty"`
	MaxSrcStates      string  `xml:"max-src-states,omitempty"`
	MaxSrcConn        string  `xml:"max-src-conn,omitempty"`
	Max               string  `xml:"max,omitempty"`
	MaxSrcConnRate    string  `xml:"max-src-conn-rate,omitempty"`
	MaxSrcConnRates   string  `xml:"max-src-conn-rates,omitempty"`
	MaxPktRateNumber  string  `xml:"max-pkt-rate-number,omitempty"`
	MaxPktRateSeconds string  `xml:"max-pkt-rate-seconds,omitempty"`
	Overload          string  `xml:"overload,omitempty"`
	AdaptiveStart     string  `xml:"adaptivestart,omitempty"`
	AdaptiveEnd       string  `xml:"adaptiveend,omitempty"`
	Prio              string  `xml:"prio,omitempty"`
	SetPrio           string  `xml:"set-prio,omitempty"`
	SetPrioLow        string  `xml:"set-prio-low,omitempty"`
	Tag               string  `xml:"tag,omitempty"`
	Tagged            string  `xml:"tagged,omitempty"`
	TCPFlags1         string  `xml:"tcpflags1,omitempty"`
	TCPFlags2         string  `xml:"tcpflags2,omitempty"`
	TCPFlagsAny       string  `xml:"tcpflags_any,omitempty"`
	Categories        string  `xml:"categories,omitempty"`
	Sched             string  `xml:"sched,omitempty"`
	TOS               string  `xml:"tos,omitempty"`
	Shaper1           string  `xml:"shaper1,omitempty"`
	Shaper2           string  `xml:"shaper2,omitempty"`
	Description       string  `xml:"description,omitempty"`
	Audit             string  `xml:"audit,omitempty"`
	UUID              string  `xml:"uuid,attr,omitempty"`
}

// IsPlaceholder reports whether r is a <rule> element with no content. OPNsense
// skips an entry without child elements, whatever its attributes, so the uuid
// is left out of the comparison. A rule read here would otherwise take every
// default and become an enabled pass rule from any to any on every interface.
//
// The test is on content, not on child elements: a rule whose only children
// are empty elements of string fields, or elements the type does not bind, is
// taken for a placeholder, although OPNsense loads it. No release writes one.
func (r FirewallFilterRule) IsPlaceholder() bool {
	r.UUID = ""

	return r == FirewallFilterRule{}
}

// Firewall represents the OPNsense MVC-based firewall configuration, including
// live templates, alias definitions, category groupings, and filter/SNAT rules.
type Firewall struct {
	XMLName    xml.Name `xml:"Firewall"`
	Text       string   `xml:",chardata"  json:"text,omitempty"`
	Lvtemplate struct {
		Text      string `xml:",chardata" json:"text,omitempty"`
		Version   string `xml:"version,attr" json:"version,omitempty"`
		Templates string `xml:"templates"`
	} `xml:"Lvtemplate" json:"lvtemplate"`
	Alias struct {
		Text    string `xml:",chardata" json:"text,omitempty"`
		Version string `xml:"version,attr" json:"version,omitempty"`
		Geoip   struct {
			Text string `xml:",chardata" json:"text,omitempty"`
			URL  string `xml:"url"`
		} `xml:"geoip" json:"geoip"`
		Aliases AliasList `xml:"aliases" json:"aliases"`
	} `xml:"Alias"      json:"alias"`
	Category struct {
		Text       string `xml:",chardata" json:"text,omitempty"`
		Version    string `xml:"version,attr" json:"version,omitempty"`
		Categories string `xml:"categories"`
	} `xml:"Category"   json:"category"`
	Filter struct {
		Text    string `xml:",chardata" json:"text,omitempty"`
		Version string `xml:"version,attr" json:"version,omitempty"`
		// General is written empty from 26.1.11 on.
		General string `xml:"general,omitempty"`
		// Rules are the firewall rules of the filter model. The three NAT
		// containers beside them are bound but not read.
		Rules     []FirewallFilterRule `xml:"rules>rule"`
		Snatrules string               `xml:"snatrules"`
		Npt       string               `xml:"npt"`
		Onetoone  string               `xml:"onetoone"`
	} `xml:"Filter"     json:"filter"`
}

//revive:disable:var-naming

// IDS represents the complete Intrusion Detection System configuration,
// including Suricata general settings, detection profiles, EVE logging, and syslog output.
type IDS struct {
	XMLName          xml.Name `xml:"IDS"`
	Text             string   `xml:",chardata"        json:"text,omitempty"`
	Version          string   `xml:"version,attr"     json:"version,omitempty"`
	Rules            string   `xml:"rules"`
	Policies         string   `xml:"policies"`
	UserDefinedRules string   `xml:"userDefinedRules"`
	Files            string   `xml:"files"`
	FileTags         string   `xml:"fileTags"`
	General          struct {
		Text    string `xml:",chardata" json:"text,omitempty"`
		Enabled string `xml:"enabled"`
		Ips     string `xml:"ips"`
		// Mode replaced Ips in model 1.1.2 (OPNsense 26.1): pcap is IDS, netmap
		// runs Suricata inline on the selected interfaces, and divert runs it
		// inline on the traffic firewall rules send it.
		Mode              string `xml:"mode"`
		Promisc           string `xml:"promisc"`
		Interfaces        string `xml:"interfaces"`
		Homenet           string `xml:"homenet"`
		DefaultPacketSize string `xml:"defaultPacketSize"`
		UpdateCron        string `xml:"UpdateCron"`
		AlertLogrotate    string `xml:"AlertLogrotate"`
		AlertSaveLogs     string `xml:"AlertSaveLogs"`
		MPMAlgo           string `xml:"MPMAlgo"`
		Detect            struct {
			Text           string `xml:",chardata" json:"text,omitempty"`
			Profile        string `xml:"Profile"`
			ToclientGroups string `xml:"toclient_groups"`
			ToserverGroups string `xml:"toserver_groups"`
		} `xml:"detect" json:"detect"`
		Syslog     string `xml:"syslog"`
		SyslogEve  string `xml:"syslog_eve"`
		LogPayload string `xml:"LogPayload"`
		Verbosity  string `xml:"verbosity"`
		EveLog     struct {
			Text string `xml:",chardata" json:"text,omitempty"`
			HTTP struct {
				Text           string `xml:",chardata" json:"text,omitempty"`
				Enable         string `xml:"enable"`
				Extended       string `xml:"extended"`
				DumpAllHeaders string `xml:"dumpAllHeaders"`
			} `xml:"http" json:"http"`
			TLS struct {
				Text              string `xml:",chardata" json:"text,omitempty"`
				Enable            string `xml:"enable"`
				Extended          string `xml:"extended"`
				SessionResumption string `xml:"sessionResumption"`
				Custom            string `xml:"custom"`
			} `xml:"tls" json:"tls"`
		} `xml:"eveLog" json:"evelog"`
	} `xml:"general"          json:"general"`
}

// IPsec represents the OPNsense MVC-based IPsec VPN configuration, including
// general settings, strongSwan charon daemon tuning, key pairs, and pre-shared keys.
type IPsec struct {
	XMLName xml.Name `xml:"IPsec"`
	Text    string   `xml:",chardata"     json:"text,omitempty"`
	Version string   `xml:"version,attr"  json:"version,omitempty"`
	General struct {
		Text                string `xml:",chardata" json:"text,omitempty"`
		Enabled             string `xml:"enabled"`
		PreferredOldsa      string `xml:"preferred_oldsa"`
		Disablevpnrules     string `xml:"disablevpnrules"`
		PassthroughNetworks string `xml:"passthrough_networks"`
	} `xml:"general"       json:"general"`
	Charon struct {
		Text               string `xml:",chardata" json:"text,omitempty"`
		MaxIkev1Exchanges  string `xml:"max_ikev1_exchanges"`
		Threads            string `xml:"threads"`
		IkesaTableSize     string `xml:"ikesa_table_size"`
		IkesaTableSegments string `xml:"ikesa_table_segments"`
		InitLimitHalfOpen  string `xml:"init_limit_half_open"`
		IgnoreAcquireTs    string `xml:"ignore_acquire_ts"` //nolint:staticcheck // XML field name requires underscore
		MakeBeforeBreak    string `xml:"make_before_break"`
		RetransmitTries    string `xml:"retransmit_tries"`
		RetransmitTimeout  string `xml:"retransmit_timeout"`
		RetransmitBase     string `xml:"retransmit_base"`
		RetransmitJitter   string `xml:"retransmit_jitter"`
		RetransmitLimit    string `xml:"retransmit_limit"`
		Syslog             struct {
			Text   string `xml:",chardata" json:"text,omitempty"`
			Daemon struct {
				Text     string `xml:",chardata" json:"text,omitempty"`
				IkeName  string `xml:"ike_name"`
				LogLevel string `xml:"log_level"`
				App      string `xml:"app"`
				Asn      string `xml:"asn"`
				Cfg      string `xml:"cfg"`
				Chd      string `xml:"chd"`
				Dmn      string `xml:"dmn"`
				Enc      string `xml:"enc"`
				Esp      string `xml:"esp"`
				Ike      string `xml:"ike"`
				Imc      string `xml:"imc"`
				Imv      string `xml:"imv"`
				Job      string `xml:"job"`
				Knl      string `xml:"knl"`
				Lib      string `xml:"lib"`
				Mgr      string `xml:"mgr"`
				Net      string `xml:"net"`
				Pts      string `xml:"pts"`
				TLS      string `xml:"tls"`
				Tnc      string `xml:"tnc"`
			} `xml:"daemon" json:"daemon"`
		} `xml:"syslog" json:"syslog"`
	} `xml:"charon"        json:"charon"`
	KeyPairs      string `xml:"keyPairs"`
	PreSharedKeys string `xml:"preSharedKeys"`
}

// Swanctl represents the StrongSwan swanctl configuration, including connections,
// local/remote authentication, child SAs, address pools, VTIs, and SPD entries.
type Swanctl struct {
	XMLName     xml.Name `xml:"Swanctl"`
	Text        string   `xml:",chardata"    json:"text,omitempty"`
	Version     string   `xml:"version,attr" json:"version,omitempty"`
	Connections string   `xml:"Connections"`
	Locals      string   `xml:"locals"`
	Remotes     string   `xml:"remotes"`
	Children    string   `xml:"children"`
	Pools       string   `xml:"Pools"`
	VTIs        string   `xml:"VTIs"`
	SPDs        string   `xml:"SPDs"`
}

// NewIDS returns a pointer to a new [IDS] configuration with zero-value defaults.
func NewIDS() *IDS {
	return &IDS{}
}

// IDS helper methods

// IsEnabled returns true if the IDS is enabled.
func (ids *IDS) IsEnabled() bool {
	return ids != nil && ids.General.Enabled == "1"
}

// IsIPSMode returns true if the IDS is set to operate in IPS (Intrusion Prevention)
// mode. A model older than 1.1.2 is read from <ips> alone, as the releases that
// ship it read it. From 1.1.2 on, OPNsense reads only <mode> and runs pcap without
// it, so <ips> decides only for a config that has neither <mode> nor a version.
//
// The answer rests on <IDS> alone. A model writes only its own element, but a save
// keeps the version it loaded, so the version can disagree with the release that
// wrote the elements: a failed 26.1 migration followed by a save leaves <mode> under
// 1.1.1, and a 26.1 config restored onto 25.7 and saved there leaves <ips> under
// 1.1.2. Each firewall reads the element of its own release, while this follows the
// version, so the converter warns on those shapes. What decides whether traffic
// reaches Suricata lies outside <IDS>; see [IDS.IsDivertMode].
func (ids *IDS) IsIPSMode() bool {
	if ids == nil {
		return false
	}

	if ids.PredatesModeOption() {
		return ids.General.Ips == "1"
	}

	switch ids.General.Mode {
	case "netmap", "divert":
		return true
	case "":
		return ids.Version == "" && ids.General.Ips == "1"
	default:
		return false
	}
}

// idsModeModelVersion is the IDS model version that replaced <ips> with
// <mode>, shipped with OPNsense 26.1.
const idsModeModelVersion = "1.1.2"

// IsDivertMode reports whether a model that reads <mode> selects divert. Suricata
// then captures nothing by itself: it inspects only what a firewall rule sends it
// with divert-to, and it reads neither the interfaces nor the promiscuous setting.
// IsIPSMode cannot see the rules, so it reports divert as IPS and leaves the caller
// to look for such a rule.
func (ids *IDS) IsDivertMode() bool {
	return ids != nil && !ids.PredatesModeOption() && ids.General.Mode == "divert"
}

// PredatesModeOption reports whether the IDS model is older than 1.1.2, so that a
// release shipping that model reads <ips> and ignores any <mode>. A later release
// reads <mode> whatever the version says; a config it runs keeps an older version
// only if its migration failed. An empty version or one that does not parse reports
// false, since neither shows which model wrote the config.
func (ids *IDS) PredatesModeOption() bool {
	if ids == nil {
		return false
	}

	have, ok := modelVersionNumbers(ids.Version)
	want, _ := modelVersionNumbers(idsModeModelVersion)

	return ok && slices.Compare(have, want) < 0
}

// modelVersionNumbers splits a dotted model version such as 1.1.2 into its
// numbers, so 1.1.10 sorts after 1.1.2. It reports false when a part is not a
// number.
func modelVersionNumbers(version string) ([]int, bool) {
	parts := strings.Split(version, ".")
	numbers := make([]int, 0, len(parts))
	for _, part := range parts {
		n, err := strconv.Atoi(part)
		if err != nil {
			return nil, false
		}
		numbers = append(numbers, n)
	}

	return numbers, true
}

// GetMonitoredInterfaces parses the comma-separated interfaces string and returns a slice.
func (ids *IDS) GetMonitoredInterfaces() []string {
	if ids == nil {
		return nil
	}
	return parseCommaSeparatedList(ids.General.Interfaces)
}

// GetHomeNetworks parses the comma-separated home networks string and returns a slice.
func (ids *IDS) GetHomeNetworks() []string {
	if ids == nil {
		return nil
	}
	return parseCommaSeparatedList(ids.General.Homenet)
}

// parseCommaSeparatedList splits a comma-separated string into a slice,
// trimming whitespace from each element and filtering out empty strings.
func parseCommaSeparatedList(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	result := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			result = append(result, trimmed)
		}
	}
	return result
}

// GetDetectionMode returns a human-readable description of the detection mode.
func (ids *IDS) GetDetectionMode() string {
	if ids == nil {
		return "Disabled"
	}
	if ids.IsIPSMode() {
		return "IPS (Prevention)"
	}
	return "IDS (Detection Only)"
}

// IsSyslogEnabled returns true if syslog output is enabled.
func (ids *IDS) IsSyslogEnabled() bool {
	return ids != nil && ids.General.Syslog == "1"
}

// IsSyslogEveEnabled returns true if EVE syslog output is enabled.
func (ids *IDS) IsSyslogEveEnabled() bool {
	return ids != nil && ids.General.SyslogEve == "1"
}

// IsPromiscuousMode returns true if promiscuous mode is enabled.
func (ids *IDS) IsPromiscuousMode() bool {
	return ids != nil && ids.General.Promisc == "1"
}

// Constructor functions

// NewSecurityConfig returns a new SecurityConfig instance with an empty filter rule set.
func NewSecurityConfig() SecurityConfig {
	return SecurityConfig{
		Filter: Filter{
			Rule: make([]Rule, 0),
		},
	}
}

// NewFirewall returns a pointer to a new, empty Firewall configuration.
func NewFirewall() *Firewall {
	return &Firewall{}
}

// NewIPsec returns a pointer to a new IPsec configuration instance.
func NewIPsec() *IPsec {
	return &IPsec{}
}

// NewSwanctl returns a new instance of the Swanctl configuration struct.
func NewSwanctl() *Swanctl {
	return &Swanctl{}
}
