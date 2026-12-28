// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

// Package pfsense defines the XML schema types for pfSense configuration files.
//
// This package heavily reuses types from [github.com/EvilBit-Labs/opnDossier/pkg/schema/opnsense]
// and only forks types where the pfSense XML structure differs from OPNsense. The most
// common reason for forking is pfSense's use of presence-based <enable/> elements
// (represented as [opnsense.BoolFlag]) where OPNsense uses plain strings.
//
// Forked types that contain BoolFlag fields require a custom MarshalXML method and a
// private type alias (e.g., interfaceAlias) to ensure correct XML serialization. See the
// BoolFlag addressability pattern documented in GOTCHAS.md section 15.
package pfsense

import (
	"encoding/xml"

	opnsense "github.com/EvilBit-Labs/opnDossier/pkg/schema/opnsense"
)

// Document is the root schema type for a pfSense configuration file (config.xml).
// It maps to the top-level <pfsense> XML element. Fields that are structurally identical
// to OPNsense reuse opnsense types directly (e.g., Snmpd, Gateways, VLANs); fields that
// differ use pfSense-specific types defined in this package.
//
// Use [NewDocument] to create a Document with all slice and map fields pre-initialized.
type Document struct {
	XMLName      xml.Name                        `xml:"pfsense"                 json:"-"                    yaml:"-"`
	Version      string                          `xml:"version,omitempty"       json:"version,omitempty"    yaml:"version,omitempty"`
	LastChange   string                          `xml:"lastchange,omitempty"    json:"lastChange,omitempty" yaml:"lastChange,omitempty"`
	System       System                          `xml:"system,omitempty"        json:"system"               yaml:"system,omitempty"`
	Interfaces   Interfaces                      `xml:"interfaces,omitempty"    json:"interfaces"           yaml:"interfaces,omitempty"`
	Dhcpd        Dhcpd                           `xml:"dhcpd,omitempty"         json:"dhcpd"                yaml:"dhcpd,omitempty"`
	DHCPv6Server DHCPv6                          `xml:"dhcpdv6,omitempty"       json:"dhcpdv6"              yaml:"dhcpdv6,omitempty"`
	Snmpd        opnsense.Snmpd                  `xml:"snmpd,omitempty"         json:"snmpd"                yaml:"snmpd,omitempty"`
	Diag         Diag                            `xml:"diag,omitempty"          json:"diag"                 yaml:"diag,omitempty"`
	Syslog       SyslogConfig                    `xml:"syslog,omitempty"        json:"syslog"               yaml:"syslog,omitempty"`
	Nat          Nat                             `xml:"nat,omitempty"           json:"nat"                  yaml:"nat,omitempty"`
	Filter       Filter                          `xml:"filter,omitempty"        json:"filter"               yaml:"filter,omitempty"`
	Cron         Cron                            `xml:"cron,omitempty"          json:"cron"                 yaml:"cron,omitempty"`
	Rrd          opnsense.Rrd                    `xml:"rrd,omitempty"           json:"rrd"                  yaml:"rrd,omitempty"`
	LoadBalancer opnsense.LoadBalancer           `xml:"load_balancer,omitempty" json:"loadBalancer"         yaml:"loadBalancer,omitempty"`
	Widgets      Widgets                         `xml:"widgets,omitempty"       json:"widgets"              yaml:"widgets,omitempty"`
	OpenVPN      opnsense.OpenVPN                `xml:"openvpn,omitempty"       json:"openvpn"              yaml:"openvpn,omitempty"`
	IPsec        IPsec                           `xml:"ipsec,omitempty"         json:"ipsec"                yaml:"ipsec,omitempty"`
	Unbound      UnboundConfig                   `xml:"unbound,omitempty"       json:"unbound"              yaml:"unbound,omitempty"`
	Revision     opnsense.Revision               `xml:"revision,omitempty"      json:"revision"             yaml:"revision,omitempty"`
	StaticRoutes opnsense.StaticRoutes           `xml:"staticroutes,omitempty"  json:"staticroutes"         yaml:"staticroutes,omitempty"`
	PPPs         opnsense.PPPInterfaces          `xml:"ppps,omitempty"          json:"ppps"                 yaml:"ppps,omitempty"`
	Gateways     opnsense.Gateways               `xml:"gateways,omitempty"      json:"gateways"             yaml:"gateways,omitempty"`
	CAs          []opnsense.CertificateAuthority `xml:"ca,omitempty"            json:"ca,omitempty"         yaml:"ca,omitempty"`
	Certs        []opnsense.Cert                 `xml:"cert,omitempty"          json:"cert,omitempty"       yaml:"cert,omitempty"`
	VLANs        opnsense.VLANs                  `xml:"vlans,omitempty"         json:"vlans"                yaml:"vlans,omitempty"`
	Aliases      AliasList                       `xml:"aliases,omitempty"       json:"aliases"              yaml:"aliases,omitempty"`
}

// NewDocument returns a new Document with all slice and map fields initialized for safe use.
func NewDocument() *Document {
	return &Document{
		System: NewSystem(),
		Interfaces: Interfaces{
			Items: make(map[string]Interface),
		},
		Dhcpd: Dhcpd{
			Items: make(map[string]DhcpdInterface),
		},
		DHCPv6Server: DHCPv6{
			Items: make(map[string]DHCPv6Interface),
		},
		Filter: Filter{
			Rule: make([]FilterRule, 0),
		},
		Nat: Nat{
			Outbound: opnsense.Outbound{
				Rule: make([]opnsense.NATRule, 0),
			},
			Inbound: make([]InboundRule, 0),
		},
		IPsec: NewIPsec(),
		LoadBalancer: opnsense.LoadBalancer{
			MonitorType: make([]opnsense.MonitorType, 0),
		},
		Cron: Cron{
			Items: make([]CronItem, 0),
		},
	}
}

// Hostname returns the configured hostname from the system configuration.
func (p *Document) Hostname() string {
	return p.System.Hostname
}

// InterfaceByName returns a network interface by its interface name (e.g., "em0", "igb0").
// Returns a copy of the interface and true if found, or zero-value and false if not.
func (p *Document) InterfaceByName(name string) (Interface, bool) {
	for _, iface := range p.Interfaces.Items {
		if iface.If == name {
			return iface, true
		}
	}

	return Interface{}, false
}

// FilterRules returns a slice of all firewall filter rules configured in the system.
func (p *Document) FilterRules() []FilterRule {
	return p.Filter.Rule
}
