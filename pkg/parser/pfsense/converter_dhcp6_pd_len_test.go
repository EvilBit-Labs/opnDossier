package pfsense_test

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/EvilBit-Labs/opnDossier/internal/cfgparser"
	common "github.com/EvilBit-Labs/opnDossier/pkg/model"
	"github.com/EvilBit-Labs/opnDossier/pkg/parser"
	_ "github.com/EvilBit-Labs/opnDossier/pkg/parser/pfsense"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestParser_DHCP6IaPdLen_EndToEnd drives a DHCPv6 WAN through parse and
// convert with every prefix delegation size the GUI writes. pfSense lists
// "none" first and preselects it when a DHCPv6 interface has no value. A strict
// int rejected it and failed the parse of the whole config. The rule after
// <interfaces> shows the rest of the config is still read. validate=true runs
// ParseAndValidate, whose decode it shares with Parse and is where "none"
// failed; the semantic validator itself is installed by cmd, not here.
func TestParser_DHCP6IaPdLen_EndToEnd(t *testing.T) {
	t.Parallel()

	const configTemplate = `<?xml version="1.0"?>
<pfsense>
	<system>
		<hostname>fw</hostname>
		<domain>example.com</domain>
	</system>
	<interfaces>
		<lan>
			<enable></enable>
			<if>igb1</if>
			<ipaddr>192.168.1.1</ipaddr>
			<subnet>24</subnet>
			<ipaddrv6>track6</ipaddrv6>
			<track6-interface>wan</track6-interface>
			<track6-prefix-id>0</track6-prefix-id>
		</lan>
		<wan>
			<enable></enable>
			<if>igb0</if>
			<ipaddr>dhcp</ipaddr>
			<ipaddrv6>dhcp6</ipaddrv6>
			%s
		</wan>
	</interfaces>
	<filter>
		<rule>
			<type>pass</type>
			<interface>lan</interface>
			<ipprotocol>inet</ipprotocol>
			<descr>LAN to any</descr>
			<source><network>lan</network></source>
			<destination><any></any></destination>
		</rule>
	</filter>
</pfsense>`

	type pdLenCase struct {
		name    string
		element string
	}

	tests := []pdLenCase{
		{name: "none", element: "<dhcp6-ia-pd-len>none</dhcp6-ia-pd-len>"},
		{name: "empty element", element: "<dhcp6-ia-pd-len></dhcp6-ia-pd-len>"},
		{name: "absent element", element: ""},
	}
	// Every bit count the GUI offers, 0 to 16 (labeled 64 to 48).
	for bits := range 17 {
		value := strconv.Itoa(bits)
		tests = append(tests, pdLenCase{
			name:    value + " bits",
			element: "<dhcp6-ia-pd-len>" + value + "</dhcp6-ia-pd-len>",
		})
	}

	factory := parser.NewFactory(cfgparser.NewXMLParser())

	for _, tc := range tests {
		for _, validate := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s validate=%t", tc.name, validate), func(t *testing.T) {
				t.Parallel()

				device, _, err := factory.CreateDevice(
					context.Background(),
					strings.NewReader(fmt.Sprintf(configTemplate, tc.element)),
					common.DeviceTypeUnknown,
					validate,
				)
				require.NoError(t, err)
				require.NotNil(t, device)

				ifaces := make(map[string]common.Interface, len(device.Interfaces))
				for _, iface := range device.Interfaces {
					ifaces[iface.Name] = iface
				}
				require.Contains(t, ifaces, "wan")
				require.Contains(t, ifaces, "lan")
				assert.Equal(t, "igb0", ifaces["wan"].PhysicalIf)
				assert.Equal(t, "dhcp6", ifaces["wan"].IPv6Address)
				assert.Equal(t, "igb1", ifaces["lan"].PhysicalIf)
				assert.Equal(t, "track6", ifaces["lan"].IPv6Address)

				require.Len(t, device.FirewallRules, 1)
				assert.Equal(t, "LAN to any", device.FirewallRules[0].Description)
			})
		}
	}
}
