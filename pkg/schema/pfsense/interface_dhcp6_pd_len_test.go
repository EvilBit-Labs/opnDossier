package pfsense

import (
	"encoding/xml"
	"fmt"
	"strconv"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dhcp6PdLenInterfacesXML holds the prefix delegation size on the second of
// three interfaces, so a decode that stopped at it would also lose the
// interface after it.
const dhcp6PdLenInterfacesXML = `<interfaces>
	<lan>
		<enable></enable>
		<if>igb1</if>
		<ipaddrv6>track6</ipaddrv6>
		<track6-interface>wan</track6-interface>
		<track6-prefix-id>0</track6-prefix-id>
	</lan>
	<wan>
		<enable></enable>
		<if>igb0</if>
		<ipaddrv6>dhcp6</ipaddrv6>
		%s
	</wan>
	<opt1>
		<if>igb2</if>
		<descr>DMZ</descr>
	</opt1>
</interfaces>`

// TestInterfaces_DHCP6IaPdLen_DecodesEveryGUIValue pins that every prefix
// delegation size the GUI writes decodes and survives a marshal. The GUI offers
// "none", which requests no prefix delegation, or a bit count from 0 to 16, and
// preselects "none" when a DHCPv6 interface has no value. A strict int rejected
// "none" and failed the decode of every interface.
func TestInterfaces_DHCP6IaPdLen_DecodesEveryGUIValue(t *testing.T) {
	t.Parallel()

	type pdLenCase struct {
		name    string
		element string
		want    string
	}

	tests := []pdLenCase{
		{name: "none", element: "<dhcp6-ia-pd-len>none</dhcp6-ia-pd-len>", want: "none"},
		{name: "empty element", element: "<dhcp6-ia-pd-len></dhcp6-ia-pd-len>", want: ""},
		{name: "absent element", element: "", want: ""},
	}
	// Every bit count the GUI offers, 0 to 16 (labeled 64 to 48).
	for bits := range 17 {
		want := strconv.Itoa(bits)
		tests = append(tests, pdLenCase{
			name:    want + " bits",
			element: "<dhcp6-ia-pd-len>" + want + "</dhcp6-ia-pd-len>",
			want:    want,
		})
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var got Interfaces
			require.NoError(t, xml.Unmarshal([]byte(fmt.Sprintf(dhcp6PdLenInterfacesXML, tc.element)), &got))
			require.Len(t, got.Items, 3)

			wan := got.Items["wan"]
			assert.Equal(t, tc.want, wan.DHCP6IaPdLen)
			assert.Equal(t, "dhcp6", wan.IPAddrv6)
			assert.Equal(t, "igb0", wan.If)
			assert.Equal(t, "wan", got.Items["lan"].Track6Interface)
			assert.Equal(t, "DMZ", got.Items["opt1"].Descr)

			data, err := xml.Marshal(&got)
			require.NoError(t, err)
			if tc.want != "" {
				// An int with omitempty dropped <dhcp6-ia-pd-len>0</dhcp6-ia-pd-len>.
				assert.Contains(t, string(data), "<dhcp6-ia-pd-len>"+tc.want+"</dhcp6-ia-pd-len>")
			}

			var back Interfaces
			require.NoError(t, xml.Unmarshal(data, &back))
			assert.Equal(t, tc.want, back.Items["wan"].DHCP6IaPdLen)
		})
	}
}
