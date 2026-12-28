// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package pfsense_test

import (
	"bytes"
	"context"
	"os"
	"testing"

	common "github.com/EvilBit-Labs/opnDossier/pkg/model"
	"github.com/EvilBit-Labs/opnDossier/pkg/parser/pfsense"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestConverter_SSHEnabled_VendorShapes drives each way a pfSense config can
// carry the SSH switch through parse and convert. The page writes
// <ssh><enable>enabled</enable> and deletes it when unticked, and sshd starts
// when config_path_enabled('system/ssh') holds, which is isset() on <enable>,
// so any body counts. Configs older than version 18.9 keep the switch in
// <system><enablesshd>, which pfSense moves to <ssh><enable> on upgrade, so on
// a later config the element draws a Low warning. <enabled> is the OPNsense
// spelling; pfSense does not read it, so on its own it leaves SSH off, with a
// Medium warning.
func TestConverter_SSHEnabled_VendorShapes(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile("../../../testdata/pfsense/config-pfSense.xml")
	require.NoError(t, err)

	anchor := []byte("<nextgid>2000</nextgid>")
	require.Equal(t, 1, bytes.Count(raw, anchor), "fixture no longer carries the anchor")
	require.Equal(t, 0, bytes.Count(raw, []byte("<ssh")), "fixture now carries an SSH element of its own")
	require.Equal(t, 0, bytes.Count(raw, []byte("<enablesshd")), "fixture now carries the legacy SSH switch")

	version := []byte("<version>19.1</version>")
	require.Equal(t, 1, bytes.Count(raw, version), "fixture no longer carries config version 19.1")

	tests := []struct {
		name     string
		element  string
		want     bool
		wantPort string
		// version replaces the fixture's config version, 19.1, when set.
		version string
		// warning is the severity of the SSH switch warning, empty for none.
		warning common.Severity
	}{
		{name: "no SSH element", element: "", want: false},
		{
			name: "page value", element: "<ssh><enable>enabled</enable><port>2222</port></ssh>",
			want: true, wantPort: "2222",
		},
		{name: "empty element", element: "<ssh><enable/></ssh>", want: true},
		{name: "false-looking body", element: "<ssh><enable>0</enable></ssh>", want: true},
		{
			name: "unticked, port kept", element: "<ssh><port>2222</port><group>admins</group></ssh>",
			want: false, wantPort: "2222",
		},
		{
			name: "OPNsense empty element alone", element: "<ssh><enabled/><group>admins</group></ssh>",
			want: false, warning: common.SeverityMedium,
		},
		{
			name: "OPNsense page value alone", element: "<ssh><enabled>enabled</enabled></ssh>",
			want: false, warning: common.SeverityMedium,
		},
		{name: "OPNsense spelling beside the switch", element: "<ssh><enable/><enabled/></ssh>", want: true},
		{name: "legacy empty element", element: "<enablesshd/>", want: true, warning: common.SeverityLow},
		{
			name:    "legacy with a body",
			element: "<enablesshd>enabled</enablesshd>",
			want:    true,
			warning: common.SeverityLow,
		},
		{
			name: "legacy beside a port", element: "<enablesshd/><ssh><port>2222</port></ssh>",
			want: true, wantPort: "2222", warning: common.SeverityLow,
		},
		{name: "legacy before the upgrade", element: "<enablesshd/>", version: "18.8", want: true},
		{
			name:    "legacy at the upgrade",
			element: "<enablesshd/>",
			version: "18.9",
			want:    true,
			warning: common.SeverityLow,
		},
		{name: "legacy beside the switch", element: "<enablesshd/><ssh><enable/></ssh>", want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			config := bytes.Replace(raw, anchor, append(append([]byte{}, anchor...), tt.element...), 1)

			if tt.version != "" {
				config = bytes.Replace(config, version, []byte("<version>"+tt.version+"</version>"), 1)
			}

			device, warnings, err := pfsense.NewParser(nil).Parse(context.Background(), bytes.NewReader(config))
			require.NoError(t, err)
			assert.Equal(t, tt.want, device.System.SSH.Enabled)
			assert.Equal(t, tt.wantPort, device.System.SSH.Port)

			var got []common.Severity
			for _, w := range warnings {
				if w.Field == "System.SSH.Enabled" {
					got = append(got, w.Severity)
				}
			}
			if tt.warning == "" {
				assert.Empty(t, got)
			} else {
				assert.Equal(t, []common.Severity{tt.warning}, got)
			}
		})
	}
}
