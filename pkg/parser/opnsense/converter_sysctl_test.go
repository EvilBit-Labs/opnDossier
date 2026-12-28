// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package opnsense_test

import (
	"testing"

	common "github.com/EvilBit-Labs/opnDossier/pkg/model"
	"github.com/EvilBit-Labs/opnDossier/pkg/parser/opnsense"
	schema "github.com/EvilBit-Labs/opnDossier/pkg/schema/opnsense"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestConverter_Sysctl_WarnsOnNameTheChecksDoNotRead covers a tunable name
// with whitespace at either end or a trailing dot. The row is kept as written,
// no check reads it as the tunable it resembles, and whether the firewall
// applies it depends on the release, so each such row draws a warning.
func TestConverter_Sysctl_WarnsOnNameTheChecksDoNotRead(t *testing.T) {
	t.Parallel()

	const sr = "net.inet.ip.sourceroute"

	tests := []struct {
		name string
		warn bool
	}{
		{sr, false},
		{sr + " ", true},
		{sr + ".", true},
		{sr + "..", true},
		{" " + sr, true},
		{"\n      " + sr + "\n    ", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			doc := schema.NewOpnSenseDocument()
			doc.Sysctl = schema.SysctlItems{{Tunable: tt.name, Value: "1"}}

			device, warnings, err := opnsense.ConvertDocument(doc)
			require.NoError(t, err)
			require.Len(t, device.Sysctl, 1)
			assert.Equal(t, tt.name, device.Sysctl[0].Tunable, "the name is kept as written")

			var got []common.ConversionWarning
			for _, w := range warnings {
				if w.Field == "sysctl.tunable" {
					got = append(got, w)
				}
			}

			if !tt.warn {
				assert.Empty(t, got)
				return
			}

			require.Len(t, got, 1)
			assert.Equal(t, tt.name, got[0].Value)
			assert.Equal(t, common.SeverityMedium, got[0].Severity)
		})
	}
}
