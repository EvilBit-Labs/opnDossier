// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestOutputConfigStyled_Redirected verifies that outputConfigStyled writes
// plain text, grouped by section, when stdout is not a terminal: Lip Gloss
// drops the styling for a pipe.
func TestOutputConfigStyled_Redirected(t *testing.T) {
	const longValue = "/var/lib/opndossier/reports/a-long-directory-name/report.md"
	// A forced-color variable in the developer's shell would style a pipe.
	t.Setenv("CLICOLOR_FORCE", "")
	t.Setenv("TTY_FORCE", "")

	values := []ConfigValue{
		{Key: "format", Value: "markdown", Source: sourceDefault},
		{Key: "verbose", Value: false, Source: sourceDefault},
		{Key: "display.theme", Value: "default", Source: sourceConfigured},
		{Key: "display.wrap", Value: 80, Source: sourceConfigured},
		{Key: "export.output_file", Value: "report.md", Source: sourceConfigured},
		{Key: "export.directory", Value: longValue, Source: sourceConfigured},
	}

	output := captureStdout(t, func() {
		err := outputConfigStyled(values)
		require.NoError(t, err)
	})

	assert.NotContains(t, output, "\x1b", "a redirected stdout must get no escape codes")
	assert.NotRegexp(t, `(?m)^ +$`, output, "no line of spaces may reach a pipe")

	assert.Contains(t, output, longValue, "a value wider than its column must stay on one line")

	// Verify header
	assert.Contains(t, output, "opnDossier Effective Configuration")

	// Verify section headers appear
	assert.Contains(t, output, "[display]")
	assert.Contains(t, output, "[export]")

	// Verify values appear with source annotations
	assert.Contains(t, output, "format:")
	assert.Contains(t, output, "markdown")
	assert.Contains(t, output, sourceDefault)
	assert.Contains(t, output, "display.theme:")
	assert.Contains(t, output, sourceConfigured)
}

// TestOutputConfigStyled_EmptyValues verifies that outputConfigStyled handles
// an empty values slice without errors.
func TestOutputConfigStyled_EmptyValues(t *testing.T) {
	output := captureStdout(t, func() {
		err := outputConfigStyled([]ConfigValue{})
		require.NoError(t, err)
	})

	assert.Contains(t, output, "opnDossier Effective Configuration")
}
