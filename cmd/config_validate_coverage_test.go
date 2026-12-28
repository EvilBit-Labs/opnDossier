// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestShowLineContext_Redirected verifies that showLineContext outputs context
// lines around an error line, and no styling when stderr is not a terminal.
func TestShowLineContext_Redirected(t *testing.T) {
	// A forced-color variable in the developer's shell would style a pipe.
	t.Setenv("CLICOLOR_FORCE", "")
	t.Setenv("TTY_FORCE", "")

	content := []byte("line 1\nline 2\nline 3\nline 4 with error\nline 5\nline 6\nline 7")

	output := captureStderr(t, func() {
		showLineContext(content, 4)
	})

	assert.NotContains(t, output, "\x1b", "a redirected stderr must get no escape codes")
	assert.Contains(t, output, ">>>    4 | line 4 with error")

	// Verify context lines are shown (2 lines before and after)
	assert.Contains(t, output, "line 2")
	assert.Contains(t, output, "line 3")
	assert.Contains(t, output, "line 4 with error")
	assert.Contains(t, output, "line 5")
	assert.Contains(t, output, "line 6")

	// Verify error marker is present on the error line
	assert.Contains(t, output, ">>>")
}

// TestShowLineContext_AtStart verifies context display when the error line is
// near the beginning of the file.
func TestShowLineContext_AtStart(t *testing.T) {
	content := []byte("error line\nline 2\nline 3")

	output := captureStderr(t, func() {
		showLineContext(content, 1)
	})

	assert.Contains(t, output, ">>>")
	assert.Contains(t, output, "error line")
	assert.Contains(t, output, "line 2")
	assert.Contains(t, output, "line 3")
}

// TestReportUnknownKeys verifies that reportUnknownKeys writes unknown
// key warnings to stderr with appropriate content.
func TestReportUnknownKeys(t *testing.T) {
	t.Run("plain output without styles", func(t *testing.T) {
		t.Setenv("TERM", "dumb")
		t.Setenv("NO_COLOR", "1")

		keys := []string{"unknown_key1", "display.bad_key"}

		output := captureStderr(t, func() {
			reportUnknownKeys("/path/to/config.yaml", keys)
		})

		assert.Contains(t, output, "Unknown configuration keys")
		assert.Contains(t, output, "/path/to/config.yaml")
		assert.Contains(t, output, "unknown_key1")
		assert.Contains(t, output, "display.bad_key")
	})
}
