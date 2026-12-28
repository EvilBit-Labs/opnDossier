// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package display

import (
	"context"
	"strings"
	"testing"

	"charm.land/glamour/v2"
	"github.com/EvilBit-Labs/opnDossier/internal/constants"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsTerminal(t *testing.T) {
	t.Parallel()

	// The isTerminal function checks if stdout is a terminal
	// In test environments, this will typically return false
	result := isTerminal()
	// We can't predict the exact result in test environments,
	// but we can ensure the function doesn't panic
	_ = result // Verify function completes without panic
}

func TestIsTerminalColorCapable(t *testing.T) {
	// Can't use t.Parallel() because we're setting environment variables

	tests := []struct {
		name      string
		colorTerm string
		term      string
		// Note: In test environment, isTerminal() returns false,
		// so IsTerminalColorCapable will always return false
		// We test the logic path through the function
	}{
		{"truecolor support", "truecolor", "xterm"},
		{"24bit support", "24bit", "xterm"},
		{"256color support", "", "xterm-256color"},
		{"basic color support", "", "xterm-color"},
		{"modern terminal", "", "alacritty"},
		{"no color support", "", "dumb"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("COLORTERM", tt.colorTerm)
			t.Setenv("TERM", tt.term)

			// The function should not panic and should return a boolean
			result := IsTerminalColorCapable()
			assert.IsType(t, true, result)
		})
	}
}

func TestNewTerminalDisplayWithOptionsWrapWidth(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name            string
		inputWrapWidth  int
		expectedDefault bool
	}{
		{"negative width uses default", -1, true},
		{"negative width -5", -10, true},
		{"zero width preserved", 0, false},
		{"positive width preserved", 100, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			opts := Options{
				Theme:        LightTheme(),
				WrapWidth:    tt.inputWrapWidth,
				EnableTables: true,
				EnableColors: true,
			}

			td := NewTerminalDisplayWithOptions(opts)
			require.NotNil(t, td)

			if tt.expectedDefault {
				// Should use terminal width (defaulting to DefaultWordWrapWidth)
				assert.NotEqual(t, tt.inputWrapWidth, td.options.WrapWidth)
			} else {
				// Should preserve the input width
				assert.Equal(t, tt.inputWrapWidth, td.options.WrapWidth)
			}
		})
	}
}

func TestWrapMarkdownContentEdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		content  string
		width    int
		expected string
	}{
		{
			"zero width returns unchanged",
			"This is a test",
			0,
			"This is a test",
		},
		{
			"negative width returns unchanged",
			"This is a test",
			-1,
			"This is a test",
		},
		{
			"content shorter than width",
			"Short",
			100,
			"Short",
		},
		{
			"empty content",
			"",
			50,
			"",
		},
		{
			"code block with backticks",
			"```go\nfunc main() {\n    fmt.Println(\"Hello\")\n}\n```",
			10,
			"```go\nfunc main() {\n    fmt.Println(\"Hello\")\n}\n```",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := wrapMarkdownContent(tt.content, tt.width)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestWrapMarkdownLine(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		line     string
		width    int
		expected []string
	}{
		{
			"zero width returns original",
			"This is a test line",
			0,
			[]string{"This is a test line"},
		},
		{
			"line shorter than width",
			"Short",
			100,
			[]string{"Short"},
		},
		{
			"line with leading spaces",
			"    Indented text that is longer than the width",
			20,
			[]string{"    Indented text th\\", "    at is longer tha\\", "    n the width"},
		},
		{
			"empty line",
			"",
			50,
			[]string{""},
		},
		{
			"line with only spaces",
			"   ",
			10,
			[]string{"   "},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := wrapMarkdownLine(tt.line, tt.width)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestWrapRenderedOutput(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		output   string
		width    int
		expected string
	}{
		{
			"zero width returns unchanged",
			"Some output",
			0,
			"Some output",
		},
		{
			"simple output within width",
			"Short output",
			100,
			"Short output",
		},
		{
			"multiline output",
			"Line 1\nLine 2\nLine 3",
			50,
			"Line 1\nLine 2\nLine 3",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result := wrapRenderedOutput(tt.output, tt.width)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestWrapRenderedLineWithANSI(t *testing.T) {
	t.Parallel()

	// Test with ANSI escape sequences
	line := "\x1b[1mBold text\x1b[0m normal text"
	width := 10
	result := wrapRenderedLine(line, width)

	// Should handle ANSI codes properly
	assert.NotEmpty(t, result)
	joined := strings.Join(result, "")
	assert.Contains(t, joined, "\x1b[1m", "Bold ANSI sequence should be preserved")
}

func TestGetTerminalWidthWithInvalidColumns(t *testing.T) {
	// Can't use t.Parallel() because we're setting environment variables

	// Test with various COLUMNS values
	testCases := []struct {
		name     string
		value    string
		expected int
	}{
		{"invalid string", "not-a-number", DefaultWordWrapWidth},
		{"invalid mixed", "abc123", DefaultWordWrapWidth},
		{"negative number", "-100", -100}, // strconv.Atoi parses this successfully
		{"zero", "0", 0},                  // strconv.Atoi parses this successfully
		{"valid number", "100", 100},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("COLUMNS", tc.value)
			width := getTerminalWidth()
			assert.Equal(t, tc.expected, width)
		})
	}
}

func TestConvertMarkdownOptionsAllThemes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		mdTheme        string
		expectedResult string
	}{
		{"light theme", "light", "light"},
		{"dark theme", "dark", "dark"},
		{"auto theme", "auto", ""},       // Will be auto-detected
		{"none theme", "none", ""},       // Will use detected theme
		{"unknown theme", "unknown", ""}, // Will use detected theme
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			theme := DetectTheme(tt.mdTheme)
			assert.NotEmpty(t, theme.Name)
			if tt.expectedResult != "" {
				assert.Equal(t, tt.expectedResult, theme.Name)
			}
		})
	}
}

func TestPerInstanceRendererBehavior(t *testing.T) {
	t.Parallel()

	opts := Options{
		Theme:        LightTheme(),
		WrapWidth:    80,
		EnableTables: true,
		EnableColors: true,
	}

	// Two instances with identical options should have independent renderers
	td1 := NewTerminalDisplayWithOptions(opts)
	td2 := NewTerminalDisplayWithOptions(opts)

	require.NotNil(t, td1.renderer)
	require.NotNil(t, td2.renderer)

	// Renderers should be independent instances (different pointers)
	assert.NotSame(t, td1.renderer, td2.renderer)
}

func TestAutoDetectThemeHeuristics(t *testing.T) {
	// Can't use t.Parallel() because we're setting environment variables

	tests := []struct {
		name        string
		colorTerm   string
		term        string
		termProgram string
		expectDark  bool
	}{
		{"dark in term", "", "xterm-dark", "", true},
		{"dark in term program", "", "xterm", "dark-terminal", true},
		{"256color modern terminal", "", "xterm-256color", "", true},
		{"truecolor support", "truecolor", "", "", true},
		{"basic terminal", "", "xterm", "", false},
		{"no indicators", "", "", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("COLORTERM", tt.colorTerm)
			t.Setenv("TERM", tt.term)
			t.Setenv("TERM_PROGRAM", tt.termProgram)

			theme := autoDetectTheme()
			if tt.expectDark {
				assert.Equal(t, constants.ThemeDark, theme.Name)
			} else {
				assert.Equal(t, constants.ThemeLight, theme.Name)
			}
		})
	}
}

func TestDisplayErrorHandling(t *testing.T) {
	t.Parallel()

	// Test display with colors enabled but failing renderer
	opts := Options{
		Theme:        LightTheme(),
		WrapWidth:    80,
		EnableTables: true,
		EnableColors: true,
	}

	td := NewTerminalDisplayWithOptions(opts)

	// Test with context cancellation during display
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Cancel immediately

	err := td.Display(ctx, "# Test Content")
	require.ErrorIs(t, err, context.Canceled)
}

func TestGetThemeByNameEdgeCases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"uppercase light", "LIGHT", constants.ThemeLight},
		{"mixed case dark", "Dark", constants.ThemeDark},
		{"uppercase custom", "CUSTOM", "custom"},
		{"empty string", "", ""}, // Will auto-detect
		{"whitespace", "  ", ""}, // Will auto-detect
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			theme := getThemeByName(tt.input)
			if tt.expected == "" {
				// Should auto-detect, so will be either light or dark
				assert.True(t, theme.Name == constants.ThemeLight || theme.Name == constants.ThemeDark)
			} else {
				assert.Equal(t, tt.expected, theme.Name)
			}
		})
	}
}

// TestWrapRenderedLine_OSCHyperlink guards the Glamour v2 port: it writes OSC 8
// hyperlinks, which have no visible width and must never be split.
func TestWrapRenderedLine_OSCHyperlink(t *testing.T) {
	t.Parallel()

	const (
		openBEL  = "\x1b]8;id=1;https://intranet.example.com/wiki\a"
		closeBEL = "\x1b]8;;\a"
		openST   = "\x1b]8;;https://intranet.example.com/wiki\x1b\\"
		closeST  = "\x1b]8;;\x1b\\"
	)

	tests := []struct {
		name string
		line string
	}{
		{name: "BEL terminated", line: "ab " + openBEL + "link" + closeBEL + " cd"},
		{name: "ST terminated", line: "ab " + openST + "link" + closeST + " cd"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			// Ten visible characters: the line fits and stays whole.
			assert.Equal(t, []string{tt.line}, wrapRenderedLine(tt.line, 11))

			// Narrower: it wraps on visible characters, sequences intact.
			segments := wrapRenderedLine(tt.line, 5)
			assert.Len(t, segments, 2)
			assert.Equal(t, tt.line, strings.Join(segments, ""))

			// The line ends with the closing sequence, right after the visible
			// text reaches the width. On a line of its own the sequence would
			// print as a blank line.
			closed := strings.TrimSuffix(tt.line, " cd")
			assert.Equal(t, []string{closed}, wrapRenderedLine(closed, 7))
		})
	}
}

// TestStandardStyle_BuildsARenderer guards the Glamour v2 port, which dropped
// the "auto" style the custom theme asks for.
func TestStandardStyle_BuildsARenderer(t *testing.T) {
	t.Parallel()

	for _, style := range []string{Auto, Notty, "ascii", "dark", "light"} {
		_, err := glamour.NewTermRenderer(glamour.WithStandardStyle(standardStyle(style)))
		assert.NoError(t, err, "style %q", style)
	}
}
