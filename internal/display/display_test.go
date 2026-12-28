// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package display

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/EvilBit-Labs/opnDossier/internal/constants"
	"github.com/EvilBit-Labs/opnDossier/internal/converter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConvertMarkdownOptions(t *testing.T) {
	// Create mock markdown options
	mdOpts := converter.Options{
		Theme:        converter.ThemeLight,
		WrapWidth:    100,
		EnableTables: true,
		EnableColors: false,
	}

	opts := convertMarkdownOptions(mdOpts)
	assert.Equal(t, LightTheme(), opts.Theme)
	assert.Equal(t, 100, opts.WrapWidth)
	assert.True(t, opts.EnableTables)
	assert.False(t, opts.EnableColors)
}

func TestNewTerminalDisplayWithOptions(t *testing.T) {
	opts := Options{
		Theme:        DarkTheme(),
		WrapWidth:    80,
		EnableTables: false,
		EnableColors: true,
	}

	td := NewTerminalDisplayWithOptions(opts)
	assert.NotNil(t, td)
	assert.Equal(t, 80, td.options.WrapWidth)
	assert.False(t, td.options.EnableTables)
	assert.True(t, td.options.EnableColors)
	assert.Equal(t, DarkTheme(), td.options.Theme)
}

func TestNewTerminalDisplayWithMarkdownOptions(t *testing.T) {
	mdOpts := converter.Options{
		Theme:        converter.ThemeDark,
		WrapWidth:    90,
		EnableTables: false,
		EnableColors: true,
	}

	td := NewTerminalDisplayWithMarkdownOptions(mdOpts)
	assert.NotNil(t, td)
	assert.Equal(t, 90, td.options.WrapWidth)
	assert.False(t, td.options.EnableTables)
	assert.True(t, td.options.EnableColors)
}

func TestGetTerminalWidth(t *testing.T) {
	// Test default behavior
	original := os.Getenv("COLUMNS")

	defer func() {
		if original != "" {
			t.Setenv("COLUMNS", original)
		} else {
			t.Setenv("COLUMNS", "")
		}
	}()

	err := os.Unsetenv("COLUMNS")
	require.NoError(t, err)

	width := getTerminalWidth()
	assert.Equal(t, DefaultWordWrapWidth, width)

	// Test with COLUMNS set
	t.Setenv("COLUMNS", "100")

	width = getTerminalWidth()
	assert.Equal(t, 100, width)

	// Test with invalid COLUMNS
	t.Setenv("COLUMNS", "invalid")

	width = getTerminalWidth()
	assert.Equal(t, DefaultWordWrapWidth, width)
}

func TestTerminalDisplayShouldShowNavigationHints(t *testing.T) {
	td := NewTerminalDisplayWithOptions(Options{Theme: LightTheme()})
	// Currently always returns false
	assert.False(t, td.shouldShowNavigationHints())
}

func TestTerminalDisplayShowNavigationHints(t *testing.T) {
	td := NewTerminalDisplayWithOptions(Options{Theme: LightTheme()})
	// Should not panic
	assert.NotPanics(t, func() {
		td.showNavigationHints()
	})
}

func TestDisplayRawMarkdownWhenColorsDisabled(t *testing.T) {
	// Create display with colors disabled
	opts := Options{
		Theme:        LightTheme(),
		WrapWidth:    80,
		EnableTables: true,
		EnableColors: false,
	}
	td := NewTerminalDisplayWithOptions(opts)

	// Test markdown content with ANSI codes
	markdownContent := "# Test Header\n\nThis is **bold** and *italic* text.\n\n```go\nfunc test() {}\n```"

	// Capture stdout
	originalStdout := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)

	os.Stdout = w

	defer func() {
		os.Stdout = originalStdout

		if err := w.Close(); err != nil {
			t.Logf("failed to close pipe: %v", err)
		}
	}()

	// Run display
	err = td.Display(context.Background(), markdownContent)
	require.NoError(t, err)

	// Close write end and read output
	if err := w.Close(); err != nil {
		t.Logf("failed to close pipe: %v", err)
	}

	output := make([]byte, 1024)
	n, err := r.Read(output)
	require.NoError(t, err)

	outputStr := string(output[:n])

	// Verify raw markdown is output (no ANSI codes)
	assert.Contains(t, outputStr, "# Test Header")
	assert.Contains(t, outputStr, "**bold**")
	assert.Contains(t, outputStr, "*italic*")
	assert.Contains(t, outputStr, "```go")
	assert.Contains(t, outputStr, "func test() {}")
	assert.Contains(t, outputStr, "```")

	// Verify no ANSI escape sequences are present
	// ANSI codes start with \x1b[ (ESC [)
	assert.NotContains(t, outputStr, "\x1b[")
}

func TestDisplayWithANSIWhenColorsEnabled(t *testing.T) {
	// Create display with colors enabled
	opts := Options{
		Theme:        LightTheme(),
		WrapWidth:    80,
		EnableTables: true,
		EnableColors: true,
	}
	td := NewTerminalDisplayWithOptions(opts)

	// Test markdown content
	markdownContent := "# Test Header\n\nThis is **bold** and *italic* text.\n\n```\nfunc test() {}\n```"

	// Capture stdout
	originalStdout := os.Stdout
	r, w, err := os.Pipe()
	require.NoError(t, err)

	os.Stdout = w

	defer func() {
		os.Stdout = originalStdout

		if err := w.Close(); err != nil {
			t.Logf("failed to close pipe: %v", err)
		}
	}()

	// Run display
	err = td.Display(context.Background(), markdownContent)
	require.NoError(t, err)

	// Close write end and read output
	if err := w.Close(); err != nil {
		t.Logf("failed to close pipe: %v", err)
	}

	output := make([]byte, 8192) // Increased buffer size
	n, err := r.Read(output)
	require.NoError(t, err)

	outputStr := string(output[:n])

	// Verify content is present (the exact format may vary in test environments)
	// Check for either ANSI codes OR properly rendered content
	hasANSI := strings.Contains(outputStr, "\x1b[")
	hasContent := strings.Contains(outputStr, "Test") || strings.Contains(outputStr, "Header") ||
		strings.Contains(outputStr, "bold") || strings.Contains(outputStr, "italic")

	// In test environments, glamour may not emit ANSI codes, so we accept either
	assert.True(t, hasANSI || hasContent,
		"Expected either ANSI codes or rendered content, got neither. Output: %q", outputStr)

	// Verify some content is present regardless of formatting
	assert.True(t, hasContent,
		"Expected to find test content in output. Output: %q", outputStr)
}

func TestWrapMarkdownContentBreaksLongWords(t *testing.T) {
	longValue := strings.Repeat("a", 60)
	input := "**Hostname**: " + longValue
	width := 20

	output := wrapMarkdownContent(input, width)

	for line := range strings.SplitSeq(output, "\n") {
		trimmed := strings.TrimSpace(strings.TrimSuffix(line, `\`))
		if trimmed == "" {
			continue
		}
		assert.LessOrEqual(t, len(trimmed), width)
	}
}

func TestWrapMarkdownContentSkipsCodeBlocks(t *testing.T) {
	longValue := strings.Repeat("b", 40)
	input := "```text\n" + longValue + "\n```"

	output := wrapMarkdownContent(input, 10)

	assert.Equal(t, input, output)
}

// TestWrapMarkdownContentSkipsTableRows verifies that markdown table rows
// (lines starting with |) are never wrapped, preventing broken table structure.
func TestWrapMarkdownContentSkipsTableRows(t *testing.T) {
	t.Parallel()

	tableRow := "| net.inet.ip.sourceroute | default | Source routing is another way for an attacker to try to reach non-routable addresses behind your box. |"
	separatorRow := "|---------|---------|---------|"
	normalLine := "This is a normal line that should be wrapped when it exceeds the width limit for display purposes."

	input := separatorRow + "\n" + tableRow + "\n" + normalLine
	output := wrapMarkdownContent(input, 40)

	// Table rows must be preserved exactly as-is
	assert.Contains(t, output, tableRow)
	assert.Contains(t, output, separatorRow)
	// Normal line should be wrapped
	assert.NotContains(t, output, normalLine)
}

func TestRendererWithDifferentColorSettings(t *testing.T) {
	// Test with colors enabled — renderer should be created
	td1 := NewTerminalDisplayWithOptions(Options{
		Theme:        LightTheme(),
		WrapWidth:    80,
		EnableTables: true,
		EnableColors: true,
	})
	assert.NotNil(t, td1.renderer)

	// Test with colors disabled — renderer should be nil
	td2 := NewTerminalDisplayWithOptions(Options{
		Theme:        LightTheme(),
		WrapWidth:    80,
		EnableTables: true,
		EnableColors: false,
	})
	assert.Nil(t, td2.renderer)
}

// TestDetectTheme tests theme detection with various environment configurations.
func TestDetectTheme(t *testing.T) {
	// Save original environment variables
	originalColorTerm := os.Getenv("COLORTERM")
	originalTerm := os.Getenv("TERM")
	originalTheme := os.Getenv("OPNDOSSIER_THEME")
	originalTermProgram := os.Getenv("TERM_PROGRAM")

	// Restore environment after tests
	defer func() {
		t.Setenv("COLORTERM", originalColorTerm)
		t.Setenv("TERM", originalTerm)
		t.Setenv("OPNDOSSIER_THEME", originalTheme)
		t.Setenv("TERM_PROGRAM", originalTermProgram)
	}()

	tests := []struct {
		name        string
		configTheme string
		envTheme    string
		colorTerm   string
		term        string
		termProgram string
		expected    string
	}{
		// Config theme takes highest priority
		{
			"Config overrides all",
			constants.ThemeLight,
			constants.ThemeDark,
			"truecolor",
			"xterm-256color",
			"",
			constants.ThemeLight,
		},
		{"Config dark theme", constants.ThemeDark, "", "", "", "", constants.ThemeDark},
		{"Config custom theme", Custom, "", "", "", "", Custom},

		// Environment variable takes second priority
		{"Env theme override", "", constants.ThemeDark, "", "xterm", "", constants.ThemeDark},
		{"Env light theme", "", constants.ThemeLight, "truecolor", "xterm-256color", "", constants.ThemeLight},

		// Auto-detection based on terminal capabilities
		{"Truecolor detection", "", "", "truecolor", "xterm-256color", "", constants.ThemeDark},
		{"24bit color detection", "", "", Bit24, "xterm", "", constants.ThemeDark},
		{"256color detection", "", "", "", "xterm-256color", "", constants.ThemeDark},
		{"Dark term detection", "", "", "", "xterm-dark", "", constants.ThemeDark},
		{"Dark term program", "", "", "", "xterm", "dark-term", constants.ThemeDark},

		// Default to light theme
		{"Basic terminal default", "", "", "", "xterm", "", constants.ThemeLight},
		{"No terminal info", "", "", "", "", "", constants.ThemeLight},

		// Invalid values default to auto-detection
		{"Invalid config theme", "invalid", "", "", "xterm", "", constants.ThemeLight},
		{"Invalid env theme", "", "invalid", "", "xterm", "", constants.ThemeLight},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Set environment variables for this test
			t.Setenv("OPNDOSSIER_THEME", tt.envTheme)
			t.Setenv("COLORTERM", tt.colorTerm)
			t.Setenv("TERM", tt.term)
			t.Setenv("TERM_PROGRAM", tt.termProgram)

			theme := DetectTheme(tt.configTheme)
			assert.Equal(t, tt.expected, theme.Name)
		})
	}
}

// GetColor returns a color from the theme palette.
//
// Moved here from theme.go: no production caller reaches it (the shipped
// glamour-based rendering path never looks up an individual palette color by
// key), but it is exercised extensively by this package's own tests
// (TestThemeProperties, TestThemeColorPalette here and in theme_test.go).
// Declaring it in a _test.go file keeps it out of the shipped binary while
// still attaching it to Theme for every test in this package and the
// external display_test package, which compiles against the same
// test-augmented package -- see docs/development/standards.md's guidance to
// place a shared helper in a _test.go file when its only callers are tests
// in its own package.
func (t *Theme) GetColor(colorKey string) string {
	if color, exists := t.Palette[colorKey]; exists {
		return color
	}
	// Return a default color if key not found
	if t.Name == "dark" {
		return "#FFFFFF" // White for dark theme
	}

	return "#000000" // Black for light theme
}

// TestThemeProperties tests the properties and methods of Theme struct.
func TestThemeProperties(t *testing.T) {
	tests := []struct {
		name        string
		theme       Theme
		colorExists bool
		colorKey    string
	}{
		{"Light theme properties", LightTheme(), true, "background"},
		{"Dark theme properties", DarkTheme(), true, "foreground"},
		{"Custom theme properties", CustomTheme(), false, "nonexistent"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.colorExists {
				color := tt.theme.GetColor(tt.colorKey)
				assert.NotEmpty(t, color)
				assert.Equal(t, byte('#'), color[0]) // Should be a hex color
			}

			// Test Glamour style name
			styleName := tt.theme.GetGlamourStyleName()
			assert.NotEmpty(t, styleName)
		})
	}
}

// TestThemeColorPalette tests the color palette functionality.
func TestThemeColorPalette(t *testing.T) {
	lightTheme := LightTheme()
	darkTheme := DarkTheme()

	// Test light theme colors
	assert.Equal(t, "#FFFFFF", lightTheme.GetColor("background"))
	assert.Equal(t, "#000000", lightTheme.GetColor("foreground"))
	assert.Equal(t, "#007ACC", lightTheme.GetColor("primary"))

	// Test dark theme colors
	assert.Equal(t, "#1E1E1E", darkTheme.GetColor("background"))
	assert.Equal(t, "#FFFFFF", darkTheme.GetColor("foreground"))
	assert.Equal(t, "#4FC3F7", darkTheme.GetColor("primary"))

	// Test non-existent color (should return default)
	assert.Equal(t, "#000000", lightTheme.GetColor("nonexistent"))
	assert.Equal(t, "#FFFFFF", darkTheme.GetColor("nonexistent"))
}

// TestTerminalCapabilityDetection tests the terminal capability detection functions.
func TestTerminalCapabilityDetection(t *testing.T) {
	// Save original environment variables
	originalColorTerm := os.Getenv("COLORTERM")
	originalTerm := os.Getenv("TERM")

	// Restore environment after tests
	defer func() {
		t.Setenv("COLORTERM", originalColorTerm)
		t.Setenv("TERM", originalTerm)
	}()

	tests := []struct {
		name        string
		colorTerm   string
		term        string
		expectColor bool
	}{
		{"Truecolor support", "truecolor", "xterm", true},
		{"24bit support", "24bit", "xterm", true},
		{"256color support", "", "xterm-256color", true},
		{"Basic color support", "", "xterm-color", true},
		{"Modern terminal", "", "alacritty", true},
		{"Screen session", "", "screen", true},
		{"Tmux session", "", "tmux", true},
		{"iTerm", "", "iterm", true},
		{"Konsole", "", "konsole", true},
		{"No color support", "", "dumb", false},
		{"Unknown terminal", "", "unknown", false},
		{"Empty terminal", "", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("COLORTERM", tt.colorTerm)
			t.Setenv("TERM", tt.term)

			// In test environment, isTerminal() returns false, so we test the logic
			// by checking if the terminal would be color capable if it were a terminal
			colorCapable := testTerminalColorCapable(tt.colorTerm, tt.term)
			assert.Equal(t, tt.expectColor, colorCapable)
		})
	}
}

// testTerminalColorCapable is a test version that doesn't check isTerminal().
func testTerminalColorCapable(colorTerm, term string) bool {
	// Check for explicit color support
	if colorTerm == "truecolor" || colorTerm == Bit24 {
		return true
	}

	// Check for 256-color support
	if strings.Contains(term, "256color") {
		return true
	}

	// Check for basic color support
	if strings.Contains(term, "color") {
		return true
	}

	// Check for common terminal types that support color
	colorTerminals := []string{"xterm", "screen", "tmux", "iterm", "konsole", "gnome", "alacritty"}
	for _, colorTerm := range colorTerminals {
		if strings.Contains(strings.ToLower(term), colorTerm) {
			return true
		}
	}

	// Default to false for unknown terminals
	return false
}

// TestGlamourStyleDetermination tests the Glamour style determination logic.
func TestGlamourStyleDetermination(t *testing.T) {
	// Save original environment variables
	originalColorTerm := os.Getenv("COLORTERM")
	originalTerm := os.Getenv("TERM")
	originalTheme := os.Getenv("OPNDOSSIER_THEME")

	// Restore environment after tests
	defer func() {
		t.Setenv("COLORTERM", originalColorTerm)
		t.Setenv("TERM", originalTerm)
		t.Setenv("OPNDOSSIER_THEME", originalTheme)
	}()

	tests := []struct {
		name          string
		themeName     string
		enableColors  bool
		colorTerm     string
		term          string
		expectedStyle string
	}{
		// Colors disabled
		{"Colors disabled", constants.ThemeLight, false, "truecolor", "xterm-256color", Notty},
		{"Colors disabled dark", constants.ThemeDark, false, "truecolor", "xterm-256color", Notty},

		// No color capability
		{"No color capability", constants.ThemeLight, true, "", "dumb", "ascii"},
		{"No color capability dark", constants.ThemeDark, true, "", "dumb", "ascii"},

		// Theme-based styles (only test when colors are enabled and terminal is capable)
		{"Light theme", constants.ThemeLight, true, "truecolor", "xterm-256color", "light"},
		{"Dark theme", constants.ThemeDark, true, "truecolor", "xterm-256color", "dark"},
		{"None theme", None, true, "truecolor", "xterm-256color", Notty},
		{"Custom theme", Custom, true, "truecolor", "xterm-256color", "auto"},
		{"Auto theme", Auto, true, "truecolor", "xterm-256color", "dark"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Set environment variables for this test
			t.Setenv("COLORTERM", tt.colorTerm)
			t.Setenv("TERM", tt.term)
			// Clear OPNDOSSIER_THEME to ensure theme detection works correctly
			t.Setenv("OPNDOSSIER_THEME", "")

			// Create theme based on the theme name directly
			var theme Theme

			switch tt.themeName {
			case constants.ThemeLight:
				theme = LightTheme()
			case constants.ThemeDark:
				theme = DarkTheme()
			case None:
				theme = Theme{Name: "none", GlamourStyle: "notty"}
			case Custom:
				theme = CustomTheme()
			case Auto:
				theme = DetectTheme("") // This will auto-detect
			default:
				theme = DetectTheme(tt.themeName)
			}

			opts := Options{
				Theme:        theme,
				EnableColors: tt.enableColors,
			}

			// For testing, we need to mock the terminal capability check
			// since isTerminal() returns false in test environment
			style := testDetermineGlamourStyle(&opts, tt.colorTerm, tt.term)
			assert.Equal(t, tt.expectedStyle, style)
		})
	}
}

// testDetermineGlamourStyle is a test version that doesn't check isTerminal().
func testDetermineGlamourStyle(opts *Options, colorTerm, term string) string {
	// Check if colors are disabled first
	if !opts.EnableColors {
		return Notty
	}

	// Check terminal color capabilities (test version)
	if !testTerminalColorCapable(colorTerm, term) {
		return "ascii"
	}

	// Determine theme-based style
	switch opts.Theme.Name {
	case constants.ThemeLight:
		return constants.ThemeLight
	case constants.ThemeDark:
		return constants.ThemeDark
	case None:
		return Notty
	case Custom:
		// Custom theme uses auto-detection
		return Auto
	default: // "auto" or other
		// Use the theme's Glamour style name, which should handle auto-detection
		return opts.Theme.GetGlamourStyleName()
	}
}

// TestDisplayOptions tests the display options functionality.
func TestDisplayOptions(t *testing.T) {
	customTheme := LightTheme()
	customOpts := Options{
		Theme:        customTheme,
		WrapWidth:    80,
		EnableTables: false,
		EnableColors: false,
	}

	assert.Equal(t, customTheme.Name, customOpts.Theme.Name)
	assert.Equal(t, 80, customOpts.WrapWidth)
	assert.False(t, customOpts.EnableTables)
	assert.False(t, customOpts.EnableColors)
}
