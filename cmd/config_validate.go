// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

// Package cmd provides the command-line interface for opnDossier.
package cmd

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/EvilBit-Labs/opnDossier/internal/config"
	"github.com/charmbracelet/colorprofile"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// ExitConfigValidationError is the exit code for configuration validation errors.
const ExitConfigValidationError = 5

// Line number display width for context output.
const lineNumberWidth = 6

// styled wraps f in the writer Lip Gloss prints through. Lip Gloss v2 renders
// full color whatever the destination, and this writer fits it to f: no styling
// for a pipe or file, fewer colors for a limited terminal. It is built per call
// so that it follows os.Stdout and os.Stderr when a test swaps them.
func styled(f *os.File) io.Writer {
	return colorprofile.NewWriter(f, os.Environ())
}

// configValidateCmd validates a configuration file.
var configValidateCmd = &cobra.Command{ //nolint:gochecknoglobals // Cobra command
	Use:   "validate [file]",
	Short: "Validate a configuration file",
	Long: `Validate a configuration file for syntax and semantic errors.

This command checks that a configuration file is valid YAML and that all
configuration options are recognized and have valid values. It reports
errors with line numbers where possible.

Exit codes:
  0 - Configuration is valid
  5 - Configuration validation error

Examples:
  # Validate the default configuration file
  opndossier config validate

  # Validate a specific configuration file
  opndossier config validate /path/to/config.yaml

  # Validate configuration in CI/CD pipeline
  opndossier config validate ~/.opnDossier.yaml || exit 1`,
	Args: cobra.MaximumNArgs(1),
	RunE: runConfigValidate,
}

// init registers the config validate command.
func init() {
	configCmd.AddCommand(configValidateCmd)
}

// runConfigValidate executes the config validate command.
func runConfigValidate(cmd *cobra.Command, args []string) error {
	cmdCtx := GetCommandContext(cmd)
	if cmdCtx == nil {
		return errors.New("command context not initialized")
	}

	// Determine the configuration file to validate
	var configPath string
	if len(args) > 0 {
		configPath = args[0]
	} else {
		// Try default location
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("failed to get home directory: %w", err)
		}
		configPath = filepath.Join(home, ".opnDossier.yaml")
	}

	// Check if file exists
	if _, err := os.Stat(configPath); os.IsNotExist(err) {
		return fmt.Errorf("configuration file not found: %s", configPath)
	}

	// Read the file
	content, err := os.ReadFile(configPath)
	if err != nil {
		return fmt.Errorf("failed to read configuration file: %w", err)
	}

	// Validate YAML syntax first
	var rawYAML map[string]any
	if err := yaml.Unmarshal(content, &rawYAML); err != nil {
		return reportYAMLError(configPath, content, err)
	}

	// Check for unknown keys
	unknownKeys := findUnknownKeys(rawYAML)
	if len(unknownKeys) > 0 {
		reportUnknownKeys(configPath, unknownKeys)
	}

	// Attempt to load the configuration to validate semantic correctness
	_, err = config.LoadConfig(configPath)
	if err != nil {
		return reportConfigError(configPath, err)
	}

	// Success. The styled writer drops or reduces the styling to suit stdout.
	successStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("10")). // Green
		Bold(true)

	pathStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("14")). // Cyan
		Underline(true)

	fmt.Fprintf(styled(os.Stdout), "%s %s\n",
		successStyle.Render("Valid:"),
		pathStyle.Render(configPath),
	)

	if len(unknownKeys) > 0 {
		warnStyle := lipgloss.NewStyle().
			Foreground(lipgloss.Color("11")). // Yellow
			Italic(true)
		fmt.Fprintln(styled(os.Stdout))
		fmt.Fprintln(styled(os.Stdout), warnStyle.Render("Note: Unknown keys were found but ignored."))
	}

	return nil
}

// reportYAMLError reports a YAML parsing error with line number if available.
func reportYAMLError(configPath string, content []byte, err error) error {
	lineNum := extractYAMLLineNumber(err)

	errorStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("9")). // Red
		Bold(true)

	pathStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("14")). // Cyan
		Underline(true)

	lineStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("11")). // Yellow
		Bold(true)

	fmt.Fprintf(styled(os.Stderr), "%s %s\n",
		errorStyle.Render("YAML syntax error in:"),
		pathStyle.Render(configPath),
	)

	if lineNum > 0 {
		fmt.Fprintf(styled(os.Stderr), "%s %d\n",
			lineStyle.Render("Line:"),
			lineNum,
		)
		showLineContext(content, lineNum)
	}

	fmt.Fprintf(styled(os.Stderr), "\n%s %s\n",
		errorStyle.Render("Error:"),
		err.Error(),
	)

	ExitWithCode(ExitConfigValidationError)
	return nil // unreachable, but satisfies return
}

// extractYAMLLineNumber attempts to extract the line number from a YAML error.
func extractYAMLLineNumber(err error) int {
	// yaml.v3 errors typically contain "line X" or "yaml: line X:"
	errStr := err.Error()

	// Look for "line X:" pattern using strings.Cut
	_, after, found := strings.Cut(errStr, "line ")
	if found {
		var lineNum int
		if _, scanErr := fmt.Sscanf(after, "%d", &lineNum); scanErr == nil {
			return lineNum
		}
	}

	return 0
}

// showLineContext displays the lines around the error. The styled writer
// drops or reduces the styling to suit stderr.
func showLineContext(content []byte, lineNum int) {
	scanner := bufio.NewScanner(strings.NewReader(string(content)))
	currentLine := 0
	contextLines := 2 // Show 2 lines before and after

	lineNumStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("8")). // Gray
		Width(lineNumberWidth)

	errorLineStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("9")). // Red
		Bold(true)

	contextStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("15")) // White

	markerStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("9")). // Red
		Bold(true)

	fmt.Fprintln(styled(os.Stderr))

	for scanner.Scan() {
		currentLine++
		if currentLine >= lineNum-contextLines && currentLine <= lineNum+contextLines {
			lineNumStr := lineNumStyle.Render(fmt.Sprintf("%4d |", currentLine))

			if currentLine == lineNum {
				fmt.Fprintf(styled(os.Stderr), "%s %s %s\n",
					markerStyle.Render(">>>"),
					lineNumStr,
					errorLineStyle.Render(scanner.Text()),
				)
			} else {
				fmt.Fprintf(styled(os.Stderr), "    %s %s\n",
					lineNumStr,
					contextStyle.Render(scanner.Text()),
				)
			}
		}
		if currentLine > lineNum+contextLines {
			break
		}
	}
}

// findUnknownKeys checks for unknown configuration keys.
func findUnknownKeys(raw map[string]any) []string {
	knownKeys := map[string]bool{
		"input_file":     true,
		"output_file":    true,
		configKeyVerbose: true,
		"quiet":          true,
		"theme":          true,
		configKeyFormat:  true,
		"sections":       true,
		configKeyWrap:    true,
		"json_output":    true,
		"minimal":        true,
		"no_progress":    true,
		configKeyDisplay: true,
		configKeyExport:  true,
		configKeyLogging: true,
		"validation":     true,
	}

	knownNestedKeys := map[string]map[string]bool{
		configKeyDisplay: {
			configKeyWidth:        true,
			"pager":               true,
			"syntax_highlighting": true,
		},
		configKeyExport: {
			configKeyFormat: true,
			"directory":     true,
			"backup":        true,
		},
		configKeyLogging: {
			"level":         true,
			configKeyFormat: true,
		},
		"validation": {
			"strict":            true,
			"schema_validation": true,
		},
	}

	var unknown []string

	for key, value := range raw {
		if !knownKeys[key] {
			unknown = append(unknown, key)
			continue
		}

		// Check nested keys
		if nested, ok := value.(map[string]any); ok {
			if nestedKnown, hasNested := knownNestedKeys[key]; hasNested {
				for nestedKey := range nested {
					if !nestedKnown[nestedKey] {
						unknown = append(unknown, key+"."+nestedKey)
					}
				}
			}
		}
	}

	// Sort for deterministic output
	slices.Sort(unknown)

	return unknown
}

// reportUnknownKeys reports unknown configuration keys as warnings.
func reportUnknownKeys(configPath string, keys []string) {
	warnStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("11")). // Yellow
		Bold(true)

	keyStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("14")). // Cyan
		Italic(true)

	fmt.Fprintf(styled(os.Stderr), "%s %s\n",
		warnStyle.Render("Warning: Unknown configuration keys in"),
		configPath,
	)

	for _, key := range keys {
		fmt.Fprintf(styled(os.Stderr), "  - %s\n", keyStyle.Render(key))
	}

	fmt.Fprintln(styled(os.Stderr))
}

// reportConfigError reports a configuration validation error.
func reportConfigError(configPath string, err error) error {
	errorStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("9")). // Red
		Bold(true)

	pathStyle := lipgloss.NewStyle().
		Foreground(lipgloss.Color("14")). // Cyan
		Underline(true)

	fmt.Fprintf(styled(os.Stderr), "%s %s\n",
		errorStyle.Render("Configuration error in:"),
		pathStyle.Render(configPath),
	)

	fmt.Fprintf(styled(os.Stderr), "\n%s %s\n",
		errorStyle.Render("Error:"),
		err.Error(),
	)

	ExitWithCode(ExitConfigValidationError)
	return nil // unreachable, but satisfies return
}
