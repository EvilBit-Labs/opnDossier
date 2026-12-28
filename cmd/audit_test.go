// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package cmd

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// auditFlagSnapshot captures audit-specific and shared convert-level flag variables
// for test isolation. Use captureAuditFlags to save and restore via t.Cleanup to
// prevent test pollution when flags are modified during test execution.
type auditFlagSnapshot struct {
	mode         string
	plugins      []string
	pluginDir    string
	failuresOnly bool
	blackhat     bool
	formatFlag   string
	outputFile   string
	forceFlag    bool
}

// captureAuditFlags saves the current state of audit-specific and shared
// convert-level flag variables for later restoration.
func captureAuditFlags() auditFlagSnapshot {
	return auditFlagSnapshot{
		mode:         auditMode,
		plugins:      auditPlugins,
		pluginDir:    auditPluginDir,
		failuresOnly: auditFailuresOnly,
		blackhat:     auditBlackhat,
		formatFlag:   format,
		outputFile:   outputFile,
		forceFlag:    force,
	}
}

// restore resets the audit-specific and shared convert-level flag variables
// to their previously captured values.
func (s auditFlagSnapshot) restore() {
	auditMode = s.mode
	auditPlugins = s.plugins
	auditPluginDir = s.pluginDir
	auditFailuresOnly = s.failuresOnly
	auditBlackhat = s.blackhat
	format = s.formatFlag
	outputFile = s.outputFile
	force = s.forceFlag
}

// findAuditCommand locates the "audit" subcommand among the root command's children.
func findAuditCommand(root *cobra.Command) *cobra.Command {
	for _, cmd := range root.Commands() {
		if cmd.Name() == "audit" {
			return cmd
		}
	}

	return nil
}

// TestAuditCmdRegistration verifies that the audit command is registered as a child
// of rootCmd with the correct group and configuration.
func TestAuditCmdRegistration(t *testing.T) {
	rootCmd := GetRootCmd()
	cmd := findAuditCommand(rootCmd)

	require.NotNil(t, cmd, "audit command should be registered on rootCmd")
	assert.Equal(t, "audit", cmd.Name())
	assert.Equal(t, "audit", cmd.GroupID)
	assert.NotNil(t, cmd.Args, "audit command should have an Args validator")
	assert.NotNil(t, cmd.ValidArgsFunction, "audit command should have a ValidArgsFunction")
}

// TestAuditCmdFlagDefaults verifies that all audit command flags have correct default values.
func TestAuditCmdFlagDefaults(t *testing.T) {
	rootCmd := GetRootCmd()
	cmd := findAuditCommand(rootCmd)
	require.NotNil(t, cmd)

	flags := cmd.Flags()

	tests := []struct {
		name     string
		defValue string
	}{
		{"mode", "blue"},
		{"plugins", "[]"},
		{"plugin-dir", ""},
		{"failures-only", "false"},
		{"format", "markdown"},
		{"output", ""},
		{"force", "false"},
		{"comprehensive", "false"},
		{"redact", "false"},
		{"wrap", "-1"},
		{"no-wrap", "false"},
	}

	for _, tt := range tests {
		f := flags.Lookup(tt.name)
		require.NotNil(t, f, "flag %q should be registered", tt.name)
		assert.Equal(t, tt.defValue, f.DefValue, "flag %q default", tt.name)
	}

	// Verify shorthands on format and output flags
	formatFlag := flags.Lookup("format")
	require.NotNil(t, formatFlag)
	assert.Equal(t, "f", formatFlag.Shorthand)

	outputFlag := flags.Lookup("output")
	require.NotNil(t, outputFlag)
	assert.Equal(t, "o", outputFlag.Shorthand)
}

// TestAuditCmdHelpOutput verifies that the audit command's help output contains
// expected content for modes, plugins, format, and output flags.
func TestAuditCmdHelpOutput(t *testing.T) {
	rootCmd := GetRootCmd()

	var buf bytes.Buffer
	rootCmd.SetOut(&buf)
	rootCmd.SetErr(&buf)
	rootCmd.SetArgs([]string{"audit", "--help"})

	err := rootCmd.Execute()
	require.NoError(t, err)

	output := buf.String()

	expectedSubstrings := []string{
		"audit",
		"--mode",
		"--plugins",
		"--format",
		"--output",
	}

	for _, sub := range expectedSubstrings {
		assert.Contains(t, output, sub, "help output should contain %q", sub)
	}

	// Verify the mode description content from auditCmd.Long is present in help
	// output. Match on stable substrings rather than exact alignment so Cobra
	// word-wrap or column-padding changes do not break the test.
	modeDescriptions := []string{
		"blue",
		"Defensive audit with security findings and recommendations (default)",
		"red",
		"Attacker-focused recon report highlighting attack surfaces",
	}

	for _, desc := range modeDescriptions {
		assert.Contains(t, output, desc, "help output should contain mode description %q", desc)
	}
}

// TestAuditCmdPreRunEModeValidation exercises the PreRunE validation of the --mode flag
// with valid and invalid mode values. It drives flag values through Cobra/pflag binding
// to verify the real CLI wiring as well as the validation behavior.
func TestAuditCmdPreRunEModeValidation(t *testing.T) {
	tests := []struct {
		name      string
		mode      string
		wantErr   bool
		errSubstr string
	}{
		{"blue is accepted", "blue", false, ""},
		{"red is accepted", "red", false, ""},
		{"standard is rejected", "standard", true, "invalid audit mode"},
		{"invalid is rejected", "invalid", true, "invalid audit mode"},
		{"empty is rejected", "", true, "invalid audit mode"},
		{"typo is rejected", "stanard", true, "invalid audit mode"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auditSnap := captureAuditFlags()
			sharedSnap := captureSharedFlags()
			t.Cleanup(func() {
				auditSnap.restore()
				sharedSnap.restore()
			})

			// Build a command with the same flag bindings as auditCmd to exercise
			// real Cobra/pflag parsing, not just direct global mutation.
			tempCmd := &cobra.Command{}
			tempCmd.Flags().StringVar(&auditMode, "mode", "blue", "")
			tempCmd.Flags().StringSliceVar(&auditPlugins, "plugins", []string{}, "")
			tempCmd.Flags().StringVar(&outputFile, "output", "", "")
			tempCmd.Flags().StringVar(&format, "format", "markdown", "")
			tempCmd.Flags().Bool("no-wrap", false, "")
			tempCmd.Flags().Int("wrap", -1, "")

			// Set flags through pflag to verify real CLI wiring
			require.NoError(t, tempCmd.Flags().Set("mode", tt.mode))

			err := auditCmd.PreRunE(tempCmd, []string{"dummy.xml"})
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errSubstr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestAuditCmdPreRunEPluginValidation exercises the PreRunE handling of the --plugins
// flag with various plugin names in blue mode. Plugin name validation is deferred to
// ValidateModeConfig (post-init, registry-aware), so PreRunE accepts all names.
func TestAuditCmdPreRunEPluginValidation(t *testing.T) {
	tests := []struct {
		name    string
		plugins string // comma-separated, as a user would pass on the CLI
		wantErr bool
	}{
		{"stig accepted", "stig", false},
		{"sans accepted", "sans", false},
		{"firewall accepted", "firewall", false},
		{"all accepted", "stig,sans,firewall", false},
		{"unknown name accepted at PreRunE", "invalid", false},
		{"mixed valid+unknown accepted at PreRunE", "stig,bad", false},
		{"dynamic plugin name accepted at PreRunE", "myplugin", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auditSnap := captureAuditFlags()
			sharedSnap := captureSharedFlags()
			t.Cleanup(func() {
				auditSnap.restore()
				sharedSnap.restore()
			})

			// Build a command with the same flag bindings as auditCmd to exercise
			// real Cobra/pflag parsing, not just direct global mutation.
			tempCmd := &cobra.Command{}
			tempCmd.Flags().StringVar(&auditMode, "mode", "blue", "")
			tempCmd.Flags().StringSliceVar(&auditPlugins, "plugins", []string{}, "")
			tempCmd.Flags().StringVar(&outputFile, "output", "", "")
			tempCmd.Flags().StringVar(&format, "format", "markdown", "")
			tempCmd.Flags().Bool("no-wrap", false, "")
			tempCmd.Flags().Int("wrap", -1, "")

			// Set flags through pflag to verify real CLI wiring
			require.NoError(t, tempCmd.Flags().Set("mode", "blue"))
			require.NoError(t, tempCmd.Flags().Set("plugins", tt.plugins))

			err := auditCmd.PreRunE(tempCmd, []string{"dummy.xml"})
			if tt.wantErr {
				require.Error(t, err)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestAuditCmdPreRunEDynamicPluginAccepted verifies that PreRunE accepts an unknown plugin
// name unconditionally. PreRunE no longer validates plugin names — validation is deferred to
// ValidateModeConfig (post-init, registry-aware). The --plugin-dir flag is set to demonstrate
// the dynamic plugin use case but does not affect PreRunE behavior.
func TestAuditCmdPreRunEDynamicPluginAccepted(t *testing.T) {
	auditSnap := captureAuditFlags()
	sharedSnap := captureSharedFlags()
	t.Cleanup(func() {
		auditSnap.restore()
		sharedSnap.restore()
	})

	tempCmd := &cobra.Command{}
	tempCmd.Flags().StringVar(&auditMode, "mode", "blue", "")
	tempCmd.Flags().StringSliceVar(&auditPlugins, "plugins", []string{}, "")
	tempCmd.Flags().StringVar(&auditPluginDir, "plugin-dir", "", "")
	tempCmd.Flags().StringVar(&outputFile, "output", "", "")
	tempCmd.Flags().StringVar(&format, "format", "markdown", "")
	tempCmd.Flags().Bool("no-wrap", false, "")
	tempCmd.Flags().Int("wrap", -1, "")

	require.NoError(t, tempCmd.Flags().Set("mode", "blue"))
	require.NoError(t, tempCmd.Flags().Set("plugins", "myplugin"))
	require.NoError(t, tempCmd.Flags().Set("plugin-dir", "/tmp/plugins"))

	err := auditCmd.PreRunE(tempCmd, []string{"dummy.xml"})
	assert.NoError(t, err)
}

// TestAuditCmdPreRunEPluginsRequireBlueMode verifies that the --plugins flag is rejected
// when the audit mode is not blue. It drives flag values through Cobra/pflag binding
// to verify the real CLI wiring as well as the validation behavior.
func TestAuditCmdPreRunEPluginsRequireBlueMode(t *testing.T) {
	tests := []struct {
		name      string
		mode      string
		plugins   string // comma-separated, empty string means no --plugins flag set
		wantErr   bool
		errSubstr string
	}{
		{"plugins with red", "red", "stig", true, "--plugins is only supported with --mode blue"},
		{"plugins with blue accepted", "blue", "stig", false, ""},
		{"empty plugins with red", "red", "", false, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auditSnap := captureAuditFlags()
			sharedSnap := captureSharedFlags()
			t.Cleanup(func() {
				auditSnap.restore()
				sharedSnap.restore()
			})

			// Build a command with the same flag bindings as auditCmd to exercise
			// real Cobra/pflag parsing, not just direct global mutation.
			tempCmd := &cobra.Command{}
			tempCmd.Flags().StringVar(&auditMode, "mode", "blue", "")
			tempCmd.Flags().StringSliceVar(&auditPlugins, "plugins", []string{}, "")
			tempCmd.Flags().StringVar(&outputFile, "output", "", "")
			tempCmd.Flags().StringVar(&format, "format", "markdown", "")
			tempCmd.Flags().Bool("no-wrap", false, "")
			tempCmd.Flags().Int("wrap", -1, "")

			// Set flags through pflag to verify real CLI wiring
			require.NoError(t, tempCmd.Flags().Set("mode", tt.mode))
			if tt.plugins != "" {
				require.NoError(t, tempCmd.Flags().Set("plugins", tt.plugins))
			}

			err := auditCmd.PreRunE(tempCmd, []string{"dummy.xml"})
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errSubstr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestAuditCmdPreRunEMultiFileOutput verifies that --output is rejected when multiple
// input files are provided, and accepted with a single file. It drives flag values
// through Cobra/pflag binding to verify the real CLI wiring.
func TestAuditCmdPreRunEMultiFileOutput(t *testing.T) {
	auditSnap := captureAuditFlags()
	sharedSnap := captureSharedFlags()
	t.Cleanup(func() {
		auditSnap.restore()
		sharedSnap.restore()
	})

	// Build a command with the same flag bindings as auditCmd to exercise
	// real Cobra/pflag parsing, not just direct global mutation.
	tempCmd := &cobra.Command{}
	tempCmd.Flags().StringVar(&auditMode, "mode", "blue", "")
	tempCmd.Flags().StringSliceVar(&auditPlugins, "plugins", []string{}, "")
	tempCmd.Flags().StringVarP(&outputFile, "output", "o", "", "")
	tempCmd.Flags().StringVar(&format, "format", "markdown", "")
	tempCmd.Flags().Bool("no-wrap", false, "")
	tempCmd.Flags().Int("wrap", -1, "")

	// Set --output through pflag to verify real CLI wiring
	require.NoError(t, tempCmd.Flags().Set("output", "report.md"))

	// Multi-file with --output should fail
	err := auditCmd.PreRunE(tempCmd, []string{"file1.xml", "file2.xml"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "--output cannot be used with multiple input files")

	// Single file with --output should succeed
	err = auditCmd.PreRunE(tempCmd, []string{"file1.xml"})
	assert.NoError(t, err)
}

// TestAuditCmdCompletions verifies that shell completion functions return the expected
// completions and directives for audit-related flags. This file intentionally avoids
// parallel execution per audit test requirements and AGENTS.md §7.7.
func TestAuditCmdCompletions(t *testing.T) {
	t.Run("audit modes", func(t *testing.T) {
		completions, directive := ValidAuditModes(nil, nil, "")
		assert.Len(t, completions, 2)
		assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, directive)

		joined := strings.Join(completions, " ")
		assert.Contains(t, joined, "blue")
		assert.Contains(t, joined, "red")
	})

	t.Run("audit plugins", func(t *testing.T) {
		completions, directive := ValidAuditPlugins(nil, nil, "")
		assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, directive)

		// Extract just the name portion (before \t) from each completion entry.
		gotNames := make([]string, 0, len(completions))
		for _, c := range completions {
			name, _, _ := strings.Cut(c, "\t")
			gotNames = append(gotNames, name)
		}

		// Assert against concrete built-in plugin names to catch registration
		// regressions. Using registryPluginNames() as the expected set would be
		// tautological since ValidAuditPlugins calls the same function.
		expectedBuiltins := []string{"stig", "sans", "firewall"}
		for _, name := range expectedBuiltins {
			assert.Contains(t, gotNames, name,
				"built-in plugin %q must appear in completions", name)
		}

		assert.GreaterOrEqual(t, len(completions), len(expectedBuiltins),
			"completions should include at least all built-in plugins")
	})

	t.Run("formats", func(t *testing.T) {
		completions, directive := ValidFormats(nil, nil, "")
		assert.Len(t, completions, 5)
		assert.Equal(t, cobra.ShellCompDirectiveNoFileComp, directive)
	})
}

// TestAuditCmdPreRunEFailuresOnlyRequiresBlueMode verifies that the --failures-only flag
// is rejected when the audit mode is not blue and when the format is not markdown.
// It drives flag values through Cobra/pflag binding to verify the real CLI wiring.
func TestAuditCmdPreRunEFailuresOnlyRequiresBlueMode(t *testing.T) {
	tests := []struct {
		name         string
		mode         string
		format       string
		failuresOnly bool
		wantErr      bool
		errSubstr    string
	}{
		{
			"failures-only with red rejected",
			"red",
			"markdown",
			true,
			true,
			"--failures-only is only supported with --mode blue",
		},
		{"failures-only with blue markdown accepted", "blue", "markdown", true, false, ""},
		{"failures-only=false with red accepted", "red", "markdown", false, false, ""},
		{
			"failures-only with json rejected",
			"blue",
			"json",
			true,
			true,
			"--failures-only is only supported with --format markdown",
		},
		{
			"failures-only with yaml rejected",
			"blue",
			"yaml",
			true,
			true,
			"--failures-only is only supported with --format markdown",
		},
		{"failures-only=false with json accepted", "blue", "json", false, false, ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auditSnap := captureAuditFlags()
			sharedSnap := captureSharedFlags()
			t.Cleanup(func() {
				auditSnap.restore()
				sharedSnap.restore()
			})

			tempCmd := &cobra.Command{}
			tempCmd.Flags().StringVar(&auditMode, "mode", "blue", "")
			tempCmd.Flags().StringSliceVar(&auditPlugins, "plugins", []string{}, "")
			tempCmd.Flags().BoolVar(&auditFailuresOnly, "failures-only", false, "")
			tempCmd.Flags().StringVar(&outputFile, "output", "", "")
			tempCmd.Flags().StringVar(&format, "format", "markdown", "")
			tempCmd.Flags().Bool("no-wrap", false, "")
			tempCmd.Flags().Int("wrap", -1, "")

			require.NoError(t, tempCmd.Flags().Set("mode", tt.mode))
			require.NoError(t, tempCmd.Flags().Set("format", tt.format))
			if tt.failuresOnly {
				require.NoError(t, tempCmd.Flags().Set("failures-only", "true"))
			}

			err := auditCmd.PreRunE(tempCmd, []string{"dummy.xml"})
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errSubstr)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestAuditCmdPreRunEPluginDirTrustModelWarning verifies that PreRunE emits a
// stderr warning disclosing the dynamic-plugin trust model when --plugin-dir
// is supplied. The warning mirrors the red-mode precedent and pins the key
// risk phrases ("full process privileges", "no signature verification") so
// accidental regressions in the warning text fail the build.
//
// See todos #106 and #123 and GOTCHAS §2.5.
func TestAuditCmdPreRunEPluginDirTrustModelWarning(t *testing.T) {
	tests := []struct {
		name      string
		pluginDir string
		wantWarn  bool
	}{
		{"empty plugin-dir emits no warning", "", false},
		{"non-empty plugin-dir emits warning", "/tmp/plugins", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auditSnap := captureAuditFlags()
			sharedSnap := captureSharedFlags()
			t.Cleanup(func() {
				auditSnap.restore()
				sharedSnap.restore()
			})

			tempCmd := &cobra.Command{}
			tempCmd.Flags().StringVar(&auditMode, "mode", "blue", "")
			tempCmd.Flags().StringSliceVar(&auditPlugins, "plugins", []string{}, "")
			tempCmd.Flags().StringVar(&auditPluginDir, "plugin-dir", "", "")
			tempCmd.Flags().StringVar(&outputFile, "output", "", "")
			tempCmd.Flags().StringVar(&format, "format", "markdown", "")
			tempCmd.Flags().Bool("no-wrap", false, "")
			tempCmd.Flags().Int("wrap", -1, "")

			require.NoError(t, tempCmd.Flags().Set("mode", "blue"))
			if tt.pluginDir != "" {
				require.NoError(t, tempCmd.Flags().Set("plugin-dir", tt.pluginDir))
			}

			stderr := captureStderr(t, func() {
				err := auditCmd.PreRunE(tempCmd, []string{"dummy.xml"})
				require.NoError(t, err)
			})

			if tt.wantWarn {
				assert.Contains(t, stderr, "full process privileges",
					"stderr should disclose plugin privileges when --plugin-dir is set")
				assert.Contains(t, stderr, "no signature verification",
					"stderr should disclose absent signature checks when --plugin-dir is set")
				assert.Contains(t, stderr, "GOTCHAS §2.5",
					"stderr should cross-reference GOTCHAS §2.5 for the full threat model")
			} else {
				assert.NotContains(t, stderr, "full process privileges",
					"stderr must not warn when --plugin-dir is empty")
				assert.NotContains(t, stderr, "no signature verification",
					"stderr must not warn when --plugin-dir is empty")
			}
		})
	}
}

// TestAuditCmdPreRunERedModeEmitsNoStubWarning covers R22: red mode now
// performs real analysis, so PreRunE must no longer emit the removed
// "experimental / not yet fully implemented" stub warning.
func TestAuditCmdPreRunERedModeEmitsNoStubWarning(t *testing.T) {
	auditSnap := captureAuditFlags()
	sharedSnap := captureSharedFlags()
	t.Cleanup(func() {
		auditSnap.restore()
		sharedSnap.restore()
	})

	tempCmd := &cobra.Command{}
	tempCmd.Flags().StringVar(&auditMode, "mode", "blue", "")
	tempCmd.Flags().StringSliceVar(&auditPlugins, "plugins", []string{}, "")
	tempCmd.Flags().StringVar(&auditPluginDir, "plugin-dir", "", "")
	tempCmd.Flags().StringVar(&outputFile, "output", "", "")
	tempCmd.Flags().StringVar(&format, "format", "markdown", "")
	tempCmd.Flags().Bool("no-wrap", false, "")
	tempCmd.Flags().Int("wrap", -1, "")

	require.NoError(t, tempCmd.Flags().Set("mode", "red"))

	stderr := captureStderr(t, func() {
		err := auditCmd.PreRunE(tempCmd, []string{"dummy.xml"})
		require.NoError(t, err)
	})

	assert.NotContains(t, stderr, "experimental",
		"red mode must not emit the removed stub warning")
	assert.NotContains(t, stderr, "not yet fully implemented",
		"red mode must not emit the removed stub warning")
}

// TestAuditCmdPreRunEBlackhatRequiresRedMode covers R20: --audit-blackhat is
// accepted in red mode and rejected in blue mode (it only affects red-mode
// ExploitNote tone).
func TestAuditCmdPreRunEBlackhatRequiresRedMode(t *testing.T) {
	tests := []struct {
		name    string
		mode    string
		wantErr bool
	}{
		{"blackhat with red mode is accepted", "red", false},
		{"blackhat with blue mode is rejected", "blue", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auditSnap := captureAuditFlags()
			sharedSnap := captureSharedFlags()
			t.Cleanup(func() {
				auditSnap.restore()
				sharedSnap.restore()
			})

			tempCmd := &cobra.Command{}
			tempCmd.Flags().StringVar(&auditMode, "mode", "blue", "")
			tempCmd.Flags().StringSliceVar(&auditPlugins, "plugins", []string{}, "")
			tempCmd.Flags().StringVar(&auditPluginDir, "plugin-dir", "", "")
			tempCmd.Flags().BoolVar(&auditBlackhat, "audit-blackhat", false, "")
			tempCmd.Flags().StringVar(&outputFile, "output", "", "")
			tempCmd.Flags().StringVar(&format, "format", "markdown", "")
			tempCmd.Flags().Bool("no-wrap", false, "")
			tempCmd.Flags().Int("wrap", -1, "")

			require.NoError(t, tempCmd.Flags().Set("mode", tt.mode))
			require.NoError(t, tempCmd.Flags().Set("audit-blackhat", "true"))

			err := auditCmd.PreRunE(tempCmd, []string{"dummy.xml"})
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), "--audit-blackhat is only supported with --mode red")
			} else {
				require.NoError(t, err)
			}
		})
	}
}
