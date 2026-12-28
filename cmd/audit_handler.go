// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

// Package cmd provides the command-line interface for opnDossier.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/EvilBit-Labs/opnDossier/internal/analysis"
	"github.com/EvilBit-Labs/opnDossier/internal/audit"
	"github.com/EvilBit-Labs/opnDossier/internal/compliance"
	"github.com/EvilBit-Labs/opnDossier/internal/converter"
	"github.com/EvilBit-Labs/opnDossier/internal/logging"
	common "github.com/EvilBit-Labs/opnDossier/pkg/model"
)

// handleAuditMode generates a report with audit findings.
// It runs compliance checks, maps results onto a shallow copy of the device's
// ComplianceResults field, and delegates report generation to
// generateWithProgrammaticGenerator. The input device is not mutated.
func handleAuditMode(
	ctx context.Context,
	device *common.CommonDevice,
	auditOpts audit.Options,
	opt converter.Options,
	logger *logging.Logger,
) (string, error) {
	// Parse audit mode
	mode, err := audit.ParseReportMode(auditOpts.AuditMode)
	if err != nil {
		return "", fmt.Errorf("invalid audit mode: %w", err)
	}

	// Create mode config
	modeConfig := &audit.ModeConfig{
		Mode:            mode,
		Comprehensive:   opt.Comprehensive,
		SelectedPlugins: auditOpts.SelectedPlugins,
		Blackhat:        auditOpts.Blackhat,
	}

	pm := audit.NewPluginManager(logger, nil)

	// Configure dynamic plugin directory before initialization so that
	// LoadDynamicPlugins actually executes when the user provides a path.
	if auditOpts.PluginDir != "" {
		pm.SetPluginDir(auditOpts.PluginDir, auditOpts.ExplicitPluginDir)
	}

	if err := pm.InitializePlugins(ctx); err != nil {
		return "", fmt.Errorf("initialize plugins: %w", err)
	}

	// Surface any dynamic plugin load failures to the CLI user, including
	// per-plugin error details so users can diagnose why a plugin failed.
	loadResult := pm.GetLoadResult()
	if loadResult.Failed() > 0 {
		for _, f := range loadResult.Failures {
			logger.Warn("Dynamic plugin failed to load",
				"plugin", f.Name,
				"error", f.Err,
			)
		}
	}

	// Create mode controller and generate audit report
	mc := audit.NewModeController(pm.GetRegistry(), logger)
	auditReport, err := mc.GenerateReport(ctx, device, modeConfig)

	if err != nil && errors.Is(err, audit.ErrPluginNotFound) && loadResult.Failed() > 0 {
		// Link the "plugin not found" error to dynamic load failures so the
		// user understands that the plugin may have existed but failed to load.
		failedNames := make([]string, len(loadResult.Failures))
		for i, f := range loadResult.Failures {
			failedNames[i] = f.Name
		}

		return "", fmt.Errorf(
			"%w (note: %d dynamic plugin(s) failed to load: %s)",
			err,
			loadResult.Failed(),
			strings.Join(failedNames, ", "),
		)
	}

	if err != nil {
		return "", fmt.Errorf("generate audit report: %w", err)
	}

	// Create a shallow copy so the caller's device is not mutated.
	enrichedDevice := *device
	enrichedDevice.ComplianceResults = mapAuditReportToComplianceResults(auditReport)

	// Thread audit-specific rendering options into converter options.
	opt.FailuresOnly = auditOpts.FailuresOnly

	// Delegate to the shared generator pipeline (handles markdown, JSON, YAML, etc.)
	return generateWithProgrammaticGenerator(ctx, &enrichedDevice, opt, logger)
}

// mapAuditReportToComplianceResults converts an audit.Report into a common.ComplianceResults
// for embedding in CommonDevice. This enables all output formats (markdown, JSON, YAML)
// to include compliance data through the standard export pipeline.
func mapAuditReportToComplianceResults(report *audit.Report) *common.ComplianceResults {
	if report == nil {
		return nil
	}

	result := &common.ComplianceResults{
		Mode:          string(report.Mode),
		PluginResults: make(map[string]common.PluginComplianceResult, len(report.Compliance)),
		Metadata:      maps.Clone(report.Metadata),
	}

	// Map top-level findings (security analysis findings)
	result.Findings = mapAuditFindings(report.Findings)

	// Map per-plugin compliance results (deterministic iteration order)
	var totalFindings, totalCritical, totalHigh, totalMedium, totalLow, totalInfo int
	var totalCompliant, totalNonCompliant int

	for _, pluginName := range slices.Sorted(maps.Keys(report.Compliance)) {
		cr := report.Compliance[pluginName]
		pluginResult := mapPluginComplianceResult(pluginName, &cr)
		result.PluginResults[pluginName] = pluginResult

		if pluginResult.Summary != nil {
			totalFindings += pluginResult.Summary.TotalFindings
			totalCritical += pluginResult.Summary.CriticalFindings
			totalHigh += pluginResult.Summary.HighFindings
			totalMedium += pluginResult.Summary.MediumFindings
			totalLow += pluginResult.Summary.LowFindings
			totalInfo += pluginResult.Summary.InfoFindings
			totalCompliant += pluginResult.Summary.Compliant
			totalNonCompliant += pluginResult.Summary.NonCompliant
		}
	}

	// Add direct findings to total count and severity tallies
	totalFindings += len(report.Findings)

	for _, f := range report.Findings {
		switch strings.ToLower(f.Severity) {
		case severityCritical:
			totalCritical++
		case severityHigh:
			totalHigh++
		case severityMedium:
			totalMedium++
		case severityLow:
			totalLow++
		case severityInfo:
			totalInfo++
		}
	}

	// Compute aggregate summary
	result.Summary = &common.ComplianceResultSummary{
		TotalFindings:    totalFindings,
		CriticalFindings: totalCritical,
		HighFindings:     totalHigh,
		MediumFindings:   totalMedium,
		LowFindings:      totalLow,
		InfoFindings:     totalInfo,
		PluginCount:      len(report.Compliance),
		Compliant:        totalCompliant,
		NonCompliant:     totalNonCompliant,
	}

	return result
}

// mapAnalysisFinding converts a single analysis.Finding to a common.ComplianceFinding.
// This shared helper is used by both mapAuditFindings and mapComplianceFindings,
// since audit.Finding embeds analysis.Finding and compliance.Finding is a type alias for it.
func mapAnalysisFinding(f analysis.Finding) common.ComplianceFinding {
	return common.ComplianceFinding{
		Type:           f.Type,
		Severity:       f.Severity,
		Title:          f.Title,
		Description:    f.Description,
		Recommendation: f.Recommendation,
		Component:      f.Component,
		References:     slices.Clone(f.References),
		Reference:      f.Reference,
		Tags:           slices.Clone(f.Tags),
		Metadata:       maps.Clone(f.Metadata),
	}
}

// mapAuditFindings converts audit.Finding slices to common.ComplianceFinding slices.
func mapAuditFindings(findings []audit.Finding) []common.ComplianceFinding {
	if len(findings) == 0 {
		return nil
	}

	mapped := make([]common.ComplianceFinding, len(findings))
	for i, f := range findings {
		mapped[i] = mapAnalysisFinding(f.Finding)
		mapped[i].ExploitNotes = f.ExploitNotes
		mapped[i].Control = f.Control

		if f.AttackSurface != nil {
			mapped[i].AttackSurface = &common.ComplianceAttackSurface{
				Type:            f.AttackSurface.Type,
				Ports:           slices.Clone(f.AttackSurface.Ports),
				Services:        slices.Clone(f.AttackSurface.Services),
				Vulnerabilities: slices.Clone(f.AttackSurface.Vulnerabilities),
			}
		}
	}

	return mapped
}

// mapPluginComplianceResult converts an audit.ComplianceResult into a common.PluginComplianceResult.
func mapPluginComplianceResult(pluginName string, cr *audit.ComplianceResult) common.PluginComplianceResult {
	pluginResult := common.PluginComplianceResult{}

	// Extract per-control compliance status early — needed by both mapControls
	// (to populate Status field) and the Compliance map clone below.
	var controlCompliance map[string]bool
	if cc, exists := cr.Compliance[pluginName]; exists {
		controlCompliance = cc
	}

	// Map plugin info
	if info, exists := cr.PluginInfo[pluginName]; exists {
		pluginResult.PluginInfo = common.CompliancePluginInfo{
			Name:        info.Name,
			Version:     info.Version,
			Description: info.Description,
		}
		// Map controls from plugin info, enriching each with its compliance status
		pluginResult.Controls = mapControls(info.Controls, controlCompliance)
	}

	// Map findings from cr.Findings (the per-plugin subset).
	// cr.PluginFindings is intentionally not mapped here because GenerateReport
	// constructs per-plugin ComplianceResult instances where cr.Findings already
	// contains the plugin-specific findings.
	pluginResult.Findings = mapComplianceFindings(cr.Findings)

	// Map summary
	if cr.Summary != nil {
		pluginResult.Summary = &common.ComplianceResultSummary{
			TotalFindings:    cr.Summary.TotalFindings,
			CriticalFindings: cr.Summary.CriticalFindings,
			HighFindings:     cr.Summary.HighFindings,
			MediumFindings:   cr.Summary.MediumFindings,
			LowFindings:      cr.Summary.LowFindings,
			InfoFindings:     cr.Summary.InfoFindings,
			PluginCount:      cr.Summary.PluginCount,
		}

		// Map compliance stats from plugin-level compliance data
		if pc, exists := cr.Summary.Compliance[pluginName]; exists {
			pluginResult.Summary.Compliant = pc.Compliant
			pluginResult.Summary.NonCompliant = pc.NonCompliant
		}
	}

	// Clone per-control compliance map for export (retained for backward compatibility)
	if controlCompliance != nil {
		pluginResult.Compliance = maps.Clone(controlCompliance)
	}

	return pluginResult
}

// mapComplianceFindings converts compliance.Finding (analysis.Finding) slices
// to common.ComplianceFinding slices.
func mapComplianceFindings(findings []compliance.Finding) []common.ComplianceFinding {
	if len(findings) == 0 {
		return nil
	}

	mapped := make([]common.ComplianceFinding, len(findings))
	for i, f := range findings {
		mapped[i] = mapAnalysisFinding(f)
	}

	return mapped
}

// mapControls converts compliance.Control slices to common.ComplianceControl slices,
// enriching each control with its compliance status from the provided map.
// Controls present in the map as true → PASS, false → FAIL.
// Controls absent from the map → UNCONFIRMED (not evaluable from available data).
// A nil complianceStatus map is safe — all controls default to UNCONFIRMED.
func mapControls(controls []compliance.Control, complianceStatus map[string]bool) []common.ComplianceControl {
	if len(controls) == 0 {
		return nil
	}

	mapped := make([]common.ComplianceControl, len(controls))
	for i, c := range controls {
		status := common.ControlStatusUnknown // default for unevaluated controls
		if passed, exists := complianceStatus[c.ID]; exists {
			if passed {
				status = common.ControlStatusPass
			} else {
				status = common.ControlStatusFail
			}
		}

		mapped[i] = common.ComplianceControl{
			ID:          c.ID,
			Status:      status,
			Title:       c.Title,
			Description: c.Description,
			Category:    c.Category,
			Severity:    c.Severity,
			Rationale:   c.Rationale,
			Remediation: c.Remediation,
			References:  slices.Clone(c.References),
			Tags:        slices.Clone(c.Tags),
			Metadata:    maps.Clone(c.Metadata),
		}
	}

	return mapped
}
