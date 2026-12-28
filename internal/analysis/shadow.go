// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package analysis

import (
	"fmt"
	"slices"
	"strings"

	common "github.com/EvilBit-Labs/opnDossier/pkg/model"
)

// DetectShadowedRules reports firewall rules — or subsets of their traffic —
// that never take effect because a higher-precedence rule under pf
// evaluation semantics (quick first-match, non-quick last-match, floating
// rules ahead of interface rules, device-wide when unscoped) already covers
// them (R5-R7, R9, R12-R15).
//
// DetectShadowedRules is a pure function of cfg: no shared state, mirroring
// every other Detect* in this package. Returns nil for a nil cfg or fewer
// than two firewall rules.
func DetectShadowedRules(cfg *common.CommonDevice) []common.ShadowedRuleFinding {
	if cfg == nil || len(cfg.FirewallRules) < 2 {
		return nil
	}

	pairs := ResolvePrecedence(cfg)
	pairs = append(pairs, detectAliasBlockedSecurityAdvisories(cfg)...)

	var findings []common.ShadowedRuleFinding

	for _, pair := range pairs {
		if isTerminalDefaultDeny(pair, cfg) {
			continue
		}

		if finding, ok := buildShadowFinding(pair, cfg); ok {
			findings = append(findings, finding)
		}
	}

	sortShadowFindings(findings)

	return findings
}

// buildShadowFinding classifies pair and produces its ShadowedRuleFinding.
// The second return is false when pair.AliasBlocked is true and the pair's
// impact class is not Security — R8's "stay silent for Hygiene/
// Troubleshooting aliasBlocked pairs" carve-out.
func buildShadowFinding(pair PrecedencePair, cfg *common.CommonDevice) (common.ShadowedRuleFinding, bool) {
	impactClass := impactClassFor(pair.Winner.Rule.Type, pair.Loser.Rule.Type)

	if pair.AliasBlocked && impactClass != common.ImpactClassSecurity {
		return common.ShadowedRuleFinding{}, false
	}

	kind := shadowKindFor(pair.Extent)
	sev := severityFor(impactClass, RuleReachability(pair.Loser.Rule, cfg), pair.AliasBlocked)

	return common.ShadowedRuleFinding{
		Kind:            kind,
		ImpactClass:     impactClass,
		Severity:        sev.severity,
		Confidence:      sev.confidence,
		RuleIndex:       pair.Loser.Index,
		ShadowedByIndex: pair.Winner.Index,
		Interface:       pair.Interface,
		Direction:       pair.Direction,
		Port:            eclipsedPort(pair, kind),
		Description:     buildShadowDescription(pair, kind, pair.AliasBlocked),
		Recommendation:  recommendationFor(impactClass, pair),
	}, true
}

// impactClassFor derives R12's impact class from the winner→loser action
// relationship (not earlier/later — non-quick pf semantics flips which rule
// is the loser, so the classification must key off which rule actually won
// the overlap): same action ⇒ Hygiene; winner pass over a block or reject
// loser ⇒ Security; any other combination, such as a block/reject winner over
// a pass loser, a pass over a pfSense match rule, or two differently-typed
// explicit rules ⇒ Troubleshooting. Both actions go through effectiveRuleType,
// so a rule with no type counts as the pass rule it is. A match rule decides no
// traffic, so a pass over one bypasses no deny (GOTCHAS 3.9).
func impactClassFor(winnerType, loserType common.FirewallRuleType) common.ImpactClass {
	winner, loser := effectiveRuleType(winnerType), effectiveRuleType(loserType)

	if winner == loser {
		return common.ImpactClassHygiene
	}

	if winner == common.RuleTypePass && (loser == common.RuleTypeBlock || loser == common.RuleTypeReject) {
		return common.ImpactClassSecurity
	}

	return common.ImpactClassTroubleshooting
}

// effectiveRuleType maps an unspecified rule type to pass, the action both
// firewalls load it as (filter.inc L3367-L3370; OPNsense FilterRule.php
// parseType), for how a shadow finding classifies and names the rule. Both
// shipped converters fill the type in first (GOTCHAS 3.8), so a rule reaches
// the analysis with no type only from a hand-built CommonDevice or a parser
// that does not fill it. Without this a pass above such a rule reads as a
// bypassed deny. It does not mutate the model, and RulesEquivalent compares
// FirewallRule.Type as it stands, so this reading does not reach DetectDeadRules.
func effectiveRuleType(ruleType common.FirewallRuleType) common.FirewallRuleType {
	if ruleType == "" {
		return common.RuleTypePass
	}

	return ruleType
}

// shadowKindFor maps a PrecedencePair's coverage Extent to the KTD-8
// full/partial Kind. Extent is never CoverNone or CoverIndeterminate for a
// pair reaching this point (ResolvePrecedence guarantees Full/Partial; the
// R8 advisory scan's CoverNone and CoverIndeterminate pairs are given an explicit conservative
// Extent by resolveAliasBlockedAdvisoryPair).
func shadowKindFor(extent Coverage) common.ShadowKind {
	if extent == CoverFull {
		return common.ShadowKindFull
	}

	return common.ShadowKindPartial
}

// shadowSeverity bundles a finding's severity and confidence — the pair
// severityFor/securitySeverity compute together from the KTD-6 matrix.
// Returning this as a single value (rather than two string results) avoids
// the gocritic unnamedResult / nonamedreturns tension that two same-typed
// named returns would create.
type shadowSeverity struct {
	severity   common.Severity
	confidence common.Confidence
}

// severityFor implements the KTD-6 severity matrix: severity and confidence
// are a pure function of impact class × reachability, with a distinct
// (lower-confidence) row for the R8 advisory path.
func severityFor(impactClass common.ImpactClass, reachability Reachability, advisory bool) shadowSeverity {
	wan := reachability == WANReachable

	switch impactClass {
	case common.ImpactClassSecurity:
		return securitySeverity(wan, advisory)
	case common.ImpactClassTroubleshooting:
		if wan {
			return shadowSeverity{severity: common.SeverityMedium, confidence: common.ConfidenceHigh}
		}

		return shadowSeverity{severity: common.SeverityLow, confidence: common.ConfidenceHigh}
	default: // common.ImpactClassHygiene
		return shadowSeverity{severity: common.SeverityLow, confidence: common.ConfidenceHigh}
	}
}

// securitySeverity implements the KTD-6 matrix's two Security rows: the
// confirmed row (critical on WAN, high on LAN/local) and the R8 advisory row
// (high on WAN, medium on LAN/local — both low confidence).
func securitySeverity(wan, advisory bool) shadowSeverity {
	if advisory {
		if wan {
			return shadowSeverity{severity: common.SeverityHigh, confidence: common.ConfidenceLow}
		}

		return shadowSeverity{severity: common.SeverityMedium, confidence: common.ConfidenceLow}
	}

	if wan {
		return shadowSeverity{severity: common.SeverityCritical, confidence: common.ConfidenceHigh}
	}

	return shadowSeverity{severity: common.SeverityHigh, confidence: common.ConfidenceHigh}
}

// eclipsedPort returns the best-effort eclipsed port subset for a partial
// shadow (R7), taken from the shadowed (loser) rule's destination port.
// Full shadows leave Port empty — the whole rule is shadowed, not a subset.
func eclipsedPort(pair PrecedencePair, kind common.ShadowKind) string {
	if kind != common.ShadowKindPartial {
		return ""
	}

	return pair.Loser.Rule.Destination.Port
}

// buildShadowDescription renders a human-readable summary of pair. advisory
// prefixes the description with the explicit "(unconfirmed — unresolved
// alias)" marker required by R8 so severity-sorted output distinguishes
// advisory findings from confirmed same-severity findings.
func buildShadowDescription(pair PrecedencePair, kind common.ShadowKind, advisory bool) string {
	extentWord := "fully"
	if kind == common.ShadowKindPartial {
		extentWord = "partially"
	}

	loserType := effectiveRuleType(pair.Loser.Rule.Type)

	desc := fmt.Sprintf(
		"Rule %d (%s) on interface %s (%s) is %s shadowed by rule %d (%s); the %s rule never takes effect for the overlapping traffic under pf evaluation order.",
		pair.Loser.Index+1,
		loserType,
		pair.Interface,
		pair.Direction,
		extentWord,
		pair.Winner.Index+1,
		effectiveRuleType(pair.Winner.Rule.Type),
		loserType,
	)

	if advisory && pair.ValueBlocked {
		return fmt.Sprintf(
			"(unconfirmed, unreadable port value) %s A port in this overlap is a value the analysis cannot read, such as a service name it does not know, so the shadow could not be confirmed with certainty.",
			desc,
		)
	}

	if advisory {
		return fmt.Sprintf(
			"(unconfirmed — unresolved alias) %s This overlap involves a named object (alias) that could not be fully resolved, so the shadow could not be confirmed with certainty.",
			desc,
		)
	}

	return desc
}

// recommendationFor suggests a corrective action for pair's impactClass.
func recommendationFor(impactClass common.ImpactClass, pair PrecedencePair) string {
	switch impactClass {
	case common.ImpactClassSecurity:
		if pair.AliasBlocked && pair.ValueBlocked {
			return "Check which port the unreadable value stands for, or write it as a number, to confirm whether this deny rule is bypassed; reorder or narrow the covering pass rule if confirmed."
		}

		if pair.AliasBlocked {
			return "Resolve the alias reference and re-run analysis to confirm whether this deny rule is bypassed; reorder or narrow the covering pass rule if confirmed."
		}

		return "Reorder rules so the deny rule takes precedence, or narrow the covering pass rule to exclude this traffic."
	case common.ImpactClassTroubleshooting:
		return "Reorder rules so the intended pass rule takes precedence, or remove the shadowing deny rule if it is no longer needed."
	default: // common.ImpactClassHygiene
		return "Remove the redundant rule to simplify the configuration."
	}
}

// isTerminalDefaultDeny implements the R9 non-finding guard: a terminal
// block-all OR reject-all rule (last rule in its pf evaluation group,
// matching any source and any destination) sitting below specific allows is
// the correct default-deny pattern and is never reported as a shadow,
// regardless of coverage extent. This mirrors the i < len(rules)-1 exemption
// DetectDeadRules already applies to the same pattern, but — unlike
// DetectDeadRules, which is pinned to legacy Block-only byte-for-byte output
// — also recognizes RuleTypeReject: a terminal `reject any->any` below
// specific passes is exactly as legitimate a default-deny pattern as
// `block any->any`, and without this a mainstream reject-based default-deny
// configuration would produce a false-positive Security shadow. A disabled rule
// listed below the deny does not count: the firewall skips it, so the deny is
// still the last rule evaluated.
func isTerminalDefaultDeny(pair PrecedencePair, cfg *common.CommonDevice) bool {
	if !isTerminalDenyRule(pair.Loser.Rule) {
		return false
	}

	for _, r := range slices.Backward(orderedGroupRules(cfg, pair.Interface, pair.Direction)) {
		if r.Index == pair.Loser.Index {
			return true
		}

		if !r.Rule.Disabled {
			return false
		}
	}

	return false
}

// detectAliasBlockedSecurityAdvisories scans every pf evaluation group for
// candidate pairs whose coverage could not be resolved because part of it
// could not be read (coverage's block cause: an alias it could not expand or
// a port value it could not read) and which, had it been read, might have
// been a Security-class shadow (a pass rule possibly defeating a block/reject
// rule). ResolvePrecedence (U5) only returns pairs whose coverage() call
// resolved to CoverFull or CoverPartial, so a pair whose coverage came back
// CoverNone with a block cause is invisible to it. This scan is the only
// place such a pair surfaces, implementing R8's advisory carve-out (the same
// over-report bias GOTCHAS §8.4 documents for NAT-to-WAN correlation). A pair
// whose coverage is CoverIndeterminate because an endpoint is negated, and
// which also holds a part that could not be read, surfaces here too, since
// ResolvePrecedence drops it as well. No pair surfaces when an address side
// proves the two rules disjoint (addressSidesDisjoint), whatever could not be
// read elsewhere.
//
// Pairs whose coverage() call did resolve to CoverFull or CoverPartial with
// AliasBlocked=true are NOT re-derived here — ResolvePrecedence already
// returns those, and buildShadowFinding routes them through the same
// advisory branch via pair.AliasBlocked.
func detectAliasBlockedSecurityAdvisories(cfg *common.CommonDevice) []PrecedencePair {
	groups := buildPrecedenceGroups(cfg)

	var pairs []PrecedencePair

	for _, key := range sortedGroupKeys(groups) {
		ordered := groups[key]

		for i := range ordered {
			for j := i + 1; j < len(ordered); j++ {
				pair, ok := resolveAliasBlockedAdvisoryPair(
					key, ordered[i], ordered[j], cfg.NamedObjects, cfg.Interfaces,
				)
				if ok {
					pairs = append(pairs, pair)
				}
			}
		}
	}

	return pairs
}

// resolveAliasBlockedAdvisoryPair mirrors resolvePair's winner/loser
// derivation (precedence.go, derivePairWinnerLoser) for one candidate
// (earlier, later) pair, but — unlike resolvePair — surfaces the pair even
// when coverage() returns CoverNone, provided it also returns a block cause
// (an alias it could not expand or a port value it could not read) and the
// resulting winner/loser action relationship would be Security. It also
// surfaces a CoverIndeterminate pair with a block cause: negation hides the
// overlap, and the unreadable part keeps it from being ruled out. A
// CoverIndeterminate from negation alone has
// no cause and stays silent, as it does in resolvePair. On either path a pair
// stays silent when an address side is proven disjoint: one rule negates a set
// the other matches only inside, through the same alias or literal networks
// (complementDisjoint), or the two name the same (self) or interface address
// token, one of them negated (sameInterfaceToken). The pair's Extent is set
// to CoverFull: the true extent is unknown (that is precisely what
// "unresolved" means), and
// R8's over-report bias for security correlation prefers the conservative
// (full) framing over silently under-reporting a partial one.
func resolveAliasBlockedAdvisoryPair(
	key precedenceGroupKey,
	earlier, later IndexedRule,
	no common.NamedObjects,
	ifaces []common.Interface,
) (PrecedencePair, bool) {
	wl, cov, cause := derivePairWinnerLoser(earlier, later, no)

	if cause == 0 || (cov != CoverNone && cov != CoverIndeterminate) {
		return PrecedencePair{}, false
	}

	if addressSidesDisjoint(wl.winner.Rule, wl.loser.Rule, no, ifaces) {
		return PrecedencePair{}, false
	}

	if impactClassFor(wl.winner.Rule.Type, wl.loser.Rule.Type) != common.ImpactClassSecurity {
		return PrecedencePair{}, false
	}

	return PrecedencePair{
		Interface:    key.iface,
		Direction:    key.dir,
		Winner:       wl.winner,
		Loser:        wl.loser,
		Extent:       CoverFull,
		AliasBlocked: true,
		ValueBlocked: cause == causeValue,
	}, true
}

// sortShadowFindings orders findings deterministically (GOTCHAS §3.1):
// interface name, then direction, then the shadowed rule's position, then
// the covering rule's position.
func sortShadowFindings(findings []common.ShadowedRuleFinding) {
	slices.SortFunc(findings, func(a, b common.ShadowedRuleFinding) int {
		if c := strings.Compare(a.Interface, b.Interface); c != 0 {
			return c
		}

		if c := strings.Compare(string(a.Direction), string(b.Direction)); c != 0 {
			return c
		}

		if a.RuleIndex != b.RuleIndex {
			return a.RuleIndex - b.RuleIndex
		}

		return a.ShadowedByIndex - b.ShadowedByIndex
	})
}
