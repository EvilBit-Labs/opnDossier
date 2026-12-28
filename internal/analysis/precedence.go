// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package analysis

import (
	"maps"
	"slices"

	common "github.com/EvilBit-Labs/opnDossier/pkg/model"
)

// bucketDirections enumerates the two canonical direction buckets rules are
// grouped into. A rule with Direction == DirectionAny joins both buckets; a
// rule with DirectionIn joins only the "in" bucket; DirectionOut joins only
// the "out" bucket. Iteration order here also fixes the deterministic
// bucket ordering within a given interface (in before out).
var bucketDirections = [2]common.FirewallDirection{common.DirectionIn, common.DirectionOut}

// minGroupSizeForOverlap is the fewest rules a pf evaluation group can hold
// and still have a candidate pair to resolve.
const minGroupSizeForOverlap = 2

// PrecedencePair describes one resolved overlapping pair of firewall rules
// within a single (interface, direction) pf evaluation group: which rule
// wins the shared traffic, which rule is shadowed on it, and how much of the
// loser's match set the winner covers.
//
// Quick and non-quick are mirror images (ADR-0005, KTD-5). Under quick
// (first-match) semantics the earlier-positioned rule in the group wins
// outright when it covers the later rule, so the later rule is the loser.
// Under non-quick (last-match) semantics the later-positioned rule wins the
// overlap, so the earlier rule is the loser. Winner and Loser therefore do
// not correlate with rule-list position in a fixed direction — callers must
// not assume Loser.Index is greater than Winner.Index.
type PrecedencePair struct {
	// Interface is the interface name the evaluation group was built for.
	Interface string
	// Direction is the direction bucket the group was evaluated under
	// (DirectionIn or DirectionOut; a DirectionAny rule joins both buckets
	// and so may appear in a PrecedencePair under either value).
	Direction common.FirewallDirection
	// Winner is the rule that wins the shared traffic under pf evaluation
	// semantics. It is never a disabled rule; see derivePairWinnerLoser.
	Winner IndexedRule
	// Loser is the rule that is shadowed on the overlap — the rule a shadow
	// finding should be reported against. It can be a disabled rule.
	Loser IndexedRule
	// Extent is how much of Loser's match set Winner covers: CoverFull when
	// Loser is shadowed in its entirety, CoverPartial when only the
	// overlapping subset is shadowed. Never CoverNone or CoverIndeterminate;
	// pairs with those coverage results produce no PrecedencePair.
	Extent Coverage
	// AliasBlocked reports that coverage() returned a block cause for this
	// pair: an alias it could not expand or a port value it could not read.
	// It is true whenever ValueBlocked is, and makes the pair the R8
	// advisory: reported with low confidence when it is Security-class and
	// not reported otherwise, so consumers do not have to re-run coverage()
	// themselves.
	AliasBlocked bool

	// ValueBlocked reports that what blocked the comparison was a port value
	// the analysis cannot read, with every alias resolved, so a finding names
	// the value rather than an alias.
	ValueBlocked bool
}

// ResolvePrecedence groups cfg's firewall rules into pf evaluation-order
// groups — by (interface, direction), with floating rules joining the groups
// they apply to (every group when unscoped) in evaluation order — and resolves
// every overlapping pair within each group into its effective PrecedencePair
// per pf quick (first-match) / non-quick (last-match) semantics (ADR-0005,
// KTD-5). Overlap candidacy is decided by the U4 coverage predicate; pairs
// whose coverage is CoverNone or CoverIndeterminate produce no result, and
// neither does a pair a disabled rule would win.
//
// ResolvePrecedence is a pure function of cfg: no shared state, and
// deterministic output order (sorted interface name, then direction bucket,
// then group position). Returns nil for a nil cfg or fewer than two
// firewall rules.
func ResolvePrecedence(cfg *common.CommonDevice) []PrecedencePair {
	if cfg == nil || len(cfg.FirewallRules) < 2 {
		return nil
	}

	groups := buildPrecedenceGroups(cfg)

	var pairs []PrecedencePair

	for _, key := range sortedGroupKeys(groups) {
		pairs = append(pairs, resolveGroup(key, groups[key], cfg.NamedObjects)...)
	}

	return pairs
}

// precedenceGroupKey identifies one (interface, direction-bucket) pf
// evaluation group.
type precedenceGroupKey struct {
	iface string
	dir   common.FirewallDirection
}

// buildPrecedenceGroups partitions cfg's rules into their pf evaluation-order
// groups: for every interface any rule is bound to, and for each direction
// bucket a rule is compatible with, the rules orderedGroupRules selects, in
// the order it gives them. Groups with fewer than two rules are dropped —
// there is nothing to resolve a pair from.
//
// Candidate interface names normally come only from interface-bound rules'
// r.Interfaces. An unscoped floating rule never appears in r.Interfaces, so
// a ruleset of ONLY unscoped floating rules (no interface-bound rules at
// all) would otherwise yield zero candidate interface names — zero groups —
// and a floating-vs-floating shadow would never be evaluated. cfg.Interfaces
// is consulted as a fallback seed for candidate names, but ONLY when an
// unscoped floating rule is actually present in the rules — this scopes the
// fix so a normal interface-bound-only ruleset (the overwhelming common case)
// produces byte-for-byte identical groups to before.
func buildPrecedenceGroups(cfg *common.CommonDevice) map[precedenceGroupKey][]IndexedRule {
	ifaceNames := make(map[string]struct{})

	hasUnscopedFloating := false

	for _, r := range cfg.FirewallRules {
		for _, iface := range r.Interfaces {
			ifaceNames[iface] = struct{}{}
		}

		if isUnscopedFloating(r) {
			hasUnscopedFloating = true
		}
	}

	if hasUnscopedFloating {
		for _, iface := range cfg.Interfaces {
			if iface.Name != "" {
				ifaceNames[iface.Name] = struct{}{}
			}
		}
	}

	groups := make(map[precedenceGroupKey][]IndexedRule, len(ifaceNames)*len(bucketDirections))

	for iface := range ifaceNames {
		for _, bucket := range bucketDirections {
			ordered := orderedGroupRules(cfg, iface, bucket)
			if len(ordered) >= minGroupSizeForOverlap {
				groups[precedenceGroupKey{iface: iface, dir: bucket}] = ordered
			}
		}
	}

	return groups
}

// floatingFirst reports whether cfg's floating rules must be moved ahead of its
// interface rules to put a group in evaluation order. The OPNsense converter
// has already sorted the list into that order, which does not always lead with
// the floating rules: the os-firewall plugin put the filter model's rules ahead
// of every legacy rule (GOTCHAS 3.8). The pfSense converter keeps document
// order, while pfSense compiles floating rules first wherever they sit in
// config.xml (filter.inc rule_arr1). Any device not typed OPNsense gets the
// move, the general pf reading ADR-0005 records. enrich types an untyped device
// as OPNsense before it calls ComputeAnalysis, so such a device gets the move
// only from a direct call into this package.
func floatingFirst(cfg *common.CommonDevice) bool {
	return cfg.DeviceType != common.DeviceTypeOPNsense
}

// orderedGroupRules builds the pf evaluation order for one (iface, bucket)
// group from the rules compatible with bucket that are bound to iface or are
// unscoped floating rules. Where floatingFirst applies, the floating ones come
// first and the rest after them, each in original list order; elsewhere the
// group keeps list order. Either way floating rules stay in list order among
// themselves, scoped or not.
func orderedGroupRules(cfg *common.CommonDevice, iface string, bucket common.FirewallDirection) []IndexedRule {
	moveFloating := floatingFirst(cfg)

	var floating, ordered []IndexedRule

	for i, r := range cfg.FirewallRules {
		applies := isUnscopedFloating(r) || slices.Contains(r.Interfaces, iface)
		if !applies || !ruleInBucket(r.Direction, bucket) {
			continue
		}

		if moveFloating && r.Floating {
			floating = append(floating, IndexedRule{Index: i, Rule: r})
		} else {
			ordered = append(ordered, IndexedRule{Index: i, Rule: r})
		}
	}

	return append(floating, ordered...)
}

// isUnscopedFloating reports whether r is a floating rule with no specific
// interface binding — the class that joins every interface group.
func isUnscopedFloating(r common.FirewallRule) bool {
	return r.Floating && len(r.Interfaces) == 0
}

// ruleInBucket reports whether a rule with direction dir participates in
// the given direction bucket: an exact match, or dir == DirectionAny, which
// participates in both buckets. An empty/unspecified direction is treated as
// inbound — OPNsense/pfSense interface-tab rules omit the <direction> element
// and pf evaluates them as `in`, so the common real-world case (no explicit
// direction) must join the "in" bucket rather than no bucket at all.
func ruleInBucket(dir, bucket common.FirewallDirection) bool {
	return effectiveDirection(dir) == bucket || dir == common.DirectionAny
}

// effectiveDirection maps an unspecified direction to the pf default (inbound)
// for grouping purposes only. It does not mutate the model — the CommonDevice
// rule keeps its original (possibly empty) Direction.
func effectiveDirection(dir common.FirewallDirection) common.FirewallDirection {
	if dir == "" {
		return common.DirectionIn
	}

	return dir
}

// sortedGroupKeys returns groups' keys in deterministic order: interface
// name ascending, then direction bucket in bucketDirections order (in
// before out).
func sortedGroupKeys(groups map[precedenceGroupKey][]IndexedRule) []precedenceGroupKey {
	ifaceSet := make(map[string]struct{}, len(groups))
	for k := range groups {
		ifaceSet[k.iface] = struct{}{}
	}

	keys := make([]precedenceGroupKey, 0, len(groups))

	for _, iface := range slices.Sorted(maps.Keys(ifaceSet)) {
		for _, bucket := range bucketDirections {
			key := precedenceGroupKey{iface: iface, dir: bucket}
			if _, ok := groups[key]; ok {
				keys = append(keys, key)
			}
		}
	}

	return keys
}

// resolveGroup resolves every candidate pair within one ordered rule group
// into its effective PrecedencePair, per pf quick/non-quick evaluation
// semantics (KTD-5). Pairs are considered in group order (i before j);
// pairs whose coverage is CoverNone or CoverIndeterminate are skipped.
func resolveGroup(key precedenceGroupKey, ordered []IndexedRule, no common.NamedObjects) []PrecedencePair {
	var pairs []PrecedencePair

	for i := range ordered {
		for j := i + 1; j < len(ordered); j++ {
			if pair, ok := resolvePair(key, ordered[i], ordered[j], no); ok {
				pairs = append(pairs, pair)
			}
		}
	}

	return pairs
}

// resolvePair resolves one candidate pair — earlier and later by group
// position — into its effective PrecedencePair, or reports ok=false when
// the pair's coverage is CoverNone or CoverIndeterminate. See
// derivePairWinnerLoser for the winner/loser derivation rules.
func resolvePair(key precedenceGroupKey, earlier, later IndexedRule, no common.NamedObjects) (PrecedencePair, bool) {
	wl, cov, cause := derivePairWinnerLoser(earlier, later, no)

	if cov != CoverFull && cov != CoverPartial {
		return PrecedencePair{}, false
	}

	return PrecedencePair{
		Interface:    key.iface,
		Direction:    key.dir,
		Winner:       wl.winner,
		Loser:        wl.loser,
		Extent:       cov,
		AliasBlocked: cause != 0,
		ValueBlocked: cause == causeValue,
	}, true
}

// pairWinnerLoser bundles a candidate pair's winner and loser rules.
// Returning this as a single value (rather than two same-typed IndexedRule
// results) avoids the gocritic unnamedResult / nonamedreturns tension that
// two same-typed named returns would create (mirrors shadowSeverity in
// shadow.go for the same reason).
type pairWinnerLoser struct {
	winner, loser IndexedRule
}

// derivePairWinnerLoser resolves earlier and later's winner/loser and
// coverage for one candidate pair. The decision is keyed solely off
// earlier's own Quick flag (ADR-0005): quick earlier rule ⇒ first-match,
// earlier wins outright when it covers later, so later is the loser — the
// coverage question is "does earlier cover later". Non-quick earlier rule ⇒
// last-match, whatever later covers of earlier wins the overlap, so earlier
// is the loser — the coverage question flips to "does later cover earlier".
// later's own Quick flag plays no part in this decision: a non-quick
// earlier rule never stops evaluation, so any later matching rule — quick
// or not — supersedes it for the overlapping traffic.
//
// Rule.Disabled means the firewall does not load the rule. Each vendor has its
// own test, which its converter applies: pfSense skips a rule on isset()
// (filter.inc L3256, L4267), and OPNsense compiles one to a comment on !empty()
// (Rule.php parseIsComment). A disabled winner therefore takes nothing from the
// other rule, and the pair resolves to CoverNone with no alias signal. A
// disabled loser keeps its pair: it is staged, not dead (GOTCHAS 23.2), and it
// would still lose if it were enabled.
func derivePairWinnerLoser(
	earlier, later IndexedRule,
	no common.NamedObjects,
) (pairWinnerLoser, Coverage, blockCause) {
	var (
		cov   Coverage
		cause blockCause
		wl    pairWinnerLoser
	)

	if earlier.Rule.Quick {
		cov, cause = coverage(earlier.Rule, later.Rule, no)
		wl = pairWinnerLoser{winner: earlier, loser: later}
	} else {
		cov, cause = coverage(later.Rule, earlier.Rule, no)
		wl = pairWinnerLoser{winner: later, loser: earlier}
	}

	if wl.winner.Rule.Disabled {
		return wl, CoverNone, 0
	}

	return wl, cov, cause
}
