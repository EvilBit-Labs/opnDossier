// Copyright The opnDossier Authors
// SPDX-License-Identifier: Apache-2.0

package sanitizer

import (
	"fmt"
	"slices"
	"sort"
	"testing"
)

// Test constants for expected redaction values.
//
//nolint:gosec // G101: expected redaction marker used in tests, not a real credential.
const expectedRedactedPassValue = "[REDACTED-PASSWORD]"

const (
	expectedRedactedPublicIP1  = "[REDACTED-PUBLIC-IP-1]"
	expectedRedactedPrivateIP1 = "[REDACTED-PRIVATE-IP-1]"
	expectedMappedHostname1    = "host-001.example.com"
	expectedMappedEmail1       = "user1@example.com"
	testBase64PubKey           = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
)

// ValidModes returns the supported sanitization modes (aggressive, moderate,
// minimal) in order from most to least aggressive.
//
// Moved here from rules.go: no production caller reaches it (the CLI mode
// flag is validated by IsValidMode, not by enumerating ValidModes), but it is
// the standard iteration helper this package's own tests use to run an
// assertion across every mode. Declaring it in a _test.go file keeps it out
// of the shipped binary while still attaching it to every test in this
// package -- see docs/development/standards.md's guidance to place a shared
// helper in a _test.go file when its only callers are tests in its own
// package.
func ValidModes() []Mode {
	return []Mode{ModeAggressive, ModeModerate, ModeMinimal}
}

func TestValidModes(t *testing.T) {
	modes := ValidModes()
	if len(modes) != 3 {
		t.Errorf("ValidModes() returned %d modes, want 3", len(modes))
	}

	expected := map[Mode]bool{
		ModeAggressive: false,
		ModeModerate:   false,
		ModeMinimal:    false,
	}
	for _, m := range modes {
		expected[m] = true
	}
	for m, found := range expected {
		if !found {
			t.Errorf("ValidModes() missing mode %q", m)
		}
	}
}

func TestIsValidMode(t *testing.T) {
	tests := []struct {
		mode string
		want bool
	}{
		{"aggressive", true},
		{"moderate", true},
		{"minimal", true},
		{"invalid", false},
		{"", false},
		{"AGGRESSIVE", false}, // case sensitive
	}

	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			if got := IsValidMode(tt.mode); got != tt.want {
				t.Errorf("IsValidMode(%q) = %v, want %v", tt.mode, got, tt.want)
			}
		})
	}
}

func TestNewRuleEngine(t *testing.T) {
	engine := NewRuleEngine(ModeAggressive)
	if engine == nil {
		t.Fatal("NewRuleEngine() returned nil")
	}
	if engine.mode != ModeAggressive {
		t.Errorf("engine.mode = %q, want %q", engine.mode, ModeAggressive)
	}
	if engine.mapper == nil {
		t.Error("engine.mapper is nil")
	}
	if len(engine.rules) == 0 {
		t.Error("engine.rules is empty")
	}
}

func TestShouldRedactField_Password(t *testing.T) {
	tests := []struct {
		mode      Mode
		fieldName string
		want      bool
	}{
		{ModeAggressive, "password", true},
		{ModeModerate, "password", true},
		{ModeMinimal, "password", true},
		{ModeAggressive, "userPassword", true},
		{ModeAggressive, "Password", true},
		{ModeAggressive, "passwd", true},
		{ModeAggressive, "description", false},
	}

	for _, tt := range tests {
		t.Run(string(tt.mode)+"_"+tt.fieldName, func(t *testing.T) {
			engine := NewRuleEngine(tt.mode)
			got, _ := engine.ShouldRedactField(tt.fieldName)
			if got != tt.want {
				t.Errorf("ShouldRedactField(%q) = %v, want %v", tt.fieldName, got, tt.want)
			}
		})
	}
}

func TestShouldRedactField_AuthServer(t *testing.T) {
	tests := []struct {
		mode      Mode
		fieldName string
		want      bool
	}{
		{ModeAggressive, "opnsense.system.authserver.name", true},
		{ModeModerate, "opnsense.system.authserver.host", true},
		{ModeMinimal, "opnsense.system.authserver.ldap_bindpw", true},
		{ModeMinimal, "opnsense.system.authserver.ldap_basedn", true},
		{ModeMinimal, "name", false},
		{ModeMinimal, "opnsense.system.user.name", false},
	}

	for _, tt := range tests {
		t.Run(string(tt.mode)+"_"+tt.fieldName, func(t *testing.T) {
			engine := NewRuleEngine(tt.mode)
			got, _ := engine.ShouldRedactField(tt.fieldName)
			if got != tt.want {
				t.Errorf("ShouldRedactField(%q) = %v, want %v", tt.fieldName, got, tt.want)
			}
		})
	}
}

func TestShouldRedactField_Secret(t *testing.T) {
	engine := NewRuleEngine(ModeMinimal)

	secretFields := []string{"secret", "token", "apikey", "api_key", "authkey", "setupkey", "setup_key", "setup-key"}
	for _, field := range secretFields {
		should, rule := engine.ShouldRedactField(field)
		if !should {
			t.Errorf("ShouldRedactField(%q) = false, want true", field)
		}
		if rule.Name != "secret" {
			t.Errorf("ShouldRedactField(%q) matched rule %q, want secret", field, rule.Name)
		}
	}
}

func TestShouldRedactField_PSK(t *testing.T) {
	engine := NewRuleEngine(ModeMinimal)

	pskFields := []string{"psk", "ipsecpsk", "presharedkey", "pre-shared-key"}
	for _, field := range pskFields {
		should, _ := engine.ShouldRedactField(field)
		if !should {
			t.Errorf("ShouldRedactField(%q) = false, want true", field)
		}
	}
}

func TestShouldRedactValue_PublicIP(t *testing.T) {
	tests := []struct {
		mode  Mode
		value string
		want  bool
	}{
		{ModeAggressive, "8.8.8.8", true},
		{ModeModerate, "8.8.8.8", true},
		{ModeMinimal, "8.8.8.8", false},       // Public IPs not redacted in minimal
		{ModeAggressive, "192.168.1.1", true}, // Private IP in aggressive
		{ModeModerate, "192.168.1.1", false},  // Private IP not in moderate
	}

	for _, tt := range tests {
		t.Run(string(tt.mode)+"_"+tt.value, func(t *testing.T) {
			engine := NewRuleEngine(tt.mode)
			got, _ := engine.ShouldRedactValue("someField", tt.value)
			if got != tt.want {
				t.Errorf("ShouldRedactValue(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}

func TestShouldRedactValue_MAC(t *testing.T) {
	tests := []struct {
		mode  Mode
		value string
		want  bool
	}{
		{ModeAggressive, "00:11:22:33:44:55", true},
		{ModeModerate, "00:11:22:33:44:55", true},
		{ModeMinimal, "00:11:22:33:44:55", false},
	}

	for _, tt := range tests {
		t.Run(string(tt.mode)+"_"+tt.value, func(t *testing.T) {
			engine := NewRuleEngine(tt.mode)
			got, _ := engine.ShouldRedactValue("macaddr", tt.value)
			if got != tt.want {
				t.Errorf("ShouldRedactValue(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}

func TestShouldRedactValue_Email(t *testing.T) {
	tests := []struct {
		mode  Mode
		value string
		want  bool
	}{
		{ModeAggressive, "admin@company.com", true},
		{ModeModerate, "admin@company.com", true},
		{ModeMinimal, "admin@company.com", false},
	}

	for _, tt := range tests {
		t.Run(string(tt.mode)+"_"+tt.value, func(t *testing.T) {
			engine := NewRuleEngine(tt.mode)
			got, _ := engine.ShouldRedactValue("contact", tt.value)
			if got != tt.want {
				t.Errorf("ShouldRedactValue(%q) = %v, want %v", tt.value, got, tt.want)
			}
		})
	}
}

func TestRedact_Password(t *testing.T) {
	engine := NewRuleEngine(ModeMinimal)
	result := engine.Redact("password", "supersecret123")
	if result != expectedRedactedPassValue {
		t.Errorf("Redact password = %q, want %q", result, expectedRedactedPassValue)
	}
}

func TestRedact_AuthServerBindPassword(t *testing.T) {
	engine := NewRuleEngine(ModeMinimal)

	result := engine.Redact("opnsense.system.authserver.ldap_bindpw", "supersecret123")
	if result != expectedAuthServerBindPW1 {
		t.Errorf("Redact authserver ldap_bindpw = %q, want %q", result, expectedAuthServerBindPW1)
	}
}

func TestRedact_Secret(t *testing.T) {
	engine := NewRuleEngine(ModeMinimal)
	result := engine.Redact("apikey", "sk-abc123xyz")
	if result != redactedSecretValue {
		t.Errorf("Redact apikey = %q, want %q", result, redactedSecretValue)
	}
}

func TestRedact_PSK(t *testing.T) {
	engine := NewRuleEngine(ModeMinimal)
	result := engine.Redact("ipsecpsk", "mypresharedkey")
	if result != "[REDACTED-PSK]" {
		t.Errorf("Redact psk = %q, want %q", result, "[REDACTED-PSK]")
	}
}

func TestRedact_PublicIP(t *testing.T) {
	engine := NewRuleEngine(ModeAggressive)

	result := engine.Redact("gateway", "8.8.8.8")
	if result != expectedRedactedPublicIP1 {
		t.Errorf("Redact public IP = %q, want %q", result, expectedRedactedPublicIP1)
	}

	// Same IP should get same redaction
	result2 := engine.Redact("dns", "8.8.8.8")
	if result2 != result {
		t.Errorf("Redact same IP = %q, want %q", result2, result)
	}
}

func TestRedact_PrivateIP(t *testing.T) {
	engine := NewRuleEngine(ModeAggressive)

	result := engine.Redact("lan_ip", "192.168.1.1")
	if result != expectedRedactedPrivateIP1 {
		t.Errorf("Redact private IP = %q, want %q", result, expectedRedactedPrivateIP1)
	}
}

func TestRedact_MAC(t *testing.T) {
	engine := NewRuleEngine(ModeAggressive)

	result := engine.Redact("hwaddr", "00:11:22:33:44:55")
	if result != "XX:XX:XX:XX:XX:01" {
		t.Errorf("Redact MAC = %q, want %q", result, "XX:XX:XX:XX:XX:01")
	}
}

func TestRedact_Email(t *testing.T) {
	engine := NewRuleEngine(ModeAggressive)

	result := engine.Redact("contact", "admin@company.com")
	if result != expectedMappedEmail1 {
		t.Errorf("Redact email = %q, want %q", result, expectedMappedEmail1)
	}
}

func TestRedact_Hostname(t *testing.T) {
	engine := NewRuleEngine(ModeAggressive)

	result := engine.Redact("fqdn", "firewall.company.local")
	if result != expectedMappedHostname1 {
		t.Errorf("Redact hostname = %q, want %q", result, expectedMappedHostname1)
	}
}

func TestRedact_Username_SystemUser(t *testing.T) {
	engine := NewRuleEngine(ModeAggressive)

	// System users should not be redacted
	systemUsers := []string{"root", "admin", "nobody", "www", "opnsense"}
	for _, user := range systemUsers {
		result := engine.Redact("username", user)
		if result != user {
			t.Errorf("Redact system user %q = %q, want unchanged", user, result)
		}
	}
}

func TestRedact_Username_NonSystem(t *testing.T) {
	engine := NewRuleEngine(ModeAggressive)

	result := engine.Redact("username", "jsmith")
	if result != "user-001" {
		t.Errorf("Redact username = %q, want %q", result, "user-001")
	}
}

func TestRedact_NoRedaction(t *testing.T) {
	engine := NewRuleEngine(ModeMinimal)

	// In minimal mode, hostnames should not be redacted
	result := engine.Redact("servername", "firewall.company.local")
	if result != "firewall.company.local" {
		t.Errorf("Redact in minimal mode = %q, want unchanged", result)
	}
}

func TestRedact_AuthServerConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		field string
		value string
		want  string
	}{
		{"opnsense.system.authserver.name", "corp-ldap", expectedAuthServerName1},
		{"opnsense.system.authserver.host", "ldap.corp.example.com", expectedAuthServerHost1},
		{"opnsense.system.authserver.ldap_port", "636", expectedAuthServerPort1},
		{"opnsense.system.authserver.ldap_basedn", "dc=corp,dc=example,dc=com", expectedAuthServerBaseDN1},
		{"opnsense.system.authserver.ldap_authcn", "cn=users,dc=corp,dc=example,dc=com", expectedAuthServerAuthCN1},
		{
			"opnsense.system.authserver.ldap_extended_query",
			"(|(memberOf=cn=admins,ou=groups,dc=corp,dc=example,dc=com))",
			expectedAuthServerExtendedQuery1,
		},
		{"opnsense.system.authserver.ldap_attr_user", "uid", expectedAuthServerAttrUser1},
		{
			"opnsense.system.authserver.ldap_binddn",
			"cn=svc_bind,ou=svc,dc=corp,dc=example,dc=com",
			expectedAuthServerBindDN1,
		},
		{"opnsense.system.authserver.ldap_bindpw", "supersecret123", expectedAuthServerBindPW1},
		{
			"opnsense.system.authserver.ldap_sync_memberof_groups",
			"cn=sync-members,ou=groups,dc=corp,dc=example,dc=com",
			expectedAuthServerSyncMemberOfGroups1,
		},
		{
			"opnsense.system.authserver.ldap_sync_default_groups",
			"cn=defaults,ou=groups,dc=corp,dc=example,dc=com",
			expectedAuthServerSyncDefaultGroups1,
		},
	}

	for _, mode := range ValidModes() {
		for _, tt := range tests {
			t.Run(fmt.Sprintf("%s/%s", mode, tt.field), func(t *testing.T) {
				t.Parallel()

				engine := NewRuleEngine(mode)
				result := engine.Redact(tt.field, tt.value)
				if result != tt.want {
					t.Errorf("mode=%q Redact(%q) = %q, want %q", mode, tt.field, result, tt.want)
				}
			})
		}
	}
}

// TestRuleEngine_ActiveRuleCountPerMode pins the exact set of rules active
// per mode, using direct access to engine.rules and ruleActiveForMode
// (white-box, since this file is package sanitizer). Replaces the former
// TestGetActiveRules, which called the now-removed GetActiveRules()
// accessor (no production caller — every real caller iterates the rules
// internally via ShouldRedactField/ShouldRedactValue).
//
// The set invariant is real production-logic coverage: it is the guard
// that catches a rule's Modes field being edited such that the rule
// silently drops out of a mode (under-count) or is wrongly added to a mode
// (over-count) without any single test noticing, since
// mode_monotonicity_test.go only pins the relative
// aggressive-is-a-superset-of-moderate invariant, not the membership of any
// mode. A floor assertion (active >= N) only catches the under-count
// direction; comparing the exact name set catches both.
func TestRuleEngine_ActiveRuleCountPerMode(t *testing.T) {
	tests := []struct {
		mode          Mode
		expectedNames []string
	}{
		{
			ModeAggressive,
			[]string{
				"authserver_config", "certificate", "cloud_identifier", "email", "endpoint",
				"hostname", "ip_address_field", "mac_address", "password", "private_ip_aggressive",
				"private_key", "psk", "public_ip", "public_key", "secret", "snmp_community",
				"ssh_authorized_keys", "subnet_field", "username",
			},
		},
		{
			ModeModerate,
			[]string{
				"authserver_config", "email", "mac_address", "password", "private_key",
				"psk", "public_ip", "secret", "snmp_community", "ssh_authorized_keys",
			},
		},
		{
			ModeMinimal,
			[]string{
				"authserver_config", "password", "private_key", "psk",
				"secret", "snmp_community", "ssh_authorized_keys",
			},
		},
	}

	for _, tt := range tests {
		t.Run(string(tt.mode), func(t *testing.T) {
			engine := NewRuleEngine(tt.mode)

			var activeNames []string
			for i := range engine.rules {
				if engine.ruleActiveForMode(&engine.rules[i]) {
					activeNames = append(activeNames, engine.rules[i].Name)
				}
			}
			sort.Strings(activeNames)

			expected := slices.Clone(tt.expectedNames)
			sort.Strings(expected)

			if !slices.Equal(activeNames, expected) {
				t.Errorf("active rule names = %v, want %v", activeNames, expected)
			}
		})
	}
}

// TestRuleEngine_MapperIsUsedForRedaction verifies that the RuleEngine's
// mapper field (set directly here since RuleEngine is white-box tested in
// this package) is what actually drives Redact's output, not some other
// path. Replaces the former SetMapper-based test: SetMapper had no
// production caller (every real caller uses the mapper NewRuleEngine
// creates), so it was removed in favor of direct field assignment here.
func TestRuleEngine_MapperIsUsedForRedaction(t *testing.T) {
	engine := NewRuleEngine(ModeAggressive)
	customMapper := NewMapper()

	// Pre-populate custom mapper
	customMapper.MapPublicIP("1.2.3.4")

	engine.mapper = customMapper

	if engine.GetMapper() != customMapper {
		t.Error("engine.mapper assignment did not update GetMapper()'s return value")
	}

	// Verify the pre-populated mapping is used
	result := engine.Redact("ip", "1.2.3.4")
	if result != expectedRedactedPublicIP1 {
		t.Errorf("Custom mapper not used, got %q", result)
	}
}

func TestFieldNameMatches_SubstringIgnoreCase(t *testing.T) {
	tests := []struct {
		fieldName string
		pattern   string
		want      bool
	}{
		{"password", "pass", true},
		{"PASSWORD", "pass", true},
		{"userPassword", "password", true},
		{"hostname", "pass", false},
		{"", "pass", false},
		{"password", "", true},
	}

	for _, tt := range tests {
		t.Run(tt.fieldName+"_"+tt.pattern, func(t *testing.T) {
			if got := fieldNameMatches(tt.fieldName, tt.pattern); got != tt.want {
				t.Errorf("fieldNameMatches(%q, %q) = %v, want %v", tt.fieldName, tt.pattern, got, tt.want)
			}
		})
	}
}

func TestRedact_IPAddressField_NonIPValue(t *testing.T) {
	t.Parallel()

	engine := NewRuleEngine(ModeAggressive)

	// "from" matches the ip_address_field rule's FieldPatterns,
	// but non-IP values must pass through unchanged.
	nonIPValues := []string{"any", "lan", "10:00", "dhcp", ""}
	for _, val := range nonIPValues {
		result := engine.Redact("from", val)
		if result != val {
			t.Errorf("Redact('from', %q) = %q, want unchanged", val, result)
		}
	}

	// "to" field with a non-IP value
	result := engine.Redact("to", "wan")
	if result != "wan" {
		t.Errorf("Redact('to', %q) = %q, want unchanged", "wan", result)
	}
}

func TestRedact_IPAddressField_IPValue(t *testing.T) {
	t.Parallel()

	engine := NewRuleEngine(ModeAggressive)

	// "from" field with a real IP should still be redacted
	result := engine.Redact("from", "192.168.1.100")
	if result == "192.168.1.100" {
		t.Error("Redact('from', '192.168.1.100') should redact a private IP")
	}

	result = engine.Redact("to", "8.8.8.8")
	if result == "8.8.8.8" {
		t.Error("Redact('to', '8.8.8.8') should redact a public IP")
	}
}

func TestRedact_Hostname_EmailValue(t *testing.T) {
	t.Parallel()

	engine := NewRuleEngine(ModeAggressive)

	// A hostname-named field containing an email should use email mapping, not hostname mapping
	result := engine.Redact("hostname", "admin@company.com")
	if result == "admin@company.com" {
		t.Error("Redact('hostname', email) should redact the email")
	}
	// Verify it was mapped as an email (user<N>@example.com), not a hostname (host-<N>.example.com)
	if result != expectedMappedEmail1 {
		t.Errorf("Redact('hostname', email) = %q, want email-style mapping 'user1@example.com'", result)
	}
}

func TestRedact_Hostname_NonEmailValue(t *testing.T) {
	t.Parallel()

	engine := NewRuleEngine(ModeAggressive)

	// A hostname-named field with a regular hostname should still use hostname mapping
	result := engine.Redact("hostname", "fw.corp.local")
	if result == "fw.corp.local" {
		t.Error("Redact('hostname', FQDN) should redact the hostname")
	}
	if result != expectedMappedHostname1 {
		t.Errorf("Redact('hostname', FQDN) = %q, want 'host-001.example.com'", result)
	}
}

func BenchmarkShouldRedactField(b *testing.B) {
	engine := NewRuleEngine(ModeAggressive)

	// Realistic mix: some fields match, some don't.
	fields := []string{
		"password",
		"description",
		"hostname",
		"ipaddr",
		"enabled",
		"opnsense.system.authserver.ldap_bindpw",
		"interface",
		"apikey",
		"gateway",
		"username",
		"protocol",
		"subnet",
		"certificate",
		"value",
		"bcrypt-hash",
		"name",
		"from",
		"timeout",
		"mac",
		"email",
	}

	b.ResetTimer()
	for b.Loop() {
		for _, f := range fields {
			engine.ShouldRedactField(f)
		}
	}
}

func BenchmarkFieldNameMatches(b *testing.B) {
	// Pre-lowercased patterns as they would be in the engine.
	benchCases := []struct {
		fieldName string
		pattern   string
	}{
		{"password", "pass"},
		{"UserPassword", "password"},
		{"description", "secret"},
		{"hostname", "hostname"},
		{"ipaddr", "ipaddr"},
		{"key", "key"},       // exact match path
		{"monkeybar", "key"}, // exact match, no match
		{"from", "from"},     // exact match path
		{"timeout", "from"},  // exact match, no match
		{"bcrypt-hash", "bcrypt-hash"},
	}

	b.ResetTimer()
	for b.Loop() {
		for _, bc := range benchCases {
			fieldNameMatches(bc.fieldName, bc.pattern)
		}
	}
}

func TestIsSystemUser(t *testing.T) {
	tests := []struct {
		username string
		want     bool
	}{
		{"root", true},
		{"admin", true},
		{"nobody", true},
		{"opnsense", true},
		{"ROOT", true}, // Case insensitive
		{"jsmith", false},
		{"johndoe", false},
	}

	for _, tt := range tests {
		t.Run(tt.username, func(t *testing.T) {
			if got := isSystemUser(tt.username); got != tt.want {
				t.Errorf("isSystemUser(%q) = %v, want %v", tt.username, got, tt.want)
			}
		})
	}
}

// TestShouldRedact_ReturnsValueNotPointer_MutationSafety pins the mutation-
// safety contract: ShouldRedactField and ShouldRedactValue return Rule by
// value, so callers cannot reach through a shared pointer and mutate the
// package-level cache that cachedBuiltinRules() returns. Without this, any
// stray assignment to a returned rule's fields (e.g., rule.Name = "x") would
// silently reconfigure redaction for every RuleEngine in the process and
// could race under concurrent audits.
func TestShouldRedact_ReturnsValueNotPointer_MutationSafety(t *testing.T) {
	t.Parallel()

	// Two independent engines share the same cached rule backing.
	e1 := NewRuleEngine(ModeAggressive)
	e2 := NewRuleEngine(ModeAggressive)

	should1, rule1 := e1.ShouldRedactField("password")
	if !should1 || rule1.Name == "" {
		t.Fatalf("precondition failed: ShouldRedactField(\"password\") = (%v, %q)", should1, rule1.Name)
	}
	originalName := rule1.Name

	// Attempt to mutate the returned value. With value semantics this is a
	// local change that cannot reach the cache.
	rule1.Name = "mutated-by-caller"

	// Second engine should still see the original name.
	_, rule2 := e2.ShouldRedactField("password")
	if rule2.Name != originalName {
		t.Errorf("cache was corrupted across engines: got %q, want %q", rule2.Name, originalName)
	}

	// And a subsequent lookup on the same engine also returns the original.
	_, rule3 := e1.ShouldRedactField("password")
	if rule3.Name != originalName {
		t.Errorf("cache was corrupted within engine: got %q, want %q", rule3.Name, originalName)
	}
}
