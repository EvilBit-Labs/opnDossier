# opnDossier v1.10.0: the services the firewall actually runs

v1.9.0 made opnDossier read the firewall rules the way the firewall loads them. v1.10.0 does the same for the services around them. On OPNsense, the SNMP agent, remote logging, dnsmasq and Unbound each moved into an MVC model that opnDossier did not read, so a current config reported Unbound as off, no remote log target, no dnsmasq DHCP scopes and an SNMP agent that no release has started since 18.7. On pfSense, SSH read as off on every config the GUI writes. None of this produced a warning, and each misread decided compliance controls in one direction or the other.

The rest of the release closes cases where a control passed on a setting that proves nothing: a self-signed web GUI certificate, the firmware model version, a loopback interface counted as a network zone, a second uplink read as LAN-only, and a firewall with packet filtering turned off.

## Breaking changes

None under the policy in [`docs/development/public-api.md`](./docs/development/public-api.md): the `pkg/model` API snapshot only gained things, which is why this release is v1.10.0.

- `model.SNMPConfig` gains `enabled`, `listenAddresses`, `users` and the method `IsEnabled()`; `model.SNMPUser` is new. An SNMPv3-only agent has no community, so test `IsEnabled()` rather than `ROCommunity`. ([#1010](https://github.com/EvilBit-Labs/opnDossier/pull/1010))
- `model.SyslogConfig` gains `destinations`; `model.SyslogDestination` is new. ([#1014](https://github.com/EvilBit-Labs/opnDossier/pull/1014))
- `model.DHCPScope` gains `subnet` and `rangeV6`, and `DHCPSourceDnsmasq` joins the DHCP sources. `model.DNSMasqConfig` gains `dnssec` and `port`, and a domain override gains `port` and `sourceIp`. ([#1012](https://github.com/EvilBit-Labs/opnDossier/pull/1012))
- `model.System` gains `packetFilterDisabled`, and `model.WebGUI` gains `noAntiLockout` and `noDnsRebindCheck`. ([#1004](https://github.com/EvilBit-Labs/opnDossier/pull/1004), [#1007](https://github.com/EvilBit-Labs/opnDossier/pull/1007))

`pkg/schema` is public but follows the vendor, and several of its types change here to match what the firewalls write. If you unmarshal `config.xml` through these types yourself, review the following.

- `pfsense.System.SSH` is the new `pfsense.SSHConfig`, whose switch is `Enable *string` bound to `<enable>`, where the reused `opnsense.SSHConfig` had `Enabled BoolFlag` bound to `<enabled>`. `Enabled *string` remains only so the converter can warn about it. `pfsense.System.EnableSSHD` binds the pre-18.9 switch. Migration: replace `bool(doc.System.SSH.Enabled)` with `doc.System.SSH.Enable != nil || doc.System.EnableSSHD != nil`; a config older than version 18.9 carries only `<enablesshd>`, and pfSense stops reading that element from 18.9 on. ([#1045](https://github.com/EvilBit-Labs/opnDossier/pull/1045), [#1065](https://github.com/EvilBit-Labs/opnDossier/pull/1065))
- `opnsense.DNSMasq` binds `<hosts>` and `<domainoverrides>` as OPNsense repeats them, directly under `<dnsmasq>`, and `Enable` is a `*string`. ([#1012](https://github.com/EvilBit-Labs/opnDossier/pull/1012), [#1043](https://github.com/EvilBit-Labs/opnDossier/pull/1043))
- New bindings for `<OPNsense><netsnmp>`, `<OPNsense><Syslog>`, the Dnsmasq model's DHCP ranges and reservations, and the Unbound model's `<general>` and `<advanced>`. `<system><disablefilter>` is a `*string` on both vendors. ([#1004](https://github.com/EvilBit-Labs/opnDossier/pull/1004), [#1007](https://github.com/EvilBit-Labs/opnDossier/pull/1007), [#1010](https://github.com/EvilBit-Labs/opnDossier/pull/1010), [#1014](https://github.com/EvilBit-Labs/opnDossier/pull/1014))

Three output surfaces change in ways a consumer can depend on.

- `system.firmware.version` is no longer filled on either vendor. It held the OPNsense Firmware model version (`1.0.1`) or the pfSense config format version (`23.09`), never the installed release, which `config.xml` does not record. The top-level `version` still holds the pfSense config version. ([#1020](https://github.com/EvilBit-Labs/opnDossier/pull/1020))
- The "Audit Metadata" section of the markdown, text, HTML and terminal audit report renders structured values as labeled subsections instead of Go struct syntax. JSON and YAML are unchanged. ([#993](https://github.com/EvilBit-Labs/opnDossier/pull/993))
- The GitHub Action's default `version:` input is `v1.10.0`. Re-pin your `uses:` lines.

## Added

**`diff` reports service setting changes.** `diff` printed nothing when SNMP, syslog, Unbound, dnsmasq, web GUI or SSH settings changed. It now reports one entry per changed field, rated by direction where the change decides a compliance control: turning an SNMP agent or the SSH daemon on is medium, losing a remote log target is medium, an SNMP community change shows only `[set]`. The ratings are tabled in the [diff guide](./docs/user-guide/commands/diff.md). `diff` also reports `<disablefilter>`, the anti-lockout switch and the global NAT reflection flag. Fixes [#1041](https://github.com/EvilBit-Labs/opnDossier/issues/1041). ([#1054](https://github.com/EvilBit-Labs/opnDossier/pull/1054), [#1065](https://github.com/EvilBit-Labs/opnDossier/pull/1065))

## Fixed

**pfSense SSH read as off on every config.** pfSense turns SSH on with `<ssh><enable>enabled</enable></ssh>` and tests it for presence; configs older than version 18.9 keep the switch as `<enablesshd>`. The pfSense schema bound the OPNsense element `<enabled>`, so red mode never listed SSH, a WAN-exposed SSH daemon produced no finding, and `SANS-FW-015` failed on firewalls running SSH and no telnet. Both elements are read now, with any body. An `<ssh><enabled>` alone reads off, as pfSense ignores it, with a conversion warning; so does an `<enablesshd>` on a config new enough that pfSense no longer reads it, which still reads on. The statistics list "SSH Daemon" on the switch rather than on a login group being set, and the security score gives its SSH points for SSH being off or limited to a login group. Fixes [#1044](https://github.com/EvilBit-Labs/opnDossier/issues/1044). ([#1045](https://github.com/EvilBit-Labs/opnDossier/pull/1045), [#1065](https://github.com/EvilBit-Labs/opnDossier/pull/1065))

**The OPNsense SNMP agent was read from an element no release reads.** opnDossier reported the legacy `<snmpd>` block, which factory defaults wrote up to 25.7 with `rocommunity` `public` and which nothing has started an agent from since 18.7. The real agent, the os-net-snmp plugin, keeps its settings under `<OPNsense><netsnmp>`. So a net-snmp agent answering `public` on WAN passed `FIREWALL-045`, `FIREWALL-046` and STIG `V-206690`, while a firewall with no agent failed all three. The plugin's model is read now, including listen addresses and SNMPv3 users, and a legacy block counts only when it carries `<enable>`. An agent bound only to loopback is not reported as exposed unless a port forward can reach it. Fixes [#1008](https://github.com/EvilBit-Labs/opnDossier/issues/1008), [#1009](https://github.com/EvilBit-Labs/opnDossier/issues/1009). ([#1010](https://github.com/EvilBit-Labs/opnDossier/pull/1010))

**OPNsense remote logging was read from keys 20.1 stopped reading.** From 20.1 OPNsense forwards logs only to the destinations of the Syslog model, and from 24.7 reads retention from it. A config upgraded from 19.7 kept its old `<syslog><remoteserver>` and passed `FIREWALL-039`, `FIREWALL-041`, `SANS-FW-004` and STIG `V-206678` to `V-206681` with no remote target, while a config with a working destination failed them. Destinations are read from the model, filter logging is decided from what filterlog actually writes, and every destination is listed in `syslog.destinations`. Fixes [#1013](https://github.com/EvilBit-Labs/opnDossier/issues/1013). ([#1014](https://github.com/EvilBit-Labs/opnDossier/pull/1014))

**dnsmasq on OPNsense matched no shape OPNsense writes.** Since 25.7 the factory default serves LAN DHCP from dnsmasq and has no `<dhcpd>`, so such a config converted to no DHCP at all; host overrides decoded as empty entries and domain overrides were never read. Each dnsmasq DHCP range is now a `dhcp[]` scope with `source: dnsmasq`, reservations become static leases, overrides are read in both the model and legacy forms, and DNSSEC and the listen port are carried. A legacy `<enable>0</enable>` is a running resolver up to 25.1.1 and is read as one. Fixes [#1011](https://github.com/EvilBit-Labs/opnDossier/issues/1011), [#1040](https://github.com/EvilBit-Labs/opnDossier/issues/1040). ([#1012](https://github.com/EvilBit-Labs/opnDossier/pull/1012), [#1043](https://github.com/EvilBit-Labs/opnDossier/pull/1043))

**Unbound read as disabled on every config written since OPNsense 23.7.** Model migrations moved `enable`, `dnssec` and `dnssecstripped` out of `<unbound>`, so `FIREWALL-058` failed with DNSSEC on and `FIREWALL-007` read unknown. The store is now chosen by model version, as the firewall does. "Disable DNS Rebinding Checks" is read on both vendors, so `FIREWALL-007` no longer passes with rebind filtering off. STIG `V-206690` no longer fails on "Harden DNSSEC Data", which it had read as the opposite of what it does. Fixes [#1005](https://github.com/EvilBit-Labs/opnDossier/issues/1005), [#1006](https://github.com/EvilBit-Labs/opnDossier/issues/1006). ([#1007](https://github.com/EvilBit-Labs/opnDossier/pull/1007))

**Disabled packet filtering and the anti-lockout rule were not read.** `<system><disablefilter>` makes both vendors turn pf off before any ruleset loads, and opnDossier went on passing rule controls. It now raises a critical finding, fails the controls whose pass means pf restricts, inspects, logs or translates traffic, and marks every management service WAN-reachable in red mode. The anti-lockout rule, which is in no rule list, is read as a WAN pass rule to the web GUI and SSH on a firewall whose only interface is the WAN. Fixes [#1002](https://github.com/EvilBit-Labs/opnDossier/issues/1002), [#1003](https://github.com/EvilBit-Labs/opnDossier/issues/1003). ([#1004](https://github.com/EvilBit-Labs/opnDossier/pull/1004))

**A WAN was only an interface named `wan`.** A second uplink keeps its `optN` key, and a rule on an interface group applies on every member, but both read as LAN-only. `FIREWALL-023`, `FIREWALL-029`, `FIREWALL-030`, `SANS-FW-012` and `SANS-FW-014` passed on configs that should fail, and red mode lost its WAN findings. An interface is now an uplink on dynamic addressing or a selected gateway as well, and a group is expanded to its members. Interface groups are read from OPNsense configs only. Fixes [#1000](https://github.com/EvilBit-Labs/opnDossier/issues/1000). ([#1001](https://github.com/EvilBit-Labs/opnDossier/pull/1001))

**Tunables left at their default failed the controls that read them.** OPNsense records such a tunable as `default`, as an empty value, or not at all. `FIREWALL-033`, `FIREWALL-034` and `SANS-FW-013` compared the stored text with `0` or `1`, so a factory config from 25.1 to 25.1.3 reported three false failures and later ones three unknowns. The value the firewall runs is now resolved where OPNsense's default and the kernel's agree, and `validate` accepts the empty value. Fixes [#1050](https://github.com/EvilBit-Labs/opnDossier/issues/1050). ([#1051](https://github.com/EvilBit-Labs/opnDossier/pull/1051))

**Port aliases were not expanded.** An alias writes a range as `8000:8100` and may name a service such as `https`; the shadow analysis read neither, and the SANS port controls compared a rule's port as literal text, so a WAN pass rule to an alias holding telnet passed `SANS-FW-014` and `SANS-FW-015`. Aliases are expanded as the ruleset loader expands them. The TCP and ICMP controls `SANS-FW-007`, `SANS-FW-018` and `SANS-FW-020` also count `tcp/udp`, any-protocol and `ipv6-icmp` rules, which they skipped. Fixes [#1015](https://github.com/EvilBit-Labs/opnDossier/issues/1015), [#1048](https://github.com/EvilBit-Labs/opnDossier/issues/1048). ([#1016](https://github.com/EvilBit-Labs/opnDossier/pull/1016), [#1049](https://github.com/EvilBit-Labs/opnDossier/pull/1049))

**Four controls passed on a setting that proves nothing.**

- `FIREWALL-036` passed on any web GUI certificate reference. Both firewalls generate a self-signed certificate for themselves, so every booted box passed. It now fails a certificate whose issuer equals its subject, the test both firewalls use for self-signed. The signature and the trust chain are not verified. Fixes [#1021](https://github.com/EvilBit-Labs/opnDossier/issues/1021). ([#1022](https://github.com/EvilBit-Labs/opnDossier/pull/1022))
- `SANS-FW-008` passed whenever a firmware version was present, and the value was a model or config format version. The control is now reported as unknown. Fixes [#1019](https://github.com/EvilBit-Labs/opnDossier/issues/1019). ([#1020](https://github.com/EvilBit-Labs/opnDossier/pull/1020))
- `SANS-FW-003` counted `lo0` and interface group entries as network zones, so a firewall whose only network is the WAN passed. Fixes [#1023](https://github.com/EvilBit-Labs/opnDossier/issues/1023). ([#1024](https://github.com/EvilBit-Labs/opnDossier/pull/1024))
- `FIREWALL-056` passed on the global NAT reflection flag while a port forward set to Enable was still reflected. Fixes [#1017](https://github.com/EvilBit-Labs/opnDossier/issues/1017). ([#1018](https://github.com/EvilBit-Labs/opnDossier/pull/1018))

**Smaller fixes.** The consistency check no longer reports every interface whose gateway is stored by name as "Invalid Gateway Format"; it resolves the name and reports only a gateway that is undefined or, on OPNsense, on another interface. ([#1026](https://github.com/EvilBit-Labs/opnDossier/pull/1026)) The audit report's "Audit Metadata" section no longer prints `{54 51 51 1}` for a struct. ([#993](https://github.com/EvilBit-Labs/opnDossier/pull/993)) The macOS archive names its binary `opndossier`, as every other platform does. ([#988](https://github.com/EvilBit-Labs/opnDossier/pull/988))

## Also in this release

- The Go toolchain is 1.27.4, for GO-2026-6859. ([#1039](https://github.com/EvilBit-Labs/opnDossier/pull/1039))
- The docs embed the terminal demo recordings. ([#989](https://github.com/EvilBit-Labs/opnDossier/pull/989))
- `SECURITY.md`'s supported-versions table names 1.10.x (full support) and 1.9.x (best effort).
- The usual dependency and Actions pin bumps.

## Upgrade notes

Upgrading is a drop-in replacement. No config changes, no CLI flag changes. But this release reads configuration it used to discard, so expect your output to change.

**Audit verdicts move in both directions.** Controls that passed for lack of input now evaluate real settings, and controls that failed on stale or misread elements now pass. On OPNsense expect movement in the SNMP, remote logging, DNS and DHCP controls; on pfSense in `SANS-FW-015` and the red-mode SSH findings; on both in the WAN-facing controls when the firewall has a second uplink, and on OPNsense when rules sit on an interface group. These are not new checks. Read the new findings before you call it a regression.

**`SANS-FW-008` is unknown on every config**, and reports no longer print a platform release taken from the config.

**Exports gain fields.** `snmp.enabled`, `snmp.listenAddresses` and `snmp.users`; `syslog.destinations`; `dhcp[]` scopes with `source: dnsmasq`, `subnet` and `rangeV6`; `system.packetFilterDisabled`; `system.webGui.noAntiLockout` and `noDnsRebindCheck`. `system.firmware.version` goes away. Golden files and snapshot tests will need regenerating.

**Scores and statistics move.** "SSH Daemon" is listed only when SSH is on. The security score rises by 10 for a config with SSH off and no login group, and no longer credits configured rules when packet filtering is disabled.

**`diff` output grows.** Service settings, SSH, the packet-filter switch and the anti-lockout switch produce entries they did not before.

**GitHub Action users should re-pin to `v1.10.0`.**

## Full changelog

See [CHANGELOG.md](./CHANGELOG.md#1100---2026-11-29) for the complete list.
