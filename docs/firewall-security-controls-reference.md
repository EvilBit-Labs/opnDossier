# Firewall Security Controls Reference

## Overview

This document is the authoritative reference for the firewall security controls implemented in opnDossier. These controls are independently developed by EvilBit Labs based on general cybersecurity best practices for network firewalls and are designed for OPNsense configurations. They are not affiliated with, endorsed by, or derived from any third-party benchmark organization.

For the broader compliance standards overview (including STIG and SANS), see [Compliance Standards](compliance-standards.md).

## Three-State Check Pattern

Each firewall compliance check returns one of three states:

- **Compliant**: The configuration meets the control requirement. No finding is emitted.
- **Non-Compliant**: The configuration does not meet the control requirement. A finding is emitted with remediation guidance.
- **Unknown**: The data needed to evaluate the control is not available in config.xml (OS-level setting or model gap). The check is skipped entirely to avoid false positives.

## How WAN Interfaces Are Identified

Whether a firewall rule, a port forward or an interface faces the WAN is decided by one definition of a WAN interface, which the WAN controls, the security score and red mode share. The interface's key alone does not decide it: OPNsense gives only the first uplink the `wan` key, and every further uplink keeps the `optN` key the assignments page gave it.

An interface counts as a WAN interface when any of these holds:

- Its key starts with `wan`, such as `wan` or `wan2`.
- It takes its address dynamically: `<ipaddr>` is `dhcp`, `pppoe`, `pptp`, `l2tp` or `ppp`, or `<ipaddrv6>` is `dhcp6`, `slaac`, `6rd` or `6to4`. `track6` does not count; it is how an inside interface takes a prefix delegated from the uplink.
- It selects an upstream gateway: `<gateway>` or `<gatewayv6>` holds a name other than `none`. On pfSense any name counts, since pfSense resolves it among every gateway. On OPNsense it counts when it names a gateway defined on that interface, or a name the config does not define; a selection naming a gateway defined on another interface does not count, because OPNsense ignores it.
- An enabled gateway on the interface has its per-gateway default flag set. pfSense from 2.4.5 records the default gateway in `<gateways><defaultgw4>` and `<defaultgw6>` instead, which opnDossier does not read yet.

The `wan` key prefix is opnDossier's own convention, not a vendor test. Dynamic addressing and the gateway selection follow the test OPNsense and pfSense use for an interface with an upstream gateway, with the vendor difference noted above, and the default flag is opnDossier's own addition. A static gateway on an inside interface that is not the default, as for a route to another internal network, does not make it a WAN interface. A LAN that is itself a DHCP client does, as it does on the firewall.

A rule or port forward on an interface group applies on every member of the group, so it is WAN-reachable when any member is a WAN interface. The members decide, not the group's name. The entry OPNsense writes under `<interfaces>` for each group is never a WAN interface itself, so the interface-level controls such as FIREWALL-029 and FIREWALL-030 check the members, not the group. Interface groups are read from OPNsense configs only; the pfSense converter does not read them yet.

## Controls Summary

| Control ID   | Title                            | Category              | Severity | Status      |
| ------------ | -------------------------------- | --------------------- | -------- | ----------- |
| FIREWALL-001 | SSH Warning Banner Configuration | SSH Security          | Medium   | Unknown     |
| FIREWALL-002 | Auto Configuration Backup        | Backup and Recovery   | Medium   | Implemented |
| FIREWALL-003 | Message of the Day               | System Configuration  | Info     | Unknown     |
| FIREWALL-004 | Hostname Configuration           | System Configuration  | Low      | Implemented |
| FIREWALL-005 | DNS Server Configuration         | Network Configuration | Medium   | Implemented |
| FIREWALL-006 | IPv6 Disablement                 | Network Configuration | Medium   | Implemented |
| FIREWALL-007 | DNS Rebind Protection            | DNS Security          | Medium   | Implemented |
| FIREWALL-008 | HTTPS Web Management             | Management Access     | High     | Implemented |
| FIREWALL-036 | Valid Web GUI Certificate        | Encryption            | Medium   | Implemented |

With `<system><disablefilter>` ("Disable all packet filtering") set, FIREWALL-022, -023, -024, -027, -028, -029, -030, -032 and -041 are reported Non-Compliant with a "Packet Filtering Disabled" finding, whatever the configured rules say, because the firewall then enforces none of them. See [Compliance Standards](compliance-standards.md#packet-filtering-disabled).

---

## FIREWALL-001: SSH Warning Banner Configuration

| Field        | Value                                         |
| ------------ | --------------------------------------------- |
| **ID**       | FIREWALL-001                                  |
| **Category** | SSH Security                                  |
| **Severity** | Medium                                        |
| **Status**   | Unknown (OS-level setting)                    |
| **Tags**     | `ssh-security`, `banner`, `firewall-controls` |

### Description

An SSH warning banner should be configured to display before authentication. Warning banners provide legal notice to users connecting to the system and can aid in the prosecution of unauthorized access attempts.

### Rationale

SSH warning banners serve two purposes: they inform authorized users of acceptable use policies, and they establish a legal basis for prosecution of intruders by demonstrating that notice was given. Many compliance frameworks require login banners on all management interfaces.

### What opnDossier Checks

**Always returns Unknown.** SSH banners are configured at the OS level in `/etc/ssh/sshd_config` (the `Banner` directive), which is not part of the OPNsense `config.xml` export. opnDossier cannot determine whether a banner is configured from the configuration file alone.

### Recommended Action

Configure the SSH warning banner:

1. Edit `/etc/ssh/sshd_config` on the OPNsense appliance
2. Set `Banner /etc/issue.net`
3. Create `/etc/issue.net` with an appropriate legal notice
4. Restart the SSH service

---

## FIREWALL-002: Auto Configuration Backup

| Field        | Value                                          |
| ------------ | ---------------------------------------------- |
| **ID**       | FIREWALL-002                                   |
| **Category** | Backup and Recovery                            |
| **Severity** | Medium                                         |
| **Status**   | Implemented                                    |
| **Tags**     | `backup`, `configuration`, `firewall-controls` |

### Description

Automatic configuration backup should be enabled to ensure configuration changes are preserved and can be restored in case of failure or misconfiguration.

### Rationale

Automatic backups protect against configuration loss from hardware failure, accidental changes, or security incidents. The OPNsense `os-acb` (AutoConfigBackup) plugin provides automated, versioned backups that can be restored quickly.

### What opnDossier Checks

Searches for the `os-acb` package in two locations:

1. The `Packages` list on the CommonDevice (case-insensitive match on `Name` against `"os-acb"` with `Installed == true`)
2. The `System.Firmware.Plugins` comma-separated string (splits on commas, trims whitespace, case-insensitive exact match against each entry)

If neither source contains the package, a non-compliant finding is emitted.

### Recommended Action

Install and enable AutoConfigBackup:

1. Navigate to **System > Firmware > Plugins**
2. Install the `os-acb` plugin
3. Configure backup settings in **Services > Auto Config Backup**

---

## FIREWALL-003: Message of the Day

| Field        | Value                                       |
| ------------ | ------------------------------------------- |
| **ID**       | FIREWALL-003                                |
| **Category** | System Configuration                        |
| **Severity** | Info                                        |
| **Status**   | Unknown (OS-level setting)                  |
| **Tags**     | `motd`, `legal-notice`, `firewall-controls` |

### Description

The Message of the Day (MOTD) should be customized to provide legal notice and consent for monitoring to users who access the system console.

### Rationale

A custom MOTD provides a legal notice similar to the SSH banner but for console access. It informs users that the system is monitored and that unauthorized access is prohibited, supporting legal and compliance requirements.

### What opnDossier Checks

**Always returns Unknown.** The MOTD is an OS-level file (`/etc/motd`) that is not part of the OPNsense `config.xml` export. opnDossier cannot determine whether it has been customized from the configuration file alone.

### Recommended Action

Customize the MOTD:

1. SSH into the OPNsense appliance
2. Edit `/etc/motd` with an appropriate legal notice
3. Include language about authorized use, monitoring, and consent

---

## FIREWALL-004: Hostname Configuration

| Field        | Value                                                   |
| ------------ | ------------------------------------------------------- |
| **ID**       | FIREWALL-004                                            |
| **Category** | System Configuration                                    |
| **Severity** | Low                                                     |
| **Status**   | Implemented                                             |
| **Tags**     | `hostname`, `asset-identification`, `firewall-controls` |

### Description

The device hostname should be changed from factory defaults to a meaningful, custom value for proper asset identification and management.

### Rationale

A custom hostname is essential for asset identification in environments with multiple network devices. Default hostnames make it difficult to distinguish devices in logs, monitoring systems, and network management tools.

### What opnDossier Checks

Reads `System.Hostname` from the CommonDevice and checks it against known factory defaults (case-insensitive):

- `opnsense`
- `pfsense`
- `firewall`
- `localhost`

An empty hostname is also treated as non-compliant. Any other value is considered compliant.

### Recommended Action

Set a custom hostname:

1. Navigate to **System > General Setup**
2. Change the hostname to a meaningful name following your organization's naming convention
3. Save and apply changes

---

## FIREWALL-005: DNS Server Configuration

| Field        | Value                                        |
| ------------ | -------------------------------------------- |
| **ID**       | FIREWALL-005                                 |
| **Category** | Network Configuration                        |
| **Severity** | Medium                                       |
| **Status**   | Implemented                                  |
| **Tags**     | `dns`, `network-config`, `firewall-controls` |

### Description

DNS servers should be explicitly configured rather than relying on DHCP-assigned or unconfigured defaults.

### Rationale

Explicit DNS configuration ensures reliable and predictable name resolution. Without configured DNS servers, the firewall may use DHCP-assigned servers that could be controlled by an attacker, or name resolution may fail entirely, affecting firewall rules that reference hostnames.

### What opnDossier Checks

Checks whether `System.DNSServers` contains at least one entry. If the list is empty, a non-compliant finding is emitted.

### Recommended Action

Configure DNS servers:

1. Navigate to **System > General Setup**
2. Add at least one DNS server (e.g., your organization's internal DNS or a trusted resolver)
3. Uncheck "Allow DNS server list to be overridden by DHCP/PPP on WAN" if you want to enforce your configured servers
4. Save and apply changes

---

## FIREWALL-006: IPv6 Disablement

| Field        | Value                                         |
| ------------ | --------------------------------------------- |
| **ID**       | FIREWALL-006                                  |
| **Category** | Network Configuration                         |
| **Severity** | Medium                                        |
| **Status**   | Implemented                                   |
| **Tags**     | `ipv6`, `attack-surface`, `firewall-controls` |

### Description

IPv6 should be disabled if the network does not require it. Leaving IPv6 enabled when unused expands the attack surface unnecessarily.

### Rationale

IPv6 introduces additional complexity and potential attack vectors (e.g., router advertisements, neighbor discovery, dual-stack vulnerabilities). If IPv6 is not actively used in your environment, disabling it reduces the attack surface and simplifies firewall rule management.

### What opnDossier Checks

Reads `System.IPv6Allow` from the CommonDevice. A finding is emitted when IPv6 **is enabled** (`IPv6Allow == true`), since the control recommends disabling it when not required.

> **Note:** This is an advisory check. If your environment requires IPv6, this finding can be accepted as a risk.

### Recommended Action

Disable IPv6 if not required:

1. Turn IPv6 off:
   - OPNsense 26.1 and later: **Interfaces > Settings**, check "Turn off IPv6"
   - OPNsense 24.1.9 to 25.7: **Interfaces > Settings**, uncheck "Allow IPv6"
   - OPNsense 24.1.8 and earlier: **Firewall > Settings > Advanced**, uncheck "Allow IPv6"
   - pfSense: **System > Advanced > Networking**, uncheck "Allow IPv6"
2. Save and apply changes
3. Review firewall rules for any IPv6-specific entries that can be removed

---

## FIREWALL-007: DNS Rebind Protection

| Field        | Value                                         |
| ------------ | --------------------------------------------- |
| **ID**       | FIREWALL-007                                  |
| **Category** | DNS Security                                  |
| **Severity** | Medium                                        |
| **Status**   | Implemented                                   |
| **Tags**     | `dns-rebind`, `security`, `firewall-controls` |

### Description

DNS rebind checks should stay enabled, and the Unbound DNS resolver should have a non-empty `private-address` list configured. This blocks DNS responses that resolve public domain names to private IP ranges, mitigating DNS rebinding attacks against internal services.

### Rationale

DNS rebinding attacks exploit browser same-origin policy by resolving a public domain to a private IP — for example, `attacker.com` resolving to `192.168.1.1` to target a router admin interface. Unbound's `private-address` directive blocks responses that fall inside user-declared private ranges, closing this attack vector. Environments using split-horizon DNS should scope private-address entries carefully, not disable the protection entirely.

### What opnDossier Checks

opnDossier reads `<system><webgui><nodnsrebindcheck>` ("Disable DNS Rebinding Checks") on both OPNsense and pfSense. Both vendors test it for presence, and when it is set they write no `private-address` lines for Unbound and drop dnsmasq's `stop-dns-rebind`, whatever the private-address list holds. opnDossier also parses the OPNsense Unbound MVC configuration from `<OPNsense><unboundplus><advanced>` and extracts the `<privateaddress>` field (CIDR ranges or bare IPs). Each entry is validated via `netip.ParsePrefix`/`netip.ParseAddr`; invalid entries are dropped with a conversion warning.

The check evaluates whether DNS rebind protection is configured:

- **Pass**: rebind checks are not disabled AND Unbound is enabled AND the MVC `<privateaddress>` element was configured AND the list contains at least one valid entry.
- **Fail**: rebind checks are disabled while Unbound or dnsmasq is enabled; or Unbound is enabled AND the MVC `<privateaddress>` element was configured, but the list is empty (operator explicitly cleared it, or every entry failed CIDR/IP validation).
- **Unknown**: Any of (a) neither resolver is enabled while rebind checks are disabled; (b) Unbound is disabled, and the install may be using DNSMasq, which has its own rebind-protection mechanism; (c) the MVC `<privateaddress>` element was never configured, which is common on older installs, on pfSense, or on minimal setups that have not touched the Unbound advanced block.

A finding is emitted when the check fails (`cr.Known && !cr.Result` in `internal/plugins/firewall/firewall.go`).

### Recommended Action

Enable DNS rebind protection:

1. Untick **Disable DNS Rebinding Checks** under **System > Settings > Administration** (OPNsense) or **System > Advanced > Admin Access** (pfSense)
2. Navigate to **Services > Unbound DNS > Advanced**
3. Populate the **Private networks** list with the CIDR ranges that should never appear in public DNS responses (commonly `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, and any internal public allocations)
4. Save and apply changes
5. Verify the behavior by resolving a test hostname that would rebind to a private address: Unbound should refuse to return it

---

## FIREWALL-008: HTTPS Web Management

| Field        | Value                                      |
| ------------ | ------------------------------------------ |
| **ID**       | FIREWALL-008                               |
| **Category** | Management Access                          |
| **Severity** | High                                       |
| **Status**   | Implemented                                |
| **Tags**     | `https`, `encryption`, `firewall-controls` |

### Description

The web management interface must use HTTPS to encrypt management traffic and prevent credential interception.

### Rationale

HTTP transmits credentials and configuration data in cleartext, making it vulnerable to interception on the management network. HTTPS provides encryption and server authentication, protecting against man-in-the-middle attacks on the management interface.

### What opnDossier Checks

Reads `System.WebGUI.Protocol` from the CommonDevice and performs a case-insensitive comparison against `"https"`. If the protocol is not HTTPS (e.g., HTTP or empty), a non-compliant finding is emitted.

### Recommended Action

Enable HTTPS for web management:

1. Navigate to **System > Advanced > Admin Access**
2. Set the protocol to HTTPS
3. Assign a TLS certificate issued by a trusted or internal CA (the self-signed certificate the firewall generates for itself fails FIREWALL-036)
4. Consider restricting the management interface to a dedicated management VLAN
5. Save and apply changes

---

## FIREWALL-036: Valid Web GUI Certificate

| Field        | Value                                             |
| ------------ | ------------------------------------------------- |
| **ID**       | FIREWALL-036                                      |
| **Category** | Encryption                                        |
| **Severity** | Medium                                            |
| **Status**   | Implemented                                       |
| **Tags**     | `encryption`, `certificates`, `firewall-controls` |

### Description

The web GUI should serve a certificate issued by a trusted or internal CA, not a self-signed one.

### Rationale

OPNsense generates a self-signed certificate for its web GUI whenever the GUI starts over https and `ssl-certref` does not resolve to a certificate in the store, which is the case on first boot. pfSense does the same, and also when the referenced certificate has no certificate data or no private key. A browser cannot authenticate that certificate, so administrators learn to click through warnings and an attacker on the management network can impersonate the GUI.

### What opnDossier Checks

Resolves `System.WebGUI.SSLCertRef` against `Certificates` by reference ID and decodes the stored certificate (the base64 of the PEM text). The control fails when any of these hold:

- `System.WebGUI.Protocol` is not exactly `https`, so the GUI serves no certificate
- the reference is empty or names no certificate in the store (the firewall then generates a self-signed one at start)
- the certificate has no certificate data or no private key, so it cannot be served
- the certificate is self-signed: its issuer equals its subject, the rule pfSense applies when it imports a certificate or labels one self-signed, and OPNsense applied up to 24.1. As there, the names are compared by their decoded values, so the string type each value is encoded in and the order of the attribute types do not matter, while the values must match exactly, case and spacing included

A certificate issued by any CA, internal or public, passes. The signature and the trust chain are not verified. Certificate data that cannot be decoded, such as truncated or placeholder data, leaves the control unknown.

### Recommended Action

1. Navigate to **System > Trust > Certificates** (pfSense: **System > Certificates**)
2. Issue a web GUI certificate from an internal CA, or import one issued by a public CA together with its private key
3. Select it under **System > Settings > Administration** (pfSense: **System > Advanced > Admin Access**) and save

---

## Severity Levels

| Level      | Meaning                                                                                                           |
| ---------- | ----------------------------------------------------------------------------------------------------------------- |
| **High**   | Critical security controls that must be implemented. Non-compliance creates significant risk.                     |
| **Medium** | Important security controls that should be implemented. Non-compliance creates moderate risk.                     |
| **Low**    | Recommended security controls for enhanced security posture. Non-compliance is acceptable in some environments.   |
| **Info**   | Informational observations about configuration. Not a security failure; provided for awareness and documentation. |

## Extended Controls

The following controls extend the core set above, organized by security domain. The audit engine can evaluate all of them except FIREWALL-009 to FIREWALL-013, FIREWALL-015, FIREWALL-019, FIREWALL-035, FIREWALL-037, FIREWALL-038, FIREWALL-057, FIREWALL-059 and FIREWALL-060, which are defined but not yet evaluated and produce no finding. FIREWALL-062 and FIREWALL-063 are inventory entries, not pass/fail controls (see the note under [Configuration Inventory](#configuration-inventory)). For the full cross-standard view (including SANS and STIG), see [Compliance Standards](compliance-standards.md).

### Management Plane Security

| Control ID   | Title                            | Severity | Description                                                             |
| ------------ | -------------------------------- | -------- | ----------------------------------------------------------------------- |
| FIREWALL-009 | Non-Default Web GUI Port         | Low      | Web GUI port changed from default 443 to reduce automated scanning risk |
| FIREWALL-010 | Management Interface Restriction | High     | Web GUI bound to specific interfaces, not all interfaces                |
| FIREWALL-011 | TLS Version Minimum              | High     | Web GUI TLS minimum version >= 1.2; no SSLv3/TLS 1.0/1.1                |
| FIREWALL-012 | Anti-Lockout Rule Awareness      | Low      | Anti-lockout rule status is explicitly configured and intentional       |
| FIREWALL-013 | Session Timeout                  | Medium   | Web GUI idle session timeout \<= 30 minutes                             |
| FIREWALL-014 | Console Menu Protection          | Medium   | Serial/console access password-protected (`DisableConsoleMenu`)         |
| FIREWALL-015 | Login Protection / Brute Force   | Medium   | Web GUI login protection with rate limiting on authentication failures  |

### Authentication and Access Control

| Control ID   | Title                      | Severity | Description                                                             |
| ------------ | -------------------------- | -------- | ----------------------------------------------------------------------- |
| FIREWALL-016 | Default Credential Reset   | Critical | Default admin password changed; known default username patterns flagged |
| FIREWALL-017 | Unique Administrator Accts | Medium   | Each admin has a unique named account; shared "admin" usage flagged     |
| FIREWALL-018 | Least Privilege Access     | Medium   | Users assigned minimum necessary privileges; `page-all` flagged         |
| FIREWALL-019 | Centralized Authentication | Medium   | LDAP/RADIUS configured for admin authentication                         |
| FIREWALL-020 | Disabled Unused Accounts   | Medium   | Unused or default accounts are disabled                                 |
| FIREWALL-021 | Group-Based Privileges     | Low      | Privileges assigned via groups rather than per-user                     |

### Firewall Rule Hygiene

| Control ID   | Title                          | Severity | Description                                                        |
| ------------ | ------------------------------ | -------- | ------------------------------------------------------------------ |
| FIREWALL-022 | No "Any-Any" Pass Rules        | High     | No rules with source=any, dest=any, port=any, protocol=any         |
| FIREWALL-023 | No "Any" Source on WAN Inbound | High     | Inbound WAN pass rules have specific source restrictions           |
| FIREWALL-024 | Specific Port Rules            | Medium   | Rules specify exact ports/services, not "any" port                 |
| FIREWALL-025 | Rule Documentation             | Medium   | Every firewall rule has a non-empty description                    |
| FIREWALL-026 | Disabled Rule Cleanup          | Info     | Flag excessive disabled rules (>10) indicating stale configuration |
| FIREWALL-027 | Protocol Specification         | Medium   | Pass rules specify protocol (TCP, UDP, ICMP), not "any"            |
| FIREWALL-028 | Pass Rule Logging              | Medium   | Critical pass rules have logging enabled for security monitoring   |

### Network Segmentation

| Control ID   | Title                        | Severity | Description                                                          |
| ------------ | ---------------------------- | -------- | -------------------------------------------------------------------- |
| FIREWALL-029 | Private Address Filtering    | Critical | `BlockPrivate` enabled on WAN to block RFC 1918 addresses            |
| FIREWALL-030 | Bogon Filtering on WAN       | Critical | `BlockBogons` enabled on WAN to block unallocated/reserved addresses |
| FIREWALL-031 | Unused Interface Disablement | Low      | Interfaces not in use are administratively disabled                  |
| FIREWALL-032 | VLAN Segmentation            | Medium   | VLANs configured for network segmentation where multiple zones exist |

### Anti-Spoofing and Traffic Validation

| Control ID   | Title                   | Severity | Description                                                            |
| ------------ | ----------------------- | -------- | ---------------------------------------------------------------------- |
| FIREWALL-033 | Source Route Rejection  | High     | IP source routing disabled via `net.inet.ip.sourceroute=0` in tunables |
| FIREWALL-034 | SYN Flood Protection    | Medium   | SYN cookies enabled via `net.inet.tcp.syncookies=1` in tunables        |
| FIREWALL-035 | Connection State Limits | Medium   | Maximum state table entries configured appropriately                   |

On OPNsense, FIREWALL-033 and FIREWALL-034 read a tunable set to `default`, left empty or not listed as the value in effect on the firewall: 0 for `net.inet.ip.sourceroute` and 1 for `net.inet.tcp.syncookies`. A row that names the tunable with trailing whitespace, one trailing dot, or a dot followed by whitespace, which OPNsense 16.7 to 20.1 apply as well and later releases skip, stops that reading: the tunable is then read as written from the first row naming it exactly, or is unknown when no row names it exactly. A reading that would pass is unknown unless every such row also holds the passing value, since a release that applies the row would run its value.

### Encryption and TLS

| Control ID   | Title                     | Severity | Description                                                                 |
| ------------ | ------------------------- | -------- | --------------------------------------------------------------------------- |
| FIREWALL-036 | Valid Web GUI Certificate | Medium   | Web GUI uses a valid (non-self-signed or internally-trusted CA) certificate |
| FIREWALL-037 | Certificate Expiration    | Medium   | No certificates expired or expiring within 30 days                          |
| FIREWALL-038 | Strong Key Lengths        | Medium   | RSA keys >= 2048 bits, EC keys >= 256 bits across all certificates          |

### Logging and Monitoring

| Control ID   | Title                       | Severity | Description                                                                                                         |
| ------------ | --------------------------- | -------- | ------------------------------------------------------------------------------------------------------------------- |
| FIREWALL-039 | Remote Syslog Configured    | High     | Logs forwarded to remote syslog/SIEM (`Syslog.RemoteServer` non-empty)                                              |
| FIREWALL-040 | Authentication Event Log    | Medium   | Auth logging enabled (`Syslog.AuthLogging`)                                                                         |
| FIREWALL-041 | Firewall Filter Logging     | Medium   | Firewall filter logging enabled (`Syslog.FilterLogging`)                                                            |
| FIREWALL-042 | Log Retention Configuration | Info     | A local log size or archive limit is in effect, configured or the release default; fails while local logging is off |

### Time Synchronization

| Control ID   | Title                  | Severity | Description                                                    |
| ------------ | ---------------------- | -------- | -------------------------------------------------------------- |
| FIREWALL-043 | NTP Configuration      | Medium   | At least 2 NTP time sources configured in `System.TimeServers` |
| FIREWALL-044 | Timezone Configuration | Info     | System timezone explicitly set (not empty/default)             |

### SNMP Security

| Control ID   | Title                        | Severity | Description                                                                                    |
| ------------ | ---------------------------- | -------- | ---------------------------------------------------------------------------------------------- |
| FIREWALL-045 | SNMP Disabled if Unused      | Medium   | Fails whenever an SNMP agent is enabled (`SNMP.IsEnabled()`); operational need is not assessed |
| FIREWALL-046 | No Default Community Strings | High     | The running agent's community is not "public"/"private"                                        |

Both controls read the agent the converter reports. On OPNsense that is the os-net-snmp plugin when `<OPNsense><netsnmp><general><enabled>1</enabled>` is set, and otherwise a legacy `<snmpd>` block that carries `<enable>`. Only OPNsense up to 18.7 starts such a block, but the config does not record the release, so the converter reports it as a running agent and adds a conversion warning. On pfSense it is `<snmpd>` with `<enable>`. A `<snmpd>` block with a community and no `<enable>`, such as the one OPNsense factory defaults wrote up to 25.7, starts no agent, so both controls pass unless another agent is enabled. An agent with SNMPv3 users and no community fails FIREWALL-045 and passes FIREWALL-046.

### VPN Configuration

| Control ID   | Title                    | Severity | Description                                             |
| ------------ | ------------------------ | -------- | ------------------------------------------------------- |
| FIREWALL-047 | Strong VPN Encryption    | High     | AES-256-GCM or AES-128-GCM; no DES, 3DES, or Blowfish   |
| FIREWALL-048 | Strong VPN Integrity     | High     | SHA-256+ for integrity; no MD5 or SHA-1                 |
| FIREWALL-049 | Perfect Forward Secrecy  | High     | PFS enabled on all IPsec Phase 2 tunnels                |
| FIREWALL-050 | VPN Key Lifetime         | Medium   | Phase 1 lifetime \<= 28800s, Phase 2 lifetime \<= 3600s |
| FIREWALL-051 | No IKEv1 Aggressive Mode | High     | IKEv1 aggressive mode disabled; use main mode or IKEv2  |
| FIREWALL-052 | IKEv2 Preferred          | Medium   | IKEv2 used instead of IKEv1 where possible              |
| FIREWALL-053 | Dead Peer Detection      | Medium   | DPD enabled on IPsec Phase 1 tunnels                    |

### NAT Security

| Control ID   | Title                    | Severity | Description                                                |
| ------------ | ------------------------ | -------- | ---------------------------------------------------------- |
| FIREWALL-054 | Documented Port Forwards | Medium   | Every inbound NAT rule has a non-empty description         |
| FIREWALL-055 | Outbound NAT Control     | Medium   | Outbound NAT mode is "Hybrid" or "Manual", not "Automatic" |
| FIREWALL-056 | NAT Reflection Disabled  | Low      | Reflection off globally and on every port forward          |

### Service Hardening

| Control ID   | Title                           | Severity | Description                                                                                                              |
| ------------ | ------------------------------- | -------- | ------------------------------------------------------------------------------------------------------------------------ |
| FIREWALL-057 | UPnP/NAT-PMP Disabled           | High     | UPnP and NAT-PMP disabled (auto port forwarding is a security risk)                                                      |
| FIREWALL-058 | DNSSEC Validation               | Medium   | The DNS resolver has DNSSEC validation enabled: Unbound when it is enabled, otherwise dnsmasq when it answers on port 53 |
| FIREWALL-059 | DNS Resolver Access Restriction | Medium   | DNS resolver serves only internal networks, not WAN-facing                                                               |

### Change Management

| Control ID   | Title                    | Severity | Description                                                |
| ------------ | ------------------------ | -------- | ---------------------------------------------------------- |
| FIREWALL-060 | Config Revision Tracking | Info     | Configuration change history and revision tracking enabled |

### High Availability

| Control ID   | Title            | Severity | Description                                                 |
| ------------ | ---------------- | -------- | ----------------------------------------------------------- |
| FIREWALL-061 | HA Configuration | Medium   | CARP/pfsync HA peer and synchronization properly configured |

### Configuration Inventory

| Control ID   | Title                    | Severity | Description                                                                              |
| ------------ | ------------------------ | -------- | ---------------------------------------------------------------------------------------- |
| FIREWALL-062 | DHCP Scope Inventory     | Info     | Reports configured DHCP scopes, covering ISC DHCP (legacy), Kea DHCP4 and dnsmasq scopes |
| FIREWALL-063 | Active Interface Summary | Info     | Reports how many interfaces are enabled                                                  |

**Note:** Configuration inventory controls use `Type: "inventory"` and are excluded from compliance evaluation. They are rendered in a separate "Configuration Notes" section of audit reports and do not affect pass/fail compliance status.

FIREWALL-063 counts enabled network interfaces only. Loopback devices, interface groups and the VPN pseudo-interfaces OPNsense registers (the OpenVPN and WireGuard groups, enc0) are not counted, the same rule SANS-FW-003 applies to zones.

## References

- General network security best practices
- Industry-standard firewall security guidelines
- OPNsense documentation and security recommendations
- Network infrastructure security frameworks
