# Detections and alerts

[← Back to the README](../README.md)

What Looking Glass detects, how alerts are muted, mailed and closed, and how severity is decided.

## Built-in detections

Port scans, host sweeps, brute force (SSH / web GUI / VPN), **successful login after failures**, logins from public IPs,
web attacks & scanners ([SWAG](swag.md)), Suricata signatures, CrowdSec alerts (OPNsense plugin and
CrowdSec in Docker), fail2ban bans, honeypot hits, Q-Feeds hits (inbound probing / outbound C2),
DNS tunneling, DGA domains, NXDOMAIN storms, malicious-domain lookups, internal hosts blocked to many destinations,
outbound connections on suspicious ports (Tor, IRC, RDP, SMB, mining pools…), new devices, UniFi access point / switch
offline, foreign APs using your Wi-Fi name ("evil twin"), rogue DHCP servers, gateway down, resources
(disk/memory/states) high, services stopped for longer than a few minutes (Settings › OPNsense › Service alerts wait), firmware updates available and "logs stopped arriving" (possible tampering).
A **source that went quiet**: a source that normally sends something every hour (firewall, web server, DNS,
Suricata …) with no new events for 3 hours (Settings › Data › *Alert when a source goes quiet*; 0 = off) - a stalled log
pull, a stopped plugin, a removed syslog target. Counted by event time, so a pull that runs hours behind counts too.
Closes by itself when events come back. Sources switched off in Settings never raise it.

**WAN quality** (*Settings › OPNsense › WAN …*, page *Systems & devices › OPNsense › WAN quality*): **WAN much slower than normal**
when the median latency of a gateway over the last 24 hours is at least 200 % of the median of the 7 days before
*and* at least 15 ms above it (needs 3 days of history), and **WAN packet loss** when its average loss over 24 hours
is 2 % or more (medium from 10 %). Both close by themselves when the line is fine again.

**Snoozed alerts** (*Detection & response › Snooze & maintenance*) are stored closed and not mailed while the snooze lasts; see
[Snooze and maintenance windows](user-guide.md#snooze-and-maintenance-windows).

**Logins on all systems**: OPNsense (web GUI, SSH, API, VPN), **Unraid** (web GUI and SSH, from its syslog) and the
**UniFi controller** (admin logins with their address) all feed the same login rules: brute force, password spraying,
login after failures, logins from the internet and logins from a new country. Alert titles say which system was hit
("Brute force against Tower (webGUI)"). The UniFi Network application does not report *failed* admin logins.

**Correlation rules** (inspired by RITA / Zeek beacon analysis, Sigma rules and MITRE ATT&CK):

| Rule | What it finds |
|---|---|
| Password spraying | one address trying 5+ usernames in an hour (T1110.003) |
| Distributed brute force | one username attacked from 10+ addresses (botnet); critical if one of them then logs in |
| Login from a new country / impossible travel | a user logging in from a country never seen in 90 days, or two countries within 2 h (needs GeoIP) |
| Beaconing | a device contacting a domain / address nobody else uses at a near-constant rhythm for hours - malware check-ins (T1071) |
| Lateral movement | one device reaching SSH / SMB / RDP / WinRM / VNC / Docker API on 5+ internal hosts in 15 min (T1021) |
| DNS bypass | devices using DNS servers on the internet directly, past your resolver and blocklists |
| Call back to a web attacker | a device inside opening a connection out (not replies on the attacker's own session) to an address that attacked the web proxy (SWAG) shortly before - reverse shell / payload download; high, critical when let through ([SWAG](swag.md#tied-to-opnsense-and-unraid)) |
| Banned on SWAG, still let in | an address SWAG's CrowdSec / fail2ban banned (or that touched a honeypot) that the OPNsense firewall still passes to other forwarded ports; medium |
| Web attack, then container trouble | a successful answer to an attack request on a site, then its Unraid container crashes / turns unhealthy / logs errors within 60 min; high |
| Attack chain | ties **open** alerts about one address together: outside *recon → attack → access / impact*, or inside *threat sign → command & control → spreading* (plus "new device"); needs one strong link (threat intel, IDS, lateral movement, scan, canary … or a behaviour alert rated high), so e.g. beaconing to a time server plus a big download is no chain; acknowledged alerts and a rule you closed as false positive for that address (30 days) are left out; high or critical |

**Devices acting together, and attacks that move on** (*Settings › Coordinated attacks*; added for the techniques
seen in 2025-2026: residential-proxy botnets such as Kimwolf that attack a home network from the inside, intruders
"living off" one device to reach the next, and logins used to switch off what would have noticed). Every other rule
looks at one address at a time - these tie several devices or systems into one alert:

| Rule | What it finds | Severity |
|---|---|---|
| Several devices, one suspicious destination | 2+ devices each have a threat alert (threat feed, Q-Feeds, beaconing, suspicious port, Suricata, malware TLS …) about the **same** remote address or listed domain - the same malware on several devices, not one stray click | high; medium when everything was blocked; up from 3 devices |
| Several devices doing the same thing at once | 2+ devices with the same open alert within the time window (default 60 min): scanning, sweeping, lateral movement, password guessing, canary / honeypot / decoy-account hits, DGA or tunnel DNS, mining, proxyware … - a worm or botnet spreading | medium for two scanners / password guessers (can be two tools of yours), high from 3 devices or for things nothing legitimate does |
| Several devices checking in at the same rhythm | a small group of devices contacting one destination that (almost) nothing else uses, each at the same near-constant interval. The plain *Beaconing* rule skips destinations more than two devices use - which is what three infected cameras look like. Raised only when the devices are of different makes, the destination is new to your network (< 7 days) or the devices show other threat signs; devices of one make talking to a destination you have known for longer are their maker's cloud | low, one step up per sign |
| Spread from one device to the next | a device with signs of compromise opened an **allowed** connection to another internal device, and that one started showing signs afterwards: patient zero and the next victim | high, critical when both now show the same sign |
| Attacker pivoting through a device | an internet address that attacked you (web attack, CrowdSec, fail2ban, Suricata, brute force …) got a connection in to a device, and within 60 minutes that device opened SSH / SMB / RDP / WinRM / VNC / Docker / ADB to internal hosts it had not contacted on that port in 7 days | high, critical when those connections were allowed |
| Login from a device with signs of compromise | a device that has open threat alerts logs in to OPNsense, Unraid, UniFi or the VPN - whoever controls it may now control that system | high, up with 3+ different signs |
| Suspicious login, then defences weakened | within an hour of a login that should not have happened (after failures, from a new country, an admin login from the internet, a decoy account, from a compromised device) the same address changes the configuration, or a security service stops, the logs go quiet or something is opened to the internet (MITRE ATT&CK v18 *Defense Impairment*) | critical from the internet, high from inside (critical when both config changes and a stopped service / silence) |
| Failed logins on several systems | one device inside failing logins (2+ each) on 2+ different systems in an hour - a found password being tried around | medium, up from 3 systems or when other sources confirm |
| Slow scan | a device inside trying 40+ different blocked host:port combinations on internal hosts over 24 hours, spread over 3+ different hours, without ever reaching the port scan limits - a scan that hides (broadcast / discovery chatter is not counted) | medium, up when confirmed |
| Risky service reached from the internet | the firewall let an internet address **open a connection** to a service that should never be reachable from outside: telnet, SMB, RDP, VNC, databases, Redis, Docker API, ADB, MQTT, an Ollama AI model API … (list editable). One alert per service; needs the allowing rule to log | medium, up when the address is a known attacker |

*Never count these devices* (IPs / CIDRs / MACs) leaves devices that work together on purpose out of all of them - a
network scanner, monitoring, a backup server that opens SSH / SMB everywhere; one device can also be left out on the
Devices page (*settings › Coordinated attack checks*). Each check has its own tick box, *Devices that make a group*
(default 2) and the time window are adjustable, and every rule can be muted or re-rated under *Alert filters* like
any other. They only see traffic that **passes the firewall** (between VLANs / interfaces): two devices in one subnet
talk to each other without OPNsense seeing it. The new alerts also take part in attack chains.

**Risky services** (*Settings › Threat intel & traps › Risky services*) - legitimate internet services that intruders
and unwanted software use because no blocklist stops them. Seen in DNS lookups (Unbound) and TLS server names
(Suricata); encrypted DNS also in connections to the public resolvers' own addresses:

| Kind (alert) | What | Severity |
|---|---|---|
| **proxyware** (Residential proxy / bandwidth sharing) | IPIDEA, 922 Proxy, Honeygain, EarnApp / Bright Data, Pawns, PacketStream, Grass, … - strangers surf through your connection, and botnets come in through them to attack your other devices. Typical on cheap Android TV boxes and in free apps | medium |
| **tunnels** (Reverse tunnel) | TryCloudflare / cloudflared, ngrok, Microsoft dev tunnels, localhost.run, Pinggy, playit.gg, … - a device publishes something inside on the internet, past the firewall | medium |
| **oast** (Out-of-band exploit test domain) | interact.sh / oast.*, Burp Collaborator, dnslog.cn, … - only exploits and scanners use these: a device looking one up means an exploit against it worked far enough to call out | high |
| **exfil** (Paste site / file drop / bot API) | the Telegram bot API, webhook catchers, paste sites, anonymous file drops, MEGA. A public-IP check (ipify, ifconfig.me …) only counts next to other alerts about the device | low |
| **remote_access** (Remote access tool) | AnyDesk, TeamViewer, ScreenConnect, RustDesk, Splashtop, Atera and many more - fine when you installed it, the usual payload of support scams and ransomware crews when not | low |
| **doh** (Encrypted DNS) | DNS over HTTPS / HTTP3 / QUIC to Cloudflare, Google, Quad9, NextDNS, AdGuard, Mullvad … (by name, or a connection to their addresses on 443 / UDP 853): lookups past your resolver, its blocklists and the DNS log | low |

All go one step up when other sources confirm, stay at high at most when every lookup was blocked, and count as
*threat sign* / *command & control* in attack chains. A visit to the vendor's website (`www.teamviewer.com`,
`ngrok.com`) is not use of the tool. Exceptions: *devices that may* (IPs / CIDRs / MACs), *names to skip*, *your own
names* (`kind: domain` per line), one device on the Devices page (*settings › Risky services*: alert / silent / off),
or **Mute similar…** for one service on one device. The lists are built in and need no download.

**Decoy accounts** (*Settings › Threat intel & traps › Canary usernames*): account names nobody uses. A login attempt
with one from inside the network is high (something is trying account names), a login that succeeds - from anywhere -
critical; failed tries from the internet are ignored. Works on OPNsense, Unraid, UniFi and VPN logins.

Also new: *Lateral movement* now counts ADB (5555), and *Suspicious outbound port* the ports IoT botnets use to
infect other devices on the internet (telnet 2323, TR-069 7547, 37215, 52869, Winbox 8291, Docker API 2375).

*NAT redirects*: a port forward that sends DNS / NTP (or any port) to your own server, e.g. *VLAN_IoT TCP/UDP to !RFC1918 port domain ⇒ VLAN_IoT address*, answers those packets locally, but the firewall's pass log still shows the original destination. DNS bypass, Tor and threat-feed alerts therefore skip traffic on redirected ports that the firewall never logged leaving towards the internet - e.g. an NTP query to a pool server that is also a Tor relay. Looking Glass knows the redirects from the API (privilege *Firewall: NAT: Port Forward*) or from the NAT rule's own log lines (tick *Log* on it).

*DGA domains* are random-looking names such as `kq3v9x7w2m8p4z1r.com`, which malware generates by the thousands
(Domain Generation Algorithm) to find its control server. Some CDNs and latency probes use random names too: list
those under *Settings › Data & detection › DNS: domains to ignore* (subdomains included) and the DNS checks skip them.

Checks that run on a schedule (container vulnerabilities and changes, upload volume) and **your own rules** are described in
[Security checks](security-checks.md) and [Tools](tools.md).

## Muting alerts (alert filters)

*Alerts › Filters* - the **Filters** tab at the top of the Alerts page - (or **Mute similar…** on any alert, which
pre-fills one) stops alerts you don't want:

* Conditions: **severity** (e.g. "low and below"), **rules / sources** (tick one or more), **text** in the title or
  description (several terms: comma separated, *any* or *all* of them), **IP addresses / networks** (source or
  destination) and **source / destination ports** (ports and ranges, `22, 8000-8100`). A port condition matches only
  when *every* port of the alert's events on that side is in the list - muting port 22 never hides an alert that also
  hit 3389 - and never for an alert without known ports. **Mute similar…** pre-fills the destination port when the
  alert has exactly one. Ranges copied from documentation with an en dash (`19294–19344`) are accepted too. Example,
  Discord voice calls flagged as beaconing: rule *Beaconing* + IP *192.168.3.3* + destination ports *19294-19344*, all
  conditions must match (the ports of an address-beaconing alert are those of the traffic to that address only).
* **AND / OR**: per filter choose *all conditions must match* or *any one is enough*. Inside one condition it is always
  "or" (any ticked rule, any listed IP), and filters together work as "or" - so "(A and B) or C" is two filters.
* Action: **don't create** the alert, **create it as closed** (kept under Alerts › Closed for reference), or
  **change the severity** to the level you choose - e.g. "new device on 192.168.30.0/24 → high" or "port scans → info".
  Severity changes are applied first, mute filters then see the new severity. Logs, dashboards and reports are never
  affected.
* **Change severity…** on any alert pre-fills such a rule; re-rated alerts show "⚙ Severity changed by … (was low)"
  with **Undo** (deleting the rule gives open alerts their own severity back).
* **Preview** shows what a filter would have caught in the last 30 days; **close matching** closes existing ones.
* **Unmute**: alerts matched by a filter show "🔇 Muted by …" with an **Unmute** button on the Alerts page; in the
  filter list, untick *On* to pause a filter or use *unmute (delete)*. Each filter counts its hits.
* **Undo / adjust anything**: every muted or re-rated alert links (✎) to the rule that did it, so you can edit, pause or
  delete it; a re-rated alert also has **Restore <old severity>** for just that alert. The **Filters** tab on the Alerts
  page shows how many filters are active and opens the full list.
* **Finding a filter**: the bar above the list searches every filter - by name, rule (name or id), category, text,
  IP address, port, device tag or `#number`; several words must all occur. An IP address also finds the filters whose
  network contains it (`192.168.30.7` finds a filter on `192.168.30.0/24`). Next to it: only one action (don't create /
  create as closed / change severity), enabled / paused / never hit, one rule category, and the order (oldest, newest,
  name, most hits, last hit). **Clear** shows everything again.
* **Configuration changes** name what was changed and by whom, e.g. *Configuration change on fw: Nginx by admin from
  192.168.1.10* (taken from the OPNsense audit log line). Filter on the part with the text condition (`Nginx`,
  `Unbound DNS`, `firewall rules` …), on the user (`admin`) or on the IP condition (the address the change came from).
  **Mute similar…** on such an alert pre-fills the rule and the changed part.

## Email notifications

*Settings › Email & notifications*:

1. **Mail server (SMTP)**: server, port, encryption (`starttls` on 587, `ssl` on 465, `none` only for a relay inside
   your network), username / password (stored encrypted; Gmail and Microsoft 365 with MFA need an **app password**),
   sender address and the address you open Looking Glass on (for the links in the mails). **Send test mail** checks it
   before you save.
2. **Notification rules** ("mail me when…"): the same conditions as alert filters plus a **minimum severity**
   (e.g. *high and above*), one or more recipients, **how often** (right away, or at most every 5 min … daily digest:
   alerts in between are bundled into one mail) and *also mail when the severity of an alert goes up*. Each alert is
   mailed once per rule; muted alerts are never mailed. **Preview** shows what a rule would have matched, **send test**
   mails the newest matching alert, untick *On* to pause a rule. Delivery errors show in the rule list.

## Closing an alert

**Close** sticks: while the same thing keeps happening, the closed alert only counts the new sightings - it comes back
as open only when it gets **worse** (higher severity) or after 24 quiet hours. An alert that got worse is the same alert
opened again, with its number, first-seen time and comments: it is marked **re-opened**, and its details say when and
why. **Close as false positive** does the same
and also teaches Looking Glass: the *exact same* alert coming back later (same rule, device, port and remote address,
no higher severity) is stored closed as **known false positive #id**, linked to your verdict and not notified - for 30
days after it was last seen (*Settings › Behaviour & ML › Repeats of a false positive*: close / info / off, and for how
many days). A repeat that is worse, or about another remote address, is raised as usual. Repeated false positives of
one rule and address also become a mute / lower suggestion. To never see something again: **Mute
similar…**. **Trusted** on the Devices page marks a device as known: it is never counted as "new device" in attack
chains (it does not silence real alerts about the device).

**Comments**: open an alert (any status - open, acknowledged or closed) and write why it was closed or a false
positive, what the device is, or what you already did. *Comment & close* / *Comment & false positive* / *Comment &
re-open* do both in one click; comments can be edited and deleted, and the filter box searches them too. The **AI
analyst reads them**: for the alert itself and for earlier alerts of the same rule and address, so it doesn't report
again what you already explained as expected (unless the data shows it changed).


## How severity is decided

Every alert shows **"Why <severity>"**: the base reason and every step up (↑) or down (↓). The same four questions
decide it for every rule:

1. **Did anything get through?** Blocked traffic from the internet is background noise that every public IP gets.
   Allowed connections, successful logins and attacks that got a 2xx/3xx answer are what matter.
2. **Where does it come from?** The same behaviour from *inside* your network (a scan, password guessing, contact with a
   malicious address) is worse than from the internet: it means a device of yours misbehaves.
3. **Do other sources confirm it?** When the same IP also has IDS alerts, threat-intel (Q-Feeds) hits or other open
   alerts in the last 24 hours, the alert goes up one or two steps.
   For a device of yours, Q-Feeds hits only count when it keeps coming back (blocked attempts in 6 separate 10-minute
   periods or to 5 listed addresses): one blocked visit is Q-Feeds doing its job, as is a threat-intel alert rated low.
   The hits and the threat-intel alert made of them count once. Suricata: a priority 1–2 alert that got through
   counts; a dropped or priority-3 (policy / info) hit only when it keeps happening, and eve flow / dns / tls records
   never. CrowdSec, Suricata and threat-intel alerts rated low (handled, blocked, policy noise) don't count; an
   internal CrowdSec detection (rated high) does. Alerts built from the same
   events (e.g. a brute force and the login after it) don't count as confirmation for each other. Traffic that was
   **blocked** - by the firewall, Q-Feeds, Suricata in IPS mode or a DNS blocklist, in any rule (scans,
   threat feeds, Tor, suspicious ports, beaconing, lateral movement, ...) - stays at **high** at most, however much
   confirms it, and so does an attack chain whose steps were all blocked: critical is for what got through. Only your
   own *Change the severity* rules can still set critical.
4. **How reliable is the signal?** Size is not severity: a scan of 400 ports is still a scan.

| Situation | Severity |
|---|---|
| Port scan / host sweep from the internet (any size) | **no alert** - blocked scans are background noise every public IP gets, also when one reaches an open port you host; **high** if the scanner logged in, **medium** if it also got successful answers from an attack on your web server |
| Port scan / host sweep from inside | medium, up to high / critical when other sources confirm |
| Password guessing from the internet / from inside | medium / high |
| Login succeeded after failures: from the internet / from inside (5+ failures) / from inside (few failures, typos) | critical / high / medium |
| Admin (GUI / SSH / API) login from the internet / VPN login from the internet / any login from inside | high / low / info |
| Web attack: RCE / SQLi, path traversal / sensitive file, scanner signatures | medium, low, info - one step up if a request got a successful response or comes from inside. From the internet **only when something got through** (see below) |
| Web scanning (many 4xx) from the internet / from inside | low (only when a probed path answered successfully, or the address logged in) / medium |

**Web attacks and scanners from the internet** that only got errors or were blocked (CrowdSec, a WAF) are background
noise, like a blocked port scan, and raise **no alert** by default. *Settings › Data & detection*:

* *Web attacks / scanners from the internet: alert* - **through** (default): only when requests got through;
  **attacks**: also every RCE / SQL injection attempt, even a failed one; **all**: every pattern and scanner, as before.
* *… got through from (requests)* - how many attack / probe requests must get a successful answer (per address and
  pattern; a scanner: distinct probed paths in 10 minutes). Default 1. A request whose only sign is a scanner user
  agent (`curl/`, `python-requests`) is a visit, not a probe, and never counts.
* *… a successful answer is* - **2xx** (default) or **2xx+3xx** (redirects count too - often just HTTPS / login).

From inside your network web attacks and scanning always alert.
| Suricata (IDS) from the internet / from inside | a signature hit is **no alert** on its own, like CrowdSec / Q-Feeds - an internet address only once it triggers 20+ hits in 24h (one alert per address: info when IPS mode dropped every hit, else low); a device inside: high for a priority-1 signature that was NOT dropped, otherwise low and only an alert when other sources confirm it or it repeats (same signature in 6+ separate 10-minute periods, or 5+ different signatures, in 24h). *Settings › OPNsense*: which priorities count and SIDs that never do |
| CrowdSec decision for an internet IP / for an internal IP | the level of *Settings › OPNsense › CrowdSec (OPNsense) ban of an internet address: alert* (default low, info, or **off**: no alert, and the open ones are closed - the bans stay visible under *Threats › CrowdSec*; CrowdSec in Docker has its own, see [SWAG](swag.md)) / high |
| fail2ban (SWAG) banned an internet IP / an internal IP | *Settings › SWAG & CrowdSec* (default low, or off) / high |
| Honeypot touched from the internet / from inside | *Settings › SWAG & CrowdSec* (default low, or off) / high |
| Internal device contacted a threat-intel address (blocked by Q-Feeds) / internet address of a threat list probes you | low - medium / high when other sources confirm it or the device keeps coming back (blocked threat traffic in 6+ separate 10-minute periods, or to 5+ different listed addresses, in 24h - the retries of one page visit count once) / info |
| DNS tunneling, DGA names, NXDOMAIN storm | high, medium, low - each up when confirmed |
| Malicious domain looked up (blocked): 1-2 domains / 3+ | medium / high, up when confirmed |
| Suspicious outbound port (Tor, IRC, RDP, SMB, mining…) blocked / allowed | low / medium, up when confirmed |

"Blocked" in an alert means the firewall **logged a block** for it. An outbound NAT line (`nat out on pppoe0 …`, an
outbound NAT rule with logging on) is a connection that left, so it counts as allowed; a connection seen without any
pass or block line is described as "not blocked as far as the log shows", never as blocked.

"Up when confirmed" (*also seen by other sources*) counts other alerts about the same device only when they are
related or serious on their own: about the same remote address, rated high / critical, or not blocked. A blocked
lookup or connection rated low / medium elsewhere (a listed site in a browser tab) is the blocklist doing its job and
does not raise an unrelated alert, nor does a rule you closed as false positive for the device in the last 30 days.
The reason names the alerts it counted (e.g. `open alerts: tor #1290`).
| Gateway down / degraded, security service stopped / other service stopped, logs stopped | high / low, medium / low, medium |
| UniFi: switch offline / AP offline (after *Offline alerts wait*), foreign AP with your Wi-Fi name (open or strong signal: up), rogue DHCP | high / medium, medium-high, high |
| New device | low |

Severities of rules that look at a time window (scans, brute force, DNS) are re-evaluated on every run, so they can
go down again when the confirming evidence is older than 24 hours; rules that react to new events only ever go up.
