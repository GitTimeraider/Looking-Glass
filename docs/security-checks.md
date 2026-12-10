# Security checks: containers, certificates, exposure, uploads, firewall rules, your own rules

[← Back to the README](../README.md)

Checks that run on a schedule next to the event detections. Every one of them is **off until you switch it on**, has
its own tab under **Looking Glass web UI › Settings**, a **Check now** button on its page and its last result under
*Admin › Setup & status*. All alerts they raise can be muted, re-rated, snoozed and mailed like any other alert
([Detections and alerts](detections.md)).

| Check | Page | Settings tab |
|---|---|---|
| [Container vulnerabilities](#container-vulnerabilities-cves) | Infrastructure › Container security › Vulnerabilities | Container vulnerabilities |
| [Container changes](#container-changes-drift) | Infrastructure › Container security › Changes | Container changes |
| [TLS certificates](#tls-certificates) | Infrastructure › Exposure & hygiene › Certificates | Certificates |
| [External exposure](#external-exposure) | Infrastructure › Exposure & hygiene › From the internet | External exposure |
| [Upload volume](#upload-volume-per-device) | a device's page | Upload volume (+ per device) |
| [Firewall rule hygiene](#firewall-rule-hygiene) | Infrastructure › Exposure & hygiene › Firewall rules | Firewall rule hygiene |
| [Custom rules](#custom-rules) | General › Custom rules | Custom rules & ATT&CK |
| [ATT&CK matrix](#attck-matrix) | General › ATT&CK matrix | Custom rules & ATT&CK |

## Container vulnerabilities (CVEs)

Known vulnerabilities in the packages of your containers. [Syft](https://github.com/anchore/syft) already lists what
is inside every image ([Unraid › Container packages](unraid.md#container-packages-unraid--packages)); [Grype](https://github.com/anchore/grype),
also included in the Looking Glass image, compares that list with its vulnerability database.

**Set it up**

1. Container packages must work first: **Looking Glass web UI** › *Settings › Unraid servers › Container packages* ›
   switch on, Save (see the Unraid page).
2. **Looking Glass web UI** › *Settings › Container vulnerabilities* › tick **Check container packages for known
   vulnerabilities** › Save.
3. The first run downloads Grype's database (a few hundred MB) to `/data/grype`: the container needs outbound HTTPS
   to `grype.anchore.io` (and the hosts it redirects to). Nothing about your images is sent anywhere - the database
   is downloaded and compared locally.
4. **Infrastructure › Container security** shows the result; **Check now** starts a check at once.

**What counts - and why the list stays short.** Everything Grype reports is stored, but only what passes the settings
*counts* (alerts, goes into reports). The page has three views: **Counting**, **Left out** (found by Grype but
left out by a setting - with the reason for every row) and **Solved**. Changing a setting takes effect at once; no image is read again.

| Setting | What it does |
|---|---|
| **Which containers count** | *running* (default): only images with at least one running container. Images no container uses are never checked. |
| **Only what is in the final file system** | On (default): only packages that exist in the image as it runs. Files of build stages and files a later layer deleted are left out. |
| **Operating system match** | *strict* (default): a vulnerability in a deb / apk / rpm package only counts when the advisory is for the image's own distribution and release (Debian 12, Alpine 3.20 …). Advisories of other distributions and guesses by product name are dropped. |
| **How sure the match must be** | *exact-direct* and *exact-indirect* by default; *cpe* (matched by product name only - many false positives) is off. |
| **Lowest severity / CVSS / EPSS** | Thresholds. EPSS is the estimated chance (in %) that a vulnerability is exploited in the next 30 days. |
| **Only vulnerabilities that have a fix**, **Leave out 'will not be fixed'** | Hide what you cannot do anything about. |
| **Always count known exploited vulnerabilities** / **Count ONLY known exploited** | The CISA Known Exploited list overrules the thresholds - or is the only thing that counts. |
| **Leave out Linux kernel packages** | A container uses the host's kernel; kernel packages inside an image are not what runs. |
| **Only / Never these package types** | e.g. only `deb, apk, rpm`, or never `npm`. |
| **Vulnerabilities / Packages / Images / File locations to ignore** | Your own lists, `*` as wildcard. A vulnerability can be limited to one image: `CVE-2024-1234 nextcloud*`. The page's **Ignore…** button on a row fills these in. |
| **Days before a new vulnerability alerts**, **No alert for what is found the first time** | Time for the maintainer and your update routine; with the second one ticked, the first scan of an existing setup does not flood you (both off by default). |
| **Alerts** | *per image* (default), *per container*, *summary* (one alert for everything) or *off* (page and reports only). With **Alert from this many vulnerabilities** and a severity per vulnerability level. |
| **Check every image again every (hours)**, **Update the database every (hours)**, **Keep solved vulnerabilities listed (days)** | The schedule. |
| **Grype program**, **Extra Grype arguments**, **Extra environment for Grype**, **Time limit per image** | For another Grype version, a proxy (`HTTPS_PROXY=…`) or a mirror of the database. |

An alert closes by itself when its vulnerabilities are gone (you updated the container) or no longer count.

## Container changes (drift)

Remembers how every container is set up and tells you when that changes in a risky way: it became **privileged**, got
the **Docker socket** or a sensitive host folder, publishes a **new port**, moved to the **host network**, runs as
**another user**, lost its apparmor / seccomp profile, got new capabilities - or runs **another image**.

**Set it up**

1. It reads the Docker API of each Unraid server (*Settings › Unraid servers › your server › Docker API*). With a
   `docker-socket-proxy` in front: **Unraid web UI** › *Docker* › `docker-socket-proxy` › *Edit* › variable
   `CONTAINERS` = `1` › *Apply*.
2. **Looking Glass web UI** › *Settings › Container changes* › tick **Watch containers for risky changes** › Save.

The first time a container is seen, its setup is accepted as it is. A later change raises an alert that lists what
differs; **Infrastructure › Container security › Changes › Accept** makes the new setup the normal one (or it is
accepted by itself after *Accept a change by itself after (hours)*). Settings: **What to watch** (tick boxes),
separate levels for **A container runs a new image** and **A new container appears** (info by default - normal after
an update), **Sensitive host folders**, **Containers to ignore**, **Check every (minutes)**. Environment variables are
compared by name and a hash of the value: values are never stored.

## TLS certificates

Connects to each address, reads its certificate and warns **before it expires** (low at 21 days, high at 7 - both
settings), when it **changes unexpectedly** (not a renewal close to expiry), is **for another name**, or the address
**does not answer**. Only a TLS handshake is made; no request is sent.

**Looking Glass web UI** › *Settings › Certificates* › tick **Watch TLS certificates** › choose **Which certificates**:
*swag sites* (every site SWAG served lately), *integrations* (OPNsense, UniFi, Unraid, Backrest, Bichon, CrowdSec as
entered under Settings) and *manual* (**Extra addresses**, one `host:port` per line) › Save. **Reach SWAG sites
through** lets you check the sites on SWAG's internal address when their public names do not resolve from inside.
Result: *Infrastructure › Exposure & hygiene › Certificates*.

## External exposure

What the internet sees of your public address, compared with what you meant to open. An outside service is asked
which ports are open on your address - by default [Shodan InternetDB](https://internetdb.shodan.io) (free, no account;
it answers from scans Shodan made earlier, **only your IP address is sent**). Ports that are neither a port forward in
OPNsense nor on your own list raise an alert; so can vulnerabilities the service derives from version banners.

**Looking Glass web UI** › *Settings › External exposure* › tick **Check what the internet sees of you** › Save.
Everything is a setting, so another service can be used later: **Scan service URL** (`{ip}` is replaced), the **JSON
fields** with the open ports and the vulnerabilities, where **Your public address** comes from (*opnsense*, a
*lookup* service or *manual*), **Other ports that are meant to be open**, the two alert levels, **Vulnerabilities to
ignore**. **Also try the ports yourself** connects from Looking Glass - from inside your network that only says
something when OPNsense reflects port forwards.

## Upload volume per device

Far more data sent than a device normally sends: possible data theft, or a backup you did not know about. The
firewall log has no byte counts, so the numbers come from UniFi's per-client counters - this needs the
[UniFi integration](unifi.md) **with a local account** (the API-key-only mode has no counters).

**Looking Glass web UI** › *Settings › Upload volume* › tick **Watch how much every device uploads** › Save. A device
alerts when its upload over the last window (**Look at the last (hours)**) is **N times its own normal** for that
window (and at least **…and at least (MB)**), or above a fixed amount (**Always alert above**). *Normal* is learned
per device over **Normal is learned over (days)**; nothing is compared before **Days of history before comparing**.

**Per device.** **Looking Glass web UI** › *Infrastructure › Devices* › a device › **settings ⚙** › *Upload volume*:

* **Upload volume alerts**: *alert* / *silent* (recorded, not shown as open) / *off* - e.g. off for the backup server;
* its own **Alert at N times its normal upload**, **…but only above (MB)** and **Always alert above (MB)**.

Whole groups can be left out with **Devices to leave out** in the settings tab: addresses, networks, MAC addresses or
`tag:backup`. If the numbers on a device's page are clearly its download, switch **UniFi counter that is the upload**.

## Firewall rule hygiene

Which OPNsense rules **never match**, which are **wide open** (allow any to any) and which are disabled leftovers.
Nothing is changed in OPNsense.

1. **OPNsense web UI** › *System › Access › Users* › your Looking Glass API user › add the privilege **Diagnostics:
   Firewall statistics** (and **Firewall: Rules** for the rule details, OPNsense 25.7+) › Save.
2. **Looking Glass web UI** › *Settings › Firewall rule hygiene* › tick **Keep track of which firewall rules are
   used** › Save.

pf resets its counters whenever the rules are reloaded, so *unused* is judged from what Looking Glass itself saw: no
growth for **Unused after (days without a match)** since it first saw the rule - expect the first results after that
many days. **Alerts**: *off* (page only), *monthly* (one alert on the first of the month) or *new* (when a rule
becomes unused or a new any-to-any rule appears). **Rules to leave out** takes descriptions with `*`.

## Custom rules

Your own detections, built in the web UI without code: **Looking Glass web UI** › *General › Custom rules* › **New
rule**.

A rule is an Event search plus a count: *"more than N matching events (or N different ports / destinations / users …)
within M minutes, per source address (or destination, user, domain, host - or in total)"*.

1. Fill in the **conditions** - the same fields as *General › Event search*. Tip: build the search there first, then
   press **Make a rule from this search…**.
2. Choose **Group by**, **Count** (events, or different values of a column), **Threshold** and **Window (minutes)**.
3. Give it a **title**, a **severity**, optionally **tags** (only events of devices with one of these tags) and an
   **ATT&CK technique** (e.g. `T1110.003`).
4. **Preview** shows what it would have found in the last 24 hours. Save.

A rule that fired waits its **cooldown** before alerting about the same thing again. Global switches: *Settings ›
Custom rules & ATT&CK* › **Run your own rules** and **At most this many alerts per rule and run**.

## ATT&CK matrix

**General › ATT&CK matrix** shows which MITRE ATT&CK tactic / technique your alerts point at, with the number of
alerts per technique in the chosen period; click a technique for its alerts. The mapping is coarse and hand-made: an
alert says "this looks like technique X". Change it under *Settings › Custom rules & ATT&CK › ATT&CK: your own
mapping*, one line per rule:

```
port_scan = T1046
my_rule = T1552@credential-access
new_device =
```

(`rule =` with nothing after it takes the rule off the matrix; `@tactic` places a technique Looking Glass does not
know yet.)
