# Security checks: containers, uploads, your own rules

[← Back to the README](../README.md)

Checks that run on a schedule next to the event detections. Every one of them is **off until you switch it on**, has
its own tab under **Looking Glass web UI › Settings**, a **Check now** button where its results are shown and its last result under
*Admin › Setup & status*. All alerts they raise can be muted, re-rated, snoozed and mailed like any other alert
([Detections and alerts](detections.md)).

| Check | Page | Settings tab |
|---|---|---|
| [Container vulnerabilities](#container-vulnerabilities-cves) | Systems & devices › Unraid › Vulnerabilities | Container vulnerabilities |
| [Container changes](#container-changes-drift) | Systems & devices › Unraid › Container changes | Container changes |
| [Upload volume](#upload-volume-per-device) | a device's page | Upload volume (+ per device) |
| [Custom rules](#custom-rules) | Detection & response › Custom rules | Custom rules & ATT&CK |
| [ATT&CK matrix](#attck-matrix) | Detection & response › ATT&CK matrix | Custom rules & ATT&CK |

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
4. **Systems & devices › Unraid** › tab **Vulnerabilities** shows the result; **Compare all now** compares again at once.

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
| **Always count known exploited vulnerabilities** / **Count ONLY known exploited** | The CISA Known Exploited list overrules the severity, CVSS, EPSS and has-a-fix limits - or is the only thing that counts. It does not overrule *Leave out 'will not be fixed'*, *Hide negligible vulnerabilities* and the ignore lists. |
| **Leave out Linux kernel packages** | A container uses the host's kernel; kernel packages inside an image are not what runs. |
| **Only / Never these package types** | e.g. only `deb, apk, rpm`, or never `npm`. |
| **Leave out vulnerabilities of another operating system** | Left out when the description says it only applies on Windows, macOS, Android, iOS or a BSD ("On Windows, when …") - a container runs Linux. Decided from the text of the description; one that also names Linux is kept. |
| **Hide negligible vulnerabilities** | Severity *negligible* is not shown on the page at all (lists, Found in total, reasons, CSV). They never count or alert either, not even a known exploited one. They are kept; switching it off shows them again. |
| **Vulnerabilities / Packages / Images / File locations to ignore** | Your own lists, `*` as wildcard. A vulnerability can be limited to one image: `CVE-2024-1234 nextcloud*`. The list shows one line per vulnerability and image; when the vulnerability is in several packages built from the same source (`mariadb-client`, `mariadb-common`, …) they are listed together in that line. On the page you fill these in by ticking vulnerabilities (or the box in the table header for all of them) and pressing **Ignore…** - a popup asks whether to ignore them only in that image or in every image - or with **Ignore image** in the image list - an ignored image is marked **IGNORED** there, with the entry that causes it and a **Stop ignoring** button. **Ask the AI analyst** sends the ticked vulnerabilities to the analyst as a question. The tiles at the top are filters: click **Critical**, **High**, **Known exploited**, **Counting** or **Found in total** and the list shows exactly those. |
| **Days before a new vulnerability alerts**, **No alert for what is found the first time** | Time for the maintainer and your update routine; with the second one ticked, the first scan of an existing setup does not flood you (both off by default). |
| **Make alerts** (near the top) | *off* = no alerts at all, only the page and the reports. Otherwise *per image* (default), *per container*, or *summary* (one alert for everything). With **Alert from this many vulnerabilities** and a severity per vulnerability level. |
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
differs; **Systems & devices › Unraid › Container changes › Accept** makes the new setup the normal one (or it is
accepted by itself after *Accept a change by itself after (hours)*). Settings: **Make alerts** (off = changes are only listed on the page, no alerts), **What to watch** (tick boxes),
separate levels for **A container runs a new image** and **A new container appears** (info by default - normal after
an update), **Sensitive host folders**, **Containers to ignore**, **Check every (minutes)**. Environment variables are
compared by name and a hash of the value: values are never stored.

## Upload volume per device

Far more data sent than a device normally sends: possible data theft, or a backup you did not know about. The
firewall log has no byte counts, so the numbers come from UniFi's per-client counters - this needs the
[UniFi integration](unifi.md) **with a local account** (the API-key-only mode has no counters).

**Looking Glass web UI** › *Settings › Upload volume* › tick **Watch how much every device uploads** › Save. A device
alerts when its upload over the last window (**Look at the last (hours)**) is **N times its own normal** for that
window (and at least **…and at least (MB)**), or above a fixed amount (**Always alert above**). *Normal* is learned
per device over **Normal is learned over (days)**; nothing is compared before **Days of history before comparing**.

One upload is one alert, also when it stays in the window until the next day; its **Activity** says when the data was
sent. After you close it, a new alert comes only when the traffic since then stands out by itself and is at least as
much as what was already reported in the window. Another alert about the device does not bring it back.

**Per device.** **Looking Glass web UI** › *Systems & devices › Devices* › a device › **settings ⚙** › *Upload volume*:

* **Upload volume alerts**: *alert* / *silent* (recorded, not shown as open) / *off* - e.g. off for the backup server;
* its own **Alert at N times its normal upload**, **…but only above (MB)** and **Always alert above (MB)**.

Whole groups can be left out with **Devices to leave out** in the settings tab: addresses, networks, MAC addresses or
`tag:backup`. If the numbers on a device's page are clearly its download, switch **UniFi counter that is the upload**.

## Custom rules

Your own detections, built in the web UI without code: **Looking Glass web UI** › *Detection & response › Custom rules* › **New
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

**Detection & response › ATT&CK matrix** shows which MITRE ATT&CK tactic / technique your alerts point at, with the number of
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

Click a box for the detections behind it, and a detection (or *Show all alerts of this box*) for exactly those alerts:
the alerts page then shows only them, over the same period and status as the matrix, and says so in a line above the
list - the number there is the number in the box.

Some detections fit a box only for part of their alerts, and each alert is placed on its own facts:

| Detection | Technique |
|---|---|
| Port scan, host sweep, slow scan | from an outside address: *Active Scanning* (Reconnaissance); from a device of your own network: *Network Service Discovery* / *Remote System Discovery* (Discovery) |
| Container setup changed | always *Deploy Container*; *Escape to Host* only when the change gives the container control over the server (privileged, a dangerous capability, a sensitive host folder or the Docker socket, the host's network or process space, security switched off); *Implant Internal Image* only when it runs another image |
| Custom rule | the technique you gave that rule |

A mapping of your own (the setting above) is taken as written for every alert of that rule.
