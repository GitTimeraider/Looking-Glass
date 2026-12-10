# Speed test, maps, search, devices, export, reports, statistics, configuration export

[← Back to the README](../README.md)

Where things are: every "**Settings › X**" below means **Looking Glass web UI** › menu *Admin › Settings* › tab *X*.

* [Speed test](#speed-test)
* [Network map](#network-map) · [World map](#world-map)
* [Search everything (Ctrl+K)](#search-everything-ctrlk)
* [Device page and tags](#device-page-and-tags)
* [Export to CSV / JSON](#export-to-csv--json) · [Bulk actions on alerts](#bulk-actions-on-alerts)
* [Reports: PDF, per device / network / tag, comparison](#reports)
* [Statistics and the year in review](#statistics-and-the-year-in-review)
* [Configuration export / import](#configuration-export--import)

## Speed test

*Infrastructure › Speed test* measures your internet line on a schedule and keeps the history: download, upload,
latency, jitter, per hour of the day, and how the line does against what you pay for. **Test now** runs one at once.

Switch it on: **Settings › Speed test** › tick **Measure the internet speed on a schedule** › Save. The speed is
measured from the machine Looking Glass runs on - a slow network card or a busy server shows up in the result.

Everything about the measurement is a setting, so it can follow whatever still works in a few years:

| Setting | What it does |
|---|---|
| **How** | *http* = built in (default). *command* = run a program of your own and read its JSON output. |
| **Every (minutes)**, **Only between these hours**, **Random delay up to (minutes)** | The schedule: e.g. every 360 minutes, only `1-6` at night, not exactly on the hour. |
| **Download / Upload / Latency addresses** | One per line, tried in order until one works. Default: Cloudflare's public speed test endpoints. `{bytes}` in a download address is replaced by the size to fetch. Change them when a service disappears - any server that sends / accepts a large body works, also one of your own outside your network. |
| **Download / Upload at most (MB)**, **Each direction takes at most (seconds)**, **Parallel connections**, **Latency samples**, **Give up after (seconds)** | How much and how long. More parallel connections fill a fast line better. |
| **Use at most (GB per month)** | Scheduled tests stop for the month when this much was transferred (a metered line). 0 = no limit. |
| **Send from this local address**, **Proxy**, **Extra HTTP headers**, **Verify TLS certificates** | Test one WAN of a multi-WAN setup, go through a proxy, send an API key a test server wants. |
| **Command** and its **JSON fields / units** | For *How = command*: the program with its arguments (run as is, no shell; it must print one JSON object) and in which JSON field the download, upload, latency, jitter, server name and bytes used are, with the unit (`bit/s`, `byte/s`, `Mbit/s` …). |
| **Alert when the line is slow**, **Expected download / upload (Mbit/s)**, **Slow = below (% of expected)**, **…in this many tests in a row** | Alert `speedtest_slow`. Without expected values the median of your last 30 days is used (from 5 tests on). |
| **Alert when this many tests in a row fail**, **Alert severity**, **Keep results (days)** | Alert `speedtest_failed`; how long the history is kept. |

**Using another program** (*How = command*). The program must exist inside the container - mount it, e.g. in your
compose file on the Docker host: `- /mnt/user/appdata/lookingglass/bin/speedtest:/usr/local/bin/speedtest:ro`.
Examples for **Command** and the fields:

| Program | Command | Download field / unit | Upload field / unit | Latency | 
|---|---|---|---|---|
| Ookla `speedtest` | `speedtest --accept-license --accept-gdpr -f json` | `download.bandwidth` / `byte/s` | `upload.bandwidth` / `byte/s` | `ping.latency` |
| `iperf3` (your own server) | `iperf3 -c iperf.example.org -J` | `end.sum_received.bits_per_second` / `bit/s` | (run a second setup with `-R`) | – |

Array elements are written as `end.streams[0].bps`. When a field is not found, the error on the page lists the
top-level fields the program did print.

## Network map

*Infrastructure › Network map*: who hangs on what. With UniFi connected it is the real tree - gateway › switches /
access points › clients on their switch port or access point. Without UniFi, devices hang under the OPNsense
interface they were seen on. Every device shows its name, tags, risk score, open alerts and whether it is blocked or
quarantined; click one for its [device page](#device-page-and-tags).

**Settings › Maps & search**: **Network map: show offline devices**, **label devices with** (name / address),
**draw at most this many clients** and **devices to hide** (addresses, networks, MACs or `tag:name`).

## World map

*General › World map*: where traffic comes from or goes to, per country, for the chosen period. Views: *blocked
inbound*, *allowed inbound*, *all inbound*, *outbound*, *blocked outbound* and *threat detections*; click a country
for its top addresses and a link to the events. **Settings › Maps & search**: what to show first, the period, **your
country** (drawn apart so it does not drown the rest), **countries to leave out** and the rows in the table. The
country shapes are from Natural Earth (public domain) and are part of the image - nothing is loaded from the internet.

## Search everything (Ctrl+K)

Press **Ctrl+K** (or `/`, or click the search field at the top) and type: a page name, a device name / tag / MAC, an
IP address, an alert title or `#123`, a custom rule, a setting, a detection. Arrow keys and Enter open a hit. An IP address offers its events,
its timeline, its device page and *Block this address…*. Switch it off or change the number of results under
**Settings › Maps & search**.

## Device page and tags

Click a device's name anywhere (Devices, alerts, the network map, search) for **its own page**: who it is, where it
is connected, risk score with its history, open and past alerts, what it talked to, DNS, traffic (with UniFi), and
buttons for *Events*, *Timeline*, *Snooze its alerts*, *Device settings ⚙*, *Report…*, *Quarantine…* and *Ask the AI
analyst*.

**Tags** group devices: *Infrastructure › Devices* › **edit** on a device › *Tags* (comma separated: `kids, iot,
servers`). Click a tag above the table to filter. Tags work in:

* **alert filters** and **notification rules** (*Tags* condition) - e.g. mail only alerts about `servers`;
* **custom rules** (only events of devices with one of these tags);
* every "devices to leave out" list in Settings, as `tag:name` (upload volume, quarantine, the network map …);
* **reports** for a tag (below) and the **device list the AI gets**.

## Export to CSV / JSON

**Export CSV** / **Export JSON** on *General › Event search* (the current search), *General › Alerts* (the current
filter, or only the ticked alerts) and *Infrastructure › Devices*. **Settings › Export & PDF**: **Export at most this
many rows**, **CSV separator** (Excel in most European languages wants a semicolon), **CSV: mark as UTF-8 for Excel**,
**Times in exports** (your time zone or UTC) and **Events: include the raw data column**.

## Bulk actions on alerts

*General › Alerts*: tick alerts (the box in the header ticks all shown) and a bar appears - **Acknowledge**, **Close**,
**False positive**, **Re-open**, **Comment…** (the same comment on each), **Severity…**, **Snooze…** (the rules and source
addresses of the selection) and **Export**.

## Reports

*Tools › Reports*. Besides the standard report (daily / weekly / monthly, all or per part) there are:

**PDF.** Every report has **Download PDF** (on its page and as *pdf* in the list). Made inside Looking Glass - no
browser needed. **Settings › Export & PDF**:

| Setting | |
|---|---|
| **PDF: paper size**, **orientation** | A4 / Letter, portrait / landscape (landscape fits wide tables better) |
| **PDF: rows per table** | 15 by default; the PDF says how many more rows the report page has |
| **PDF: include the AI analysis** | off = figures only |
| **PDF: leave out empty tables** | named in one line at the end instead of a heading each |
| **PDF: footer text** | e.g. `Confidential`, on every page next to the page number |
| **PDF: font file** | a `.ttf` inside the container for scripts DejaVu Sans (in the image) does not cover, e.g. `/data/fonts/NotoSansCJK-Regular.ttf` |
| **Attach the PDF to mailed reports** | scheduled reports and the *Email* button send the PDF along |

**For one device, network or tag.** *Tools › Reports* › **Report for:** choose *a device* (MAC or IP), *a network*
(a CIDR like `192.168.30.0/24`, or an interface name as the Devices page shows it) or *a tag* › period › **Generate**.
Or from a device's page: **Report…**. The report counts what those devices sent and received: alerts, blocked
going out / coming in, threat detections, countries contacted, DNS (asked and blocked), logins, traffic (UniFi) and
activity per device.

On a schedule: **Settings › Reports › Extra scheduled reports**, one per line:

```
name | every N days | what | mail addresses (optional)
IoT weekly | 7 | tag:iot
Kids VLAN | 7 | net:192.168.30.0/24 | me@example.org
NAS monthly | 30 | device:aa:bb:cc:dd:ee:ff | me@example.org, you@example.org
```

They are written at the hour of the scheduled report (*Settings › Reports*), each covering its own N days, and mailed
when addresses are given. **AI analysis for these extra reports** (off by default - no AI cost) and **Keep extra
reports (days)** are next to it.

**Comparison with the period before.** Reports of 7 days and longer show under their key figures how they changed
against the same number of days before (*+12% vs before*). It needs data that reaches back twice the period; switch it
off with **Settings › Reports › Compare with the period before**.

## Statistics and the year in review

*Tools › Statistics*: a handful of key figures **per month** - events, firewall blocks, DNS, IDS detections, new
alerts, new devices, blocks, backups, line speed, AI cost. They are kept for years (**Settings › Reports › Keep
monthly figures (years)**, default 5), long after the events themselves are deleted. Choose a figure for the chart;
the tables show **month over month** and the **same month a year earlier**. The running month is counted again every
6 hours (**Count again** does it now). On a new installation, the months the hourly counts still cover are filled in
at the first run.

**Year in review.** In January (from the 2nd) last year's review is written by itself and mailed to the report
recipients: totals against the year before, month by month, alerts by severity, the detections that fired most, the
countries and ports blocked most. Write one yourself with **Year in review: [year] › Write** (optionally with an AI
analysis). It is a normal report: *Tools › Reports*, with PDF. Switch the automatic one off with **Settings › Reports ›
Write a year in review in January**.

## Configuration export / import

*Admin › Export / import*: your configuration as one JSON file - to move to another installation, to keep before a
big change, or to share rules.

**Export.** Tick the parts and press **Download configuration**:

| Part | What |
|---|---|
| Settings (without secrets) | everything under Settings |
| Secrets | passwords, API keys, tokens - **readable in the file**; off by default, asks before downloading |
| Alert filters, Notification rules, Custom rules, Container log rules | the rule lists |
| Devices | what *you* typed: names, notes, tags, trusted, type, own limits (by MAC address) |

Never in the file: users and their passwords, passkeys, Unraid server logins, events, alerts, reports. For a full
copy use the database backup (*Admin › Setup & status*, see [Installation](installation.md)).

**Import.** **Choose File** › tick the parts to take › **Merge** or **Replace** › **Preview** › read what would
change › **Import**.

* Nothing is written before you press Import; the preview lists every setting that would change (old → new; secrets
  only as *(set)*) and every rule that would be added or updated.
* **Merge** (default): rules with the same name are updated, new ones added, yours stay. **Replace**: the rule lists
  that are in the file are emptied first.
* Settings are always merged: a setting that is not in the file keeps its value.
* Every value goes through the same checks as the Settings pages; what is not valid is skipped and listed, the rest
  is imported. Settings a newer version wrote and this one does not know are ignored and named.
* A device that this installation has not seen yet is added with its name and tags, so it is already known (and not
  a "new device") when it shows up.
* Export and import are written to the audit log (which parts - never the content).
