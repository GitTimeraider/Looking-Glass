# Certificates, capacity, SMART, IP reputation, security score, checklists and own backups

[← Back to the README](../README.md)

Where things are: every "**Settings › X**" below means **Looking Glass web UI** › menu *Admin › Settings* › tab *X*.

* [Certificates](#certificates)
* [Capacity forecast](#capacity-forecast)
* [SMART trends](#smart-trends)
* [IP reputation](#ip-reputation)
* [Security score](#security-score)
* [Response checklists](#response-checklists)
* [Scheduled backups of Looking Glass](#scheduled-backups-of-looking-glass)

## Certificates

*Systems & devices › Certificates*: until when every certificate is valid, who issued it and when it changed. Checked are the
https addresses of your integrations and the hosts you add on the page (or under **Settings › Certificates › Hosts to
check**), one per line:

| Line | Meaning |
|---|---|
| `cloud.example.com` | port 443 |
| `mail.example.com:993` | another port (TLS from the start; STARTTLS is not supported) |
| `wiki.example.com @192.168.1.10` | asks 192.168.1.10 for the certificate of that name - when your own network cannot reach the public address |

The page suggests sites it saw in the logs of SWAG. They are only checked once you add them. A check is one TLS handshake
every 6 hours; no page is requested.

| Alert | When | Severity |
|---|---|---|
| `cert_expiry` | 21 days before it expires; closes by itself after the renewal | medium, high from 7 days, low when nobody validates it (self-signed) |
| `cert_changed` | no longer trusted / another issuer / replaced long before it had to be. An ordinary renewal is no alert | high / medium / low |
| `cert_unreachable` | a host you listed did not answer 3 times in a row | low |

## Capacity forecast

*Systems & devices › Capacity & disks*: when the OPNsense disks, the Unraid array, pools, disks and shares, the database of
Looking Glass and the backup repositories are full. The trend is the typical change per day over the last 30 days; one odd
day does not move it, and freeing a lot of space at once starts a new trend. A first forecast needs 7 days of history
(what the graphs already hold is used).

Looking Glass cannot see how much room the database and a repository have. Enter it under **Settings › Capacity & disks ›
Sizes**, e.g. `database = 50 GB` or `b2-offsite = 2 TB` (the repository's name in Backrest); without it only the growth is shown.
These sizes count like the *Backups* page (1 TB = 1024 GB; TB and TiB are the same here). Does the repository have a whole disk sold as
12 TB to itself? Then enter `10.9 TB`, which is what fits on it in these units.

The Unraid array, pools, disks and shares show how much is used of their size, as last read from the server, in
the units of Unraid's own web UI (1 TB = 1000 GB).

Every Backrest repository is listed. Backrest measures its size only after a *forget* or *prune* (at most once a day), not after
every backup, so the size can be some days old; the page then says from when it is. **Not measured** = never yet: Backrest web
UI › the repository › **Compute Stats** measures it now, and Looking Glass shows it within the hour (*Calculate now* is faster).
A repository that is measured rarely gets its trend from the last 180 days.

`capacity_forecast` alerts from 30 days before (medium), high within 7 days, and closes when the trend changes. Single
Unraid disks and shares do not alert by default: Unraid fills one disk after the other on purpose.

Choose which types are listed under **Settings › Capacity & disks › Show in the forecast**: *opnsense*, *array*, *pools*,
*disks*, *shares*, *database*, *repositories*. Untick *shares*, for example, when the pool they are on is listed anyway. This
only changes the list: what alerts is set separately under *Make alerts about*, and the history of a hidden type is still kept.
The Unraid array and every pool are shown as a whole, with one forecast each; the single disks are off by default.

## SMART trends

*Systems & devices › Capacity & disks › SMART trends*: reallocated, pending and uncorrectable sectors, CRC errors, media errors
and wear per disk and day, for two years. What counts is growth: 8 reallocated sectors that have been 8 for two years are
fine, 8 that were 0 last week are not (`smart_growth`: medium; high when it keeps growing; low for CRC errors, which are
nearly always the cable). **No disk is ever woken for it.**

The Unraid API has no sector counts. They come from:

| Source | What you get | Set up |
|---|---|---|
| Unraid's saved SMART tables | every value of every disk | mount one folder, see below |
| Unraid's own warnings | a value whenever Unraid warns about it | nothing |
| the array state | read errors per disk | nothing |

**Mounting the folder** (Looking Glass runs on the Unraid server):

1. **Unraid web UI** › *Docker* › click *looking-glass* › *Edit* › *Add another Path, Port, Variable, Label or Device*: Config Type
   *Path*, Container Path `/unraid/smart`, Host Path `/var/local/emhttp/smart`, Access Mode *Read Only* › *Add* › *Apply*.
   With compose, in `docker-compose.yml` under `volumes:` of looking-glass: `- /var/local/emhttp/smart:/unraid/smart:ro`
2. **Looking Glass web UI** › *Settings › Capacity & disks › SMART: folder with Unraid's SMART data*: `/unraid/smart` › *Save*. With
   several servers: `Tower = /unraid/smart` (the server's name in Looking Glass).

Unraid fills that folder itself, only from disks that are spinning anyway; a sleeping disk keeps its last value.

## IP reputation

What others know about the internet address of an alert, shown on the alert. Off until you switch it on under **Settings ›
Threat intel & traps**:

* **AbuseIPDB** - reports of abuse in the last 90 days. Needs a free key: abuseipdb.com › *Sign up* › *API* › *Create key*.
* **GreyNoise** - whether the address scans the whole internet, or came looking for you. Works without a key for a few
  addresses a day.

**What is sent:** the internet address, nothing else - never an address of your own network, of your devices, or the public
address of your firewall. Alerts from severity *high* on are looked up by themselves (*off* = only with the button **Check
reputation**). Answers are kept for 7 days, there is a daily limit per service, and a service that says "too many requests" is
left alone for as long as it asks. The result never changes the severity of an alert.

## Security score

*General › Security score*: 0 to 100 for how well things are set up and looked after, with what costs points, what to do about it,
and the course over time. It uses data that is there already. It does not rate whether you are being attacked: blocked
attacks never cost a point. What you do not have does not count, and **Does not apply** leaves a check out.

## Response checklists

An incident (*General › Incidents*) gets the steps that fit its alerts, to tick off while you work on it. Ticking a step is
written into the incident's history with your name and the time. On the incident you can add steps of your own or a whole
checklist, and take steps out.

*General › Incidents › Checklists*: seven are built in (every incident, a compromised device, a suspicious login …); change
them, switch them off or make your own. A change is for new steps: an incident keeps what it has. Off switch: **Settings ›
Data & detection › Incidents: add response checklists**.

## Scheduled backups of Looking Glass

**Settings › Own backups**: every night an encrypted backup of the database and the encryption key, read back to prove that it
can be restored. The newest 14 are kept; other files in the folder are never touched. `own_backup_failed` alerts when one fails.

1. **Looking Glass web UI** › *Settings › Own backups*: enter a **Passphrase** (at least 12 characters), tick *Back up Looking Glass
   on a schedule*, *Save*, then *Back up now*.
2. **Keep the passphrase somewhere else**, e.g. in your password manager. Without it nobody can open the backups, also not
   you. After a change, the older files still need the old one.
3. Better on another disk: the default folder is `./data/backups`, next to the data it protects. Mount another folder into the
   container, e.g. in `docker-compose.yml` `- /mnt/backup/looking-glass:/backups` (writable for the container's user, 10001 by
   default), and enter `/backups` under *Folder*.

*What to back up*: `config` leaves out logs and graphs and is small; `full` has everything and needs the size of the database as
free space while it is made.

**Restore** (shell on your Docker host, in the folder with `docker-compose.yml`; on a new machine install Looking Glass and finish
the setup wizard first):

```bash
docker compose stop looking-glass
```

```bash
docker compose run --rm looking-glass python -m lookingglass.cli restore /data/backups/<file>.lgbackup
```

It asks for the passphrase. Then:

```bash
docker compose start looking-glass
```

The file is AES-256-GCM encrypted with a key made from your passphrase (scrypt). To only decrypt one:
`python -m lookingglass.cli decrypt <file>.lgbackup <new file>.tar.gz`.
