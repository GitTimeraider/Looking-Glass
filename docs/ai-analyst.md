# AI analyst

[← Back to the README](../README.md)

The AI analyst, Ask AI, AI-written reports, timeouts and privacy mode.

## What it does

Chat with the model (any OpenAI-compatible endpoint; with Claude it uses Anthropic's
[OpenAI SDK compatibility layer](https://platform.claude.com/docs/en/api/openai-sdk)). It can run read-only SQL against the log database, search events, profile an
IP, read alerts, OPNsense + Unraid status, Looking Glass's own Setup & status checks and traffic statistics, CrowdSec's current bans (per address with their scenarios, type, origin and time left, for the OPNsense plugin and CrowdSec in Docker, and whether they share one Local API), its recent alerts, SWAG's bouncer / WAF blocks and CrowdSec's metrics, and answers with evidence and remediation steps.
Credentials (users, MFA secrets, API keys) are never accessible to it. Its SQL runs over a separate, read-only
database login that cannot read those tables at all (see [Security](security.md)). Data sent to the AI provider consists of the
query results the model asks for (IPs, domains, log lines) - with **privacy mode** on, local addresses and names
in them are pseudonyms (see [AI privacy mode](#ai-privacy-mode-pseudonyms)). It also reads your comments on alerts.

## What it knows about your setup

With every question and report the analyst gets a few lines about what is set up in Looking Glass: which sources
(OPNsense API and its pulls, UniFi, Unraid, Backrest, Bichon, SWAG logs with their file names, SWAG's fail2ban,
CrowdSec's Local API) are on and which are **not set up** - those send nothing by design, so it does not report them
as silent or broken. A source that is set up but sent nothing at all in 30 days (fail2ban, Suricata, Q-Feeds - e.g.
fail2ban switched off in SWAG) is treated the same. It is also told that SWAG's access logs, whatever the file is
called (e.g. `lookingglass.log` from [the site name in every request](swag.md#optional-the-site-name-in-every-request)),
are SWAG's request logs for all its sites, not Looking Glass's own traffic.

With the OPNsense API set up, it is also told which NAT port forwards redirect DNS (port 53) to your own resolver
(read with the *Firewall: NAT: Port Forward* privilege; in privacy mode only how many rules there are). Suricata on a
LAN interface sees packets *before* that redirect, so a Suricata hit to `1.1.1.1:53` is where the device wanted to
go, not where the packet ended up. The analyst only calls something a DNS bypass when the firewall logged port 53 /
853 traffic leaving on the WAN, the same check the `dns_bypass` detection makes.

It also knows how Looking Glass itself works:

* **Settings**: every setting on the Settings page with its exact path and current value (new ones are picked up
  automatically), the per-device choices on the Devices page (Risky services, Coordinated attack checks …), and
  what is *not* a setting - such as `FORWARDED_ALLOW_IPS` and the other values that come from the container's
  environment.
* **Setup & status**: it can read the same checks that page shows (a source that does not arrive or arrives twice,
  missing OPNsense API privileges, an untrusted reverse proxy) and quotes the steps listed there.
* **The newer features**: it knows the tables behind container vulnerabilities and changes, upload volume, custom
  rules, monthly statistics, device tags, quarantine and its own token use, what their alerts mean
  (`container_vuln`, `container_drift`, `upload_volume`, `custom_rule` …) and where their pages
  and settings are - and Setup & status has a line for each of them, which it reads too.
* **Detections**: what the rules mean, including the ones about devices acting together (`shared_destination`,
  `infection_spread`, `internal_pivot`, `cross_system_login` …), risky services (`proxyware`, `tunnel_service`,
  `doh_bypass` …), `slow_scan`, `exposed_service` and decoy accounts (`canary_user`).
* **When something happened**: an alert's *raised* and *last re-checked* times are when the check ran. Rules that
  look back over hours (beaconing, slow scans) also store when the traffic itself started and ended; the analyst gets
  that span with every alert and uses it for "when" and "is it still going on".
* **TLS fingerprints**: JA3 / JA4 and the server name exist only on Suricata alerts about a TLS connection, since
  OPNsense sends no TLS records of their own.

**Settings › AI analyst › Notes for the analyst**: a few short lines of your own facts it should always take into
account, e.g. *Looking Glass is only reachable over the VPN* or *the NAS uploads to the cloud every night at 2:00*.
They are sent with every question, so keep them short (at most 2,000 characters). For a single alert, a comment on
the alert works too.

## What data it can reach

Nearly everything Looking Glass stores. Its tools:

| Tool | What it reads |
|---|---|
| `sql_query` | every table except the credentials (see [Security](security.md)) |
| `search_events`, `event_detail`, `ip_profile`, `traffic_overview` | the logs |
| `list_alerts`, `alert_detail` | alerts with your comments |
| `metrics_history` | the history behind the graphs: average, minimum, maximum, first and last value and the trend per day ("when is disk 3 full?") |
| `unraid_status` | Unraid now: disks and SMART, parity, containers with their usage and restarts, VMs, UPS, sensors, notifications |
| `package_search` | which container contains a package, and in which version - also without a known vulnerability (needs the lists of *Unraid › Packages*) |
| `system_status`, `unifi_status`, `crowdsec_status`, `backup_status` | OPNsense, UniFi, CrowdSec and the backups now |
| `setup_status`, `looking_glass_settings` | Looking Glass itself |

Not stored, so not visible to it either: the OPNsense firewall rules themselves (only their descriptions and the NAT
port forwards). Hidden on purpose: credentials and the mail addresses of the notification rules.

## AI analysis: timeouts and "504 Gateway Timeout"

A report's AI analysis is an agent run of several model calls (the model looks into the data with its tools) and runs
in the background: the report opens right away, the AI part fills in when ready, and a failure shows the reason with
**Retry AI analysis**. Answers are **streamed** (*Settings › AI analyst › Stream answers*, on by default): gateways and
proxies in front of a model (OpenRouter, LiteLLM, Cloudflare, nginx) often cut off requests that send nothing for 60-100
seconds, which is what a 504 means - a streamed answer keeps the connection busy. Overload / gateway errors (429, 502,
503, 504) are retried twice. Still 504? Raise the timeout of your own proxy (e.g. LiteLLM `timeout`, nginx
`proxy_read_timeout`), use a faster model or lower *Max tool rounds*.

The **AI chat** works the same way: the question starts the run on the server and the page asks for the result
every few seconds, so a reverse proxy in front of Looking Glass itself (nginx `proxy_read_timeout`, 60 s by default)
no longer cuts long answers off.

## AI privacy mode (pseudonyms)

Off by default. When it is on, local identifiers (your private IPs, MAC addresses, device and user names, your WAN
address …) are replaced by consistent pseudonyms **before anything leaves Looking Glass**, and translated back in what
the AI returns - its answer and every query it runs. You keep seeing the real values, the tools keep querying the real
data; only the AI provider sees pseudonyms.

**Turning it on** (Looking Glass web UI › **Settings** › **AI analyst** tab):

1. Tick **Privacy mode: pseudonymize local data**.
2. Leave **Privacy mode: also replace names** ticked (device, Wi-Fi and user names), unless you only want addresses
   replaced.
3. Optional: under **Privacy mode: always replace these** enter, one per line, anything else that identifies you and
   Looking Glass cannot know - your own domain(s) (subdomains are included), your family name, a static WAN address.
4. Optional: under **Privacy mode: never replace these** enter names that should stay readable (e.g. a device whose
   name is also an ordinary word in your logs).
5. Optional: under **Privacy mode: never use these networks for fake addresses** enter networks or ranges the fake
   addresses must stay out of, one per line: `10.0.0.0/8`, a single address, or `192.168.0.0-192.168.50.255`.
6. **Save**. It applies from the next question / report on, no restart needed. A **🔒 Privacy mode** badge appears next
   to the model name on the **AI Analyst** page.

**Where it applies**: everything that is sent to the AI - the AI Analyst chat, **Ask AI** on an alert or an event, and the AI
analysis of **reports** (written by hand, scheduled, or *Retry AI analysis*; the report's statistics are sent to the AI
as part of the prompt and are pseudonymized too). Not affected (nothing goes to the AI): the report itself and its
numbers, report and notification **mails** (they go through your own mail server and keep the real values), and
*Test connection* (sends only "Reply with OK").

**Example** - what the AI receives for one log line, and what you read in the answer:

| | |
|---|---|
| In the database | `Accepted password for john from 192.168.1.20 (Johns-iPhone, aa:bb:cc:11:22:33) via 84.12.33.4` |
| Sent to the AI | `Accepted password for user-p9rd from 192.168.124.20 (iphone-9hfj, aa:bb:cc:9d:06:7a) via 198.51.100.41` |
| The AI answers | "*iphone-9hfj* (192.168.124.20) logged in as *user-p9rd* …" |
| You read | "*Johns-iPhone* (192.168.1.20) logged in as *john* …" |

| Replaced | By |
|---|---|
| Private IPv4 (10/8, 172.16/12, 192.168/16, 100.64/10) | another network of the same range, per /24; the last number stays (`.1` is still the gateway), so subnets and CIDR filters keep working - see *How fake addresses are chosen* below |
| Your own public / WAN addresses (OPNsense interfaces, *Extra internal networks*) | documentation addresses `203.0.113.x`, `198.51.100.x`, `192.0.2.x` |
| IPv6: unique local `fd…`, your own prefixes, link-local | a fake site prefix (`2001:db8:…` / `fd…`), the subnet id stays, a random interface id (it can contain the MAC) |
| MAC addresses | the vendor part (first three bytes) stays, the rest is random |
| Email addresses | `mail-xxxx@example.net` |
| *Also replace names* (on by default): device names / UniFi aliases, Wi-Fi names (also neighbouring ones - they can locate you), user names that logged in, Unraid server names | tokens such as `iphone-k7q2`, `ssid-iot-m3xa`, `user-p9rd` - a generic word in the name (iphone, camera, tv …) is kept as a hint |
| *Always replace these*: your domains (with subdomains), family names, a street … | `name-xxxx`, `domain-xxxx.example` |

**How fake addresses are chosen**: per /24. Devices in the same /24 get fake addresses in the same fake /24 with the
same last number (`192.168.20.3` and `192.168.20.7` → `192.168.120.3` and `192.168.120.7`), a device in another /24
gets a different fake /24, and the private range stays the same (192.168.x stays 192.168.y), so the AI still sees which
devices share a network / VLAN. Subnets smaller than a /24 keep their exact structure; a subnet larger than a /24
(e.g. a /16 with devices in several /24s) becomes several unrelated fake /24s. The fake networks are picked at random
but never one of your own networks (devices, OPNsense interfaces, *Extra internal networks*) and never one listed
under *never use these networks for fake addresses* - when a whole range is excluded, another private range is used,
and fake addresses already in an excluded network are replaced on the next question.

Not replaced, because the analysis needs them and they don't identify you on their own: internet addresses, domains,
ports, countries, container / program names, rule names and signatures. Generic names (root, admin, nas, router …) and
the entries under *Never replace these* stay readable.

Good to know:

* Values are replaced by kind **everywhere** (columns, raw log lines, alert titles, report data, your own question),
  never per field, so the model always sees one consistent picture. A device keeps its pseudonym in every request,
  report and conversation (stored in the table `ai_pseudonyms`, a few kB).
* Conversations and reports are stored with the real values, and only the outgoing request is changed, so turning the
  mode on or off never breaks an old conversation. Logs and the database don't grow (apart from that small table).
* Free text in log lines (container logs, file paths, notifications) can still hold a name Looking Glass does not
  know: add it under *Always replace these*. The AI provider still knows *your account*; for complete privacy use a
  local model (Ollama, LM Studio).
* Costs a few milliseconds per request; the analysis stays about as good - only meaning carried by a name is lost.
* If the pseudonyms cannot be prepared (e.g. the database is unreachable), the request is **not sent** - the mode never
  falls back to sending the real values.
* *Settings › Data & detection › Delete collected data › AI analyst conversations* also empties `ai_pseudonyms`; devices simply get new
  pseudonyms from then on (stored conversations keep working, they hold the real values).
* **See for yourself what is sent**: open a chat on the **AI Analyst** page and click **What the AI sees** (top right
  of the conversation). It shows the whole conversation exactly as the AI receives it with your next question - the
  instructions (system prompt), your questions, the queries the AI ran, the data returned to it and its answers. The
  pseudonyms are highlighted: hover one to see the real value it stands for, or click / tap it to swap. A real name you
  can still read there was not recognised - add it under *Always replace these*. With privacy mode off the same view
  shows that everything is sent as it is. Click the button again for the normal view.

## Automatic triage of new alerts

Off by default. **Looking Glass web UI** › *Settings › AI analyst* › tick **Let the AI look at new alerts by itself** ›
Save. For every new open alert that passes the settings, the analyst investigates with its read-only tools and writes
a verdict - *likely benign*, *needs attention* or *likely malicious* - with a confidence, a short summary, its reasons
and what to do next. You see it on *General › Alerts* (a coloured pill on the alert, the full text when you open it;
**AI triage** on an alert runs or repeats it by hand) and in notification mails.

It never closes, mutes or blocks anything. The only thing it may do by itself, and only when you choose so, is set a
*likely benign* alert to acknowledged.

| Setting | What it does |
|---|---|
| **Triage alerts from severity** | e.g. *high*: medium and lower are not looked at |
| **Triage only these rules** / **Never triage these rules** | rule names, one per line (e.g. never `new_device`) |
| **Triage only alerts about your own devices** | skips alerts whose source is an internet address |
| **Wait before triage (minutes)** | lets an alert collect evidence first - and skips it when it closed by itself meanwhile |
| **At most this many triages per hour / per day** | the cost brake; what is over the limit is not triaged |
| **Triage: tool rounds** | how deep it may dig per alert |
| **Triage again when the severity rises** | a second look after an escalation |
| **Triage: extra instructions** | your own words, e.g. "the NAS uploads backups to Backblaze every night" |
| **When the verdict is 'likely benign'** | *nothing* (default) or *acknowledge* |
| **Hold notification mails for the verdict (minutes)** | a mail waits at most this long so it can include the verdict; 0 = never held |
| **Triage: put the verdict in notification mails** | off = mails stay as they were |
| **Triage: privacy mode** | *follow* / *on* / *off* - see [below](#privacy-mode-and-the-newer-ai-features) |

**No verdict?** The alert says why. *General › Alerts* shows a label for alerts your settings do want triaged: **AI:
waiting**, **AI: not triaged** (e.g. closed before its turn, with what held it up: the limit per hour, the budget ...) or
**AI: failed**; hover it or open the alert for the reason. Alerts that are left out on purpose (severity too low, rule on
the skip list, silent, snoozed, a known false positive) only say so when you open them. Reasons are written while automatic
triage is on; alerts from before this feature have none.

## Proposed actions (with your approval)

Off by default: *Settings › AI analyst* › **Let the AI propose actions**, and tick under **Actions it may propose**
what you allow: *block*, *snooze*, *mute filter*, *close alert*, *change severity*.

In a conversation (*Tools › AI Analyst*) the analyst can then propose such an action. It appears as a card under its
answer with **Approve** and **Dismiss**. **Nothing happens until you press Approve.** Approve runs the action as you,
through the same code and safety checks as the buttons on the Alerts / Blocked addresses / Snooze pages (never-block
list, your own address, internal addresses …), and writes it to the audit log.

## Event search in plain language

*Settings › AI analyst* › **Event search in plain language**. Then on *General › Event search* type a question in the
**Ask** box - "what did the TV do last night", "blocked connections to Russia this week" - and press Enter. The AI only
fills in the search fields: you see which fields it chose, Looking Glass checks each of them, and the search itself
runs locally as always. **Plain-language search: send the device list** sends the names and addresses of your devices
along so "the TV" can become its address; switch it off to send only the question.

## Privacy mode and the newer AI features

All of the above go through [privacy mode](#ai-privacy-mode-pseudonyms):

* **Automatic triage** - *Triage: privacy mode*: **follow** (as the general *Privacy mode* switch), **on** or **off**
  for triage alone. E.g. *on* for triage (it runs unattended over all your alerts) while your own conversations go
  without. The verdict you read always shows the real names and addresses.
* **Plain-language search** - *Plain-language search: privacy mode*: **follow** / **on** / **off** for this feature
  alone. With privacy mode the question and the device list go out with pseudonyms; the fields that come back are
  translated to the real addresses before the search runs.
* **Proposed actions** are made inside a conversation and follow that conversation's privacy mode: the AI only sees
  pseudonyms, and the card - and Approve - use the real address.
* **Report analyses** (standard, per device / network / tag, year in review) follow the general switch, as before.

## API connections and models

*Settings › AI analyst* starts with two lists:

* **API connections** - where models are reached: a name, an OpenAI-compatible **API base URL** and its **API key**
  (stored encrypted, never shown again). Anthropic `https://api.anthropic.com/v1/`, OpenAI `https://api.openai.com/v1/`,
  a gateway such as OmniRoute or LiteLLM, or a local Ollama `http://<host>:11434/v1/` (no key needed there: enter any
  word, e.g. `none`). **Test connection** reads the connection's model list.
* **Models** - the models the analyst can use: your **name** for it (shown in the model picker), the **connection** it
  goes through, the provider's **model** name and its **prices** per million input / output tokens (0 = a subscription
  or free). One API key serves as many models as you like: under *Add models from a connection* pick the connection,
  press **Load models** (it asks the endpoint which models it offers), tick the ones you want and **Add ticked** - or
  type several names at once. **Edit** a model to rename it or set its prices; **Test** sends it one tiny question.

One model is the **default** (**Make default** on any other): alert triage, scheduled and manual reports,
plain-language search and new conversations use it. The default model, and the connection it goes through, cannot be
removed while other models are left.

On *Tools › AI Analyst*, the **model** picker in the header (grouped by connection) chooses who answers. A
conversation remembers its model: open it again and the picker shows it; change the picker and the next answers come
from the new model. When a model is removed, its conversations continue with the default one.

**Upgrading**: the AI address, key, model and prices of earlier versions become the first connection and the default
model, once, at the first start. `AI_BASE_URL` / `AI_API_KEY` / `AI_MODEL` from the environment do the same on a new
installation.

**Privacy mode** works the same for every model and connection: whichever model answers, local addresses and names
are replaced by pseudonyms before anything is sent, and translated back in the answer.

## Usage and cost

*Tools › AI Analyst › Usage & cost* shows the tokens and the cost per day, per kind of work (conversations, report analysis,
alert triage, plain-language search) and per model, and the latest runs. Set under *Settings › AI analyst*:

* **Currency sign** - the prices themselves are set per model (Models › Edit); without prices only tokens are counted. A run marked *estimated* came from an endpoint that reports no token counts (about four
  characters per token).
* **Monthly budget** - when this month's cost passes it, the automatic work (alert triage, the analysis of scheduled
  reports) stops until next month. Your own questions always work. 0 = no limit.
* **Keep the usage log (days)**.

Every request is counted for the model that answered, with **that model's prices** (Settings › AI analyst › Models).
The page shows a card per API connection - each of its models with this month's cost or tokens, and the limits the
provider reports for that key - and the totals and charts of all models together. The monthly budget counts all
models together.

### Limits per model: Claude, ChatGPT, API keys

Each model's limits belong to its own connection (address + key), so a Claude and a ChatGPT model each show their own:

* **Subscription windows** (Claude Pro / Max, ChatGPT Plus / Pro through Codex) - the 5-hour window and the week, for a
  model **without prices** (see the next section). Read from the gateway (OmniRoute) with that model's address and key,
  or from the headers the provider sends along with every answer: `anthropic-ratelimit-unified-…` (Claude) or
  `x-codex-primary-…` / `x-codex-secondary-…` (ChatGPT / Codex), when the endpoint passes them on.
* **API rate limits** (an API key with prices: OpenAI, Anthropic) - how much of the provider's per-minute request and
  token limits is used, from the `x-ratelimit-…` (OpenAI) or `anthropic-ratelimit-requests-…` / `-tokens-…` (Anthropic)
  headers of the answers. Shown whenever the provider sends them; they never pause anything.

*Subscription: pause automatic AI work at this percentage* looks at the **default model** only - that is the one the
automatic work uses.

### With a Claude subscription instead of a price per token

A Claude subscription (Pro / Max - the login Claude Code uses, reached through a gateway such as OmniRoute that offers
it as an OpenAI-compatible endpoint) has no price per token. What counts there is how much of the **5-hour window**
and of the **week** is used. For a model without prices, *Tools › AI Analyst › Usage & cost* shows on its connection's card
with every limit of the connection: the percentage used and when it starts again. Tokens and runs are still counted
below it.

**Nothing extra to fill in in Looking Glass**: the numbers are asked from the gateway with the connection's *API base URL* and
*API key* (`<address>/v1/me/status`).

One thing to switch on, once, **in OmniRoute** (web UI › *API keys* › the key Looking Glass uses): **Own Cost and
Token Usage** and **Shared Account Quota**. Without them the gateway refuses the question and the card says so. A key
with the *manage* scope works too (the dashboard API is asked then, which also knows the connection names).

*Settings › AI analyst*:

* **Subscription: show the 5-hour and weekly window** - *auto* (when no prices are set), *on*, *off*.
* **Subscription: pause automatic AI work at this percentage** - e.g. `80`: when a limit is that full, alert triage
  and the analysis of scheduled reports wait until it starts again, so the rest is left for you (also for Claude Code
  itself - it is the same allowance). Your own questions always work. 0 = never.
* **Subscription: ask the gateway at most every (minutes)** - 5 by default; **Refresh** on the card asks at once.

With several connections behind the key, each limit is named with its connection. An AI address that is no such
gateway (Anthropic's API itself, Ollama …) has nothing to report: the card stays empty and nothing is flagged - set
the first setting to *off* to hide it. As a fallback, the percentages Anthropic sends along with every answer
(`anthropic-ratelimit-unified-…` headers) are used when the endpoint passes them on.
