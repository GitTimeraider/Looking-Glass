# Security notes

[← Back to the README](../README.md)

How logins, secrets and the AI analyst are protected, and how to run Looking Glass safely.

## Security notes

* Login = password (scrypt-hashed) + mandatory TOTP or passkey; failed logins are rate limited per IP and per
  account (20 wrong tries lock an account's login for 15 minutes) and logged. Password changes and resets
  invalidate all other sessions. Authenticator secrets and the session signing key are stored encrypted with the
  key file: a copy of the database alone cannot forge a login or pass MFA.
* **Behind a reverse proxy** (SWAG, Caddy, Nginx Proxy Manager): set `FORWARDED_ALLOW_IPS` to the proxy's address
  or network. Only that proxy's `X-Forwarded-For` header is believed then; without it every visitor is seen with
  the proxy's address (*Setup & status* tells, with the address to use). Nobody else can pick the address the
  login limits and the audit log see.
* Every page is sent with a Content-Security-Policy (the browser loads and contacts nothing but Looking Glass
  itself, no framing by other sites), `nosniff` and a same-origin referrer policy.
* Put Looking Glass on your LAN / management network; don't expose port 8080 to the internet (use a VPN or a reverse
  proxy with TLS if you need remote access).
* The setup code and the reset code only appear in the container log, so setting up a fresh instance or resetting
  a login requires access to the Docker host. Until the wizard is finished, only the wizard is served.
* No passwords or API keys need to be in environment variables (which anyone who can run `docker inspect` can read).
  The database connection is stored encrypted in `/data/database.conf` (mode `0600`). The key is in the same
  folder, because the app must be able to start on its own. So the encryption protects copies of that one file,
  not someone who can read the whole data folder; that folder is readable only by the container user. The
  bundled PostgreSQL reads its password from `secrets/db_password` only when the database is first created.
* Integration credentials are stored encrypted in the database with a key kept only in the data volume, are
  never returned by the UI/API, and are not readable by the AI analyst's SQL tool. The environment holds no API keys.
* **Audit log** (*Admin › Audit log*): every login (also failed ones), log-out, reset and change made in the web UI,
  with user, address and result; settings are logged by name only, never their values. Kept for a year.
* A **backup** file (*Settings › Data & detection › Backup*) contains the encryption key, so it opens every stored
  credential: making one needs your password, it is recorded in the audit log, the file is deleted from the server
  after the download (or after an hour), and you should keep it as safe as your passwords.
* **Blocking** never blocks the address you are using, OPNsense itself or the *Internet addresses: never block* list, blocks internal
  addresses only by hand after a warning, and only fills an alias - your firewall rules decide what it does.
* Set *Settings › Ingestion & network › Syslog allowed senders* to your OPNsense IP (and the other devices that
  send logs) so nobody else can inject log lines; *Setup & status* reminds you while the list is empty. Unlisted
  senders are not read at all over TCP, and one TCP message is at most 64 KiB.
* The AI's SQL tool only accepts `SELECT`, with a statement timeout, and runs over a database login of its own
  (`lg_ai_…`, made automatically, password only in memory) that can read nothing but the tables without
  credentials (and not the mail addresses of the notification rules): what the model was talked into by a log line,
  PostgreSQL itself refuses. This needs a database
  user that may create roles (the bundled PostgreSQL's may); otherwise the SQL tool is off (the analyst's
  other tools still work) and *Setup & status* says what to change.
* A stored password, token or API key only goes to the address it was entered for: when you change the server address
  of an integration (or test another one), its credentials have to be entered again.
* *Settings › AI analyst › Privacy mode* keeps your local addresses, MAC addresses and names away from the AI provider
  (it sees consistent pseudonyms) - see [AI privacy mode](ai-analyst.md#ai-privacy-mode-pseudonyms). For no data leaving your network
  at all, use a local model (Ollama, LM Studio).

* **Configuration export** (*Admin › Export / import*): the file never holds users, passwords of users or passkeys.
  API keys and other secrets are only in it when you tick *Secrets* - then they are readable; treat that file like a
  password list. Every export and import is in the audit log.
* **Scheduled backups** (*Settings › Own backups*) are encrypted with your passphrase before they reach the backup folder;
  downloading one asks for your password.
* **Certificate checks** open a TLS connection to the hosts you list and to your integrations, nothing else.
  **IP reputation** (off by default) sends the internet address of an alert to AbuseIPDB / GreyNoise, never one of yours.
* **Outbound connection of the optional checks** (off by default): Grype's vulnerability database download,
  described with its settings in [Security checks](security-checks.md).
