-- Looking Glass schema. Idempotent: executed on every start.

-- events: partitioned by day (partitions.py makes the daily tables, the indexes and converts an older, unpartitioned
-- table at the first start). No primary key: PostgreSQL wants the partition column in it; ids come from one sequence.
CREATE SEQUENCE IF NOT EXISTS events_id_seq;
CREATE TABLE IF NOT EXISTS events (
    id           BIGINT NOT NULL DEFAULT nextval('events_id_seq'),
    ts           TIMESTAMPTZ NOT NULL,
    received_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    source       TEXT NOT NULL,            -- firewall, nginx, unbound, crowdsec, suricata, qfeeds, auth, vpn, dhcp, system
    host         TEXT,
    program      TEXT,
    severity     SMALLINT NOT NULL DEFAULT 6,  -- syslog severity 0 (emerg) .. 7 (debug)
    action       TEXT,                     -- pass/block/drop/ban/alert/login_failed/...
    src_ip       INET,
    src_port     INTEGER,
    dst_ip       INET,
    dst_port     INTEGER,
    proto        TEXT,
    interface    TEXT,
    direction    TEXT,
    username     TEXT,
    domain       TEXT,
    src_country  TEXT,
    dst_country  TEXT,
    message      TEXT,
    data         JSONB,
    uid          TEXT                      -- dedupe key for API-pulled records (unique through event_uids)
) PARTITION BY RANGE (ts);
-- indexes: partitions.INDEXES and db.BACKGROUND_INDEXES (defined on the parent, every partition gets its own)

-- dedupe keys of API-pulled events: a unique index cannot span partitions. Rows go with the retention.
CREATE TABLE IF NOT EXISTS event_uids (
    uid TEXT PRIMARY KEY,
    ts  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS event_uids_ts_idx ON event_uids (ts);

CREATE TABLE IF NOT EXISTS metrics (
    ts     TIMESTAMPTZ NOT NULL DEFAULT now(),
    name   TEXT NOT NULL,
    labels TEXT NOT NULL DEFAULT '',
    value  DOUBLE PRECISION NOT NULL
);
CREATE INDEX IF NOT EXISTS metrics_name_ts_idx ON metrics (name, labels, ts DESC);

-- latest result of every OPNsense API call (system status, gateways, ...)
CREATE TABLE IF NOT EXISTS snapshots (
    key  TEXT PRIMARY KEY,
    ts   TIMESTAMPTZ NOT NULL DEFAULT now(),
    data JSONB
);

CREATE TABLE IF NOT EXISTS alerts (
    id          BIGSERIAL PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    rule        TEXT NOT NULL,
    severity    TEXT NOT NULL,             -- info, low, medium, high, critical
    title       TEXT NOT NULL,
    description TEXT,
    src_ip      INET,
    dst_ip      INET,
    count       INTEGER NOT NULL DEFAULT 1,
    status      TEXT NOT NULL DEFAULT 'open',  -- open, acknowledged, closed
    fingerprint TEXT NOT NULL,
    data        JSONB
);
CREATE INDEX IF NOT EXISTS alerts_status_idx ON alerts (status, last_seen DESC);
CREATE INDEX IF NOT EXISTS alerts_fp_idx ON alerts (fingerprint, status);

-- devices seen through DHCP leases / ARP, used for "new device" detection
CREATE TABLE IF NOT EXISTS devices (
    mac        TEXT PRIMARY KEY,
    ip         INET,
    hostname   TEXT,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS reports (
    id         BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    period_h   INTEGER NOT NULL,
    title      TEXT NOT NULL,
    data       JSONB NOT NULL,
    ai_summary TEXT
);

CREATE TABLE IF NOT EXISTS ai_chats (
    id         BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    title      TEXT NOT NULL,
    messages   JSONB NOT NULL DEFAULT '[]'::jsonb
);
-- the model the conversation is held with (an ai_api_models id; NULL = the default model)
ALTER TABLE ai_chats ADD COLUMN IF NOT EXISTS model_id TEXT;

CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value JSONB
);

-- ---------------------------------------------------------------- auth ---
CREATE TABLE IF NOT EXISTS users (
    id              BIGSERIAL PRIMARY KEY,
    username        TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    totp_secret     TEXT,
    totp_enabled    BOOLEAN NOT NULL DEFAULT false,
    session_version INTEGER NOT NULL DEFAULT 1,   -- bumped on password/MFA reset to invalidate sessions
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login      TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id            BIGSERIAL PRIMARY KEY,
    user_id       BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL UNIQUE,          -- base64url
    public_key    BYTEA NOT NULL,
    sign_count    BIGINT NOT NULL DEFAULT 0,
    name          TEXT NOT NULL,
    transports    JSONB,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used     TIMESTAMPTZ
);

-- ------------------------------------------------------------ devices+ ---
ALTER TABLE devices ADD COLUMN IF NOT EXISTS vendor TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS interface TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS sources TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE devices ADD COLUMN IF NOT EXISTS lease_type TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS lease_expires TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS online BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS notes TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS trusted BOOLEAN NOT NULL DEFAULT false;
-- where the name came from (manual, dnsmasq-static, dhcp-*, dns, arp, unifi); a better source replaces a worse one
ALTER TABLE devices ADD COLUMN IF NOT EXISTS name_source TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS name_rank SMALLINT NOT NULL DEFAULT 0;
-- where the device is connected, from UniFi: "wifi" / "wired", "AP Living room · Home (5 GHz)" / "Switch Office port 5"
ALTER TABLE devices ADD COLUMN IF NOT EXISTS conn_type TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS conn_where TEXT;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS conn_signal INTEGER;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS conn_seen TIMESTAMPTZ;
-- per-device alert limits set on the Devices page; a missing key = the global setting (Settings › Behaviour & ML):
-- {"volume_factor": 0..1000 (0 = off), "ml_sensitivity": off|low|medium|high, "risk_threshold": 0..1000 (0 = never),
--  "volume_alerts" / "ml_alerts": alert|silent, "new_country" / "new_port" / "new_domain" / "new_tls" / "odd_hours":
--  alert|silent|off, "stable_max": 0..1000, "min_days": 1..60}  (behavior.LIMITS). silent = the alert is stored closed
-- with close_reason 'muted': never shown as open, but it counts for attack chains, corroboration and the risk score
ALTER TABLE devices ADD COLUMN IF NOT EXISTS limits JSONB NOT NULL DEFAULT '{}';
-- the kind of device, set on the Devices page (behavior.DEVICE_TYPES): its defaults sit between the device's own
-- limits and the global settings - a laptop or phone does not get "new country" alerts like a camera. NULL = not set
ALTER TABLE devices ADD COLUMN IF NOT EXISTS device_type TEXT;
-- every address of a device with several (OPNsense: one MAC for a port and its VLANs); ip is the main one
ALTER TABLE devices ADD COLUMN IF NOT EXISTS ips INET[];
-- the hardware address of a device not keyed by it (OPNsense interface "if:vlan0.20": VLANs share the port's MAC)
ALTER TABLE devices ADD COLUMN IF NOT EXISTS hwaddr TEXT;
-- dnsmasq writes "*" and the ARP table "-" / "?" when a device has no name: these are no names
UPDATE devices SET hostname = NULL, name_source = NULL, name_rank = 0
 WHERE hostname IS NOT NULL AND name_rank < 100 AND lower(btrim(hostname)) IN ('', '*', '-', '?', 'unknown', '<unknown>', '(unknown)');

-- ------------------------------------------------------------- unraid ---
CREATE TABLE IF NOT EXISTS unraid_servers (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    url         TEXT NOT NULL,                 -- e.g. http://tower.lan  (GraphQL at /graphql)
    api_key     TEXT NOT NULL,
    verify_ssl  BOOLEAN NOT NULL DEFAULT false,
    docker_url  TEXT,                          -- optional docker socket proxy, e.g. http://tower.lan:2375
    collect_logs BOOLEAN NOT NULL DEFAULT true,
    enabled     BOOLEAN NOT NULL DEFAULT true,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- per array/pool preferences: {"sensor_temps": "auto"|"off", "groups": {"<name>": {"exclude": bool, "smart_minutes": int}}}
ALTER TABLE unraid_servers ADD COLUMN IF NOT EXISTS storage JSONB NOT NULL DEFAULT '{}';
-- UPS through NUT (upsd): '' = try the Unraid host when the API knows no UPS, 'off', or '[ups@]host[:port]'
ALTER TABLE unraid_servers ADD COLUMN IF NOT EXISTS nut TEXT NOT NULL DEFAULT '';

-- log alert rules for Unraid Docker containers (Unraid › Docker): which lines count, how many in how many minutes
CREATE TABLE IF NOT EXISTS container_log_rules (
    id         BIGSERIAL PRIMARY KEY,
    name       TEXT NOT NULL,
    enabled    BOOLEAN NOT NULL DEFAULT true,
    server_id  BIGINT,                              -- NULL = every Unraid server
    containers TEXT[] NOT NULL DEFAULT '{}',        -- name patterns with * and ?; empty = all containers
    match      TEXT[] NOT NULL DEFAULT '{}',        -- text (contains) or /regex/, case-insensitive; empty = error lines
    ignore     TEXT[] NOT NULL DEFAULT '{}',
    threshold  INTEGER NOT NULL DEFAULT 50,         -- 0 = no log alerts for these containers
    minutes    INTEGER NOT NULL DEFAULT 10,
    severity   TEXT NOT NULL DEFAULT 'low',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ------------------------------------------------------- app settings ---
-- settings edited in the web UI; secrets are Fernet-encrypted ("fernet:..."), key file lives in the data volume
CREATE TABLE IF NOT EXISTS app_settings (
    key        TEXT PRIMARY KEY,
    value      JSONB,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- CrowdSec alerts pulled before the scenario was stored (OPNsense calls it "reason"): it starts the message
UPDATE events SET data = coalesce(data, '{}'::jsonb) || jsonb_build_object('scenario', split_part(message, ' from ', 1))
 WHERE source = 'crowdsec' AND action = 'alert' AND data->>'scenario' IS NULL AND data->>'reason' IS NULL
   AND message LIKE '% from %' AND split_part(message, ' from ', 1) NOT IN ('', 'None');

-- Q-Feeds plugin events stored before they carried their blocklist (Threats › Q-Feeds links filter on it)
UPDATE events SET data = coalesce(data, '{}'::jsonb) || '{"blocklist": "Q-Feeds"}'::jsonb
 WHERE source = 'qfeeds' AND data->>'blocklist' IS NULL;

-- alert filters (Settings › Alert filters): stop or auto-close alerts by severity, rule, text and IP / network
CREATE TABLE IF NOT EXISTS alert_filters (
    id           BIGSERIAL PRIMARY KEY,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    name         TEXT,
    enabled      BOOLEAN NOT NULL DEFAULT true,
    max_severity TEXT,                 -- matches this severity and everything below it
    rules        TEXT[] NOT NULL DEFAULT '{}',
    contains     TEXT,                 -- case-insensitive, title or description
    networks     TEXT,                 -- comma separated IPs / CIDRs, source or destination
    action       TEXT NOT NULL DEFAULT 'suppress',  -- suppress (not created) | close (created as closed)
    hits         BIGINT NOT NULL DEFAULT 0,
    last_hit     TIMESTAMPTZ
);
ALTER TABLE alert_filters ADD COLUMN IF NOT EXISTS match_mode TEXT NOT NULL DEFAULT 'all';  -- conditions: all (AND) / any (OR)
ALTER TABLE alert_filters ADD COLUMN IF NOT EXISTS text_mode TEXT NOT NULL DEFAULT 'any';   -- text terms: any (OR) / all (AND)
ALTER TABLE alert_filters ADD COLUMN IF NOT EXISTS set_severity TEXT;  -- action 'severity': the severity alerts get
-- ports and ranges ("22, 8000-8100"): every port of the alert's events on that side must be in the list
ALTER TABLE alert_filters ADD COLUMN IF NOT EXISTS src_ports TEXT;
ALTER TABLE alert_filters ADD COLUMN IF NOT EXISTS dst_ports TEXT;

-- email notification rules (Settings › Email & notifications)
CREATE TABLE IF NOT EXISTS notification_rules (
    id            BIGSERIAL PRIMARY KEY,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    name          TEXT,
    enabled       BOOLEAN NOT NULL DEFAULT true,
    recipients    TEXT NOT NULL,
    min_severity  TEXT,                 -- this severity and above
    rules         TEXT[] NOT NULL DEFAULT '{}',
    contains      TEXT,
    networks      TEXT,
    match_mode    TEXT NOT NULL DEFAULT 'all',
    text_mode     TEXT NOT NULL DEFAULT 'any',
    on_escalation BOOLEAN NOT NULL DEFAULT true,  -- mail again when an alert's severity goes up
    min_interval  INTEGER NOT NULL DEFAULT 0,     -- minutes: at most one mail per interval (alerts are bundled)
    last_sent     TIMESTAMPTZ,
    sent_count    BIGINT NOT NULL DEFAULT 0,
    last_error    TEXT,
    last_error_at TIMESTAMPTZ
);

-- behaviour profiles: what each device (MAC, or IP when unknown) normally does
CREATE TABLE IF NOT EXISTS device_profile (
    key        TEXT NOT NULL,          -- MAC address, or IP
    kind       TEXT NOT NULL,          -- country | port | domain | tls | hour
    value      TEXT NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    hits       BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (key, kind, value)
);
CREATE INDEX IF NOT EXISTS device_profile_kind_value_idx ON device_profile (kind, value);

-- per device and hour: the features for volume checks and the Isolation Forest
CREATE TABLE IF NOT EXISTS device_hourly (
    key      TEXT NOT NULL,
    hour     TIMESTAMPTZ NOT NULL,
    ip       INET,
    features JSONB NOT NULL,
    PRIMARY KEY (key, hour)
);
CREATE INDEX IF NOT EXISTS device_hourly_hour_idx ON device_hourly (hour);

-- network-wide totals per hour (hour-of-week baselines)
CREATE TABLE IF NOT EXISTS hourly_stats (
    metric TEXT NOT NULL,
    hour   TIMESTAMPTZ NOT NULL,
    value  DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (metric, hour)
);

-- threat intel indicators (abuse.ch, Tor, mining pools)
CREATE TABLE IF NOT EXISTS intel_indicators (
    kind  TEXT NOT NULL,                -- domain | ip | ja3
    value TEXT NOT NULL,
    feed  TEXT NOT NULL,
    info  TEXT,
    PRIMARY KEY (kind, value, feed)
);

-- first time any device looked up a (registered) domain
CREATE TABLE IF NOT EXISTS seen_domains (
    domain       TEXT PRIMARY KEY,
    first_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    first_client INET,
    registered   TIMESTAMPTZ,
    rdap_checked BOOLEAN NOT NULL DEFAULT false
);

-- risk score per device / address
CREATE TABLE IF NOT EXISTS risk_scores (
    entity  TEXT PRIMARY KEY,
    score   DOUBLE PRECISION NOT NULL,
    parts   JSONB,
    updated TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE alerts ADD COLUMN IF NOT EXISTS close_reason TEXT;  -- 'false_positive' | 'resolved' | 'muted' | 'known_false_positive'

-- AI analysis of a report runs in the background: running | done | failed (+ the reason)
ALTER TABLE reports ADD COLUMN IF NOT EXISTS ai_state TEXT;
ALTER TABLE reports ADD COLUMN IF NOT EXISTS ai_error TEXT;

-- alerts on API-pulled events (CrowdSec, Suricata, Q-Feeds) remember the time span of those events (they carry the
-- tool's own time, possibly long before the alert): alerts from before that get it from their events once
UPDATE alerts a SET data = coalesce(a.data, '{}'::jsonb) || jsonb_build_object(
    'events_from', to_char(s.f AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'events_to', to_char(s.t AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'))
FROM (SELECT a2.id, min(e.ts) f, max(e.ts) t FROM alerts a2 JOIN events e ON e.src_ip = a2.src_ip
        AND e.source = CASE a2.rule WHEN 'crowdsec' THEN 'crowdsec' WHEN 'ids' THEN 'suricata' ELSE 'qfeeds' END
      WHERE a2.rule IN ('crowdsec', 'ids', 'threat_intel_outbound', 'threat_intel_inbound')
        AND NOT coalesce(a2.data ? 'events_from', false) GROUP BY a2.id) s
WHERE a.id = s.id;

-- AI analyst privacy mode (Settings › AI analyst): the pseudonym of every local identifier sent to the AI, so a device
-- keeps the same pseudonym in every request, report and conversation. Conversations themselves keep the real values.
CREATE TABLE IF NOT EXISTS ai_pseudonyms (
    kind       TEXT NOT NULL,          -- net4 (private /24) | ip4 (own public) | net6 (/48 site) | ip6 | mac | email | name
    key        TEXT NOT NULL,          -- normalised real value
    real       TEXT NOT NULL,          -- real value as first seen (shown in the answers)
    fake       TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, key)
);

-- comments on alerts (Alerts page): why one was closed / a false positive, extra context ... also read by the AI analyst.
-- No foreign key on purpose: TRUNCATE alerts keeps working; the comments are deleted with their alert in the code.
CREATE TABLE IF NOT EXISTS alert_comments (
    id         BIGSERIAL PRIMARY KEY,
    alert_id   BIGINT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ,
    author     TEXT,
    body       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS alert_comments_alert_idx ON alert_comments (alert_id, created_at);

-- hourly event counts for the dashboards (rollup.py): per hour and source, action, protocol, interface, direction,
-- destination port, source country and severity. Charts over 2+ days read these instead of every raw event. No NULLs
-- (PostgreSQL 14 has no NULLS NOT DISTINCT): '' / -1 stand for "none".
CREATE TABLE IF NOT EXISTS event_rollup (
    bucket      TIMESTAMPTZ NOT NULL,
    source      TEXT NOT NULL,
    action      TEXT NOT NULL,
    proto       TEXT NOT NULL,
    interface   TEXT NOT NULL,
    direction   TEXT NOT NULL,
    dst_port    INTEGER NOT NULL,
    src_country TEXT NOT NULL,
    severity    SMALLINT NOT NULL,
    src_scope   TEXT NOT NULL DEFAULT '',          -- local / public source address, '' = none (the From filter)
    n           INTEGER NOT NULL,
    PRIMARY KEY (bucket, source, action, proto, interface, direction, dst_port, src_country, severity, src_scope)
);
-- upto: every event with id <= upto is counted in event_rollup; seen: the newest id at the previous run (events up to
-- there are counted next time - one run later, so a batch still being written is never skipped)
CREATE TABLE IF NOT EXISTS event_rollup_state (
    one  BOOLEAN PRIMARY KEY DEFAULT true CHECK (one),
    upto BIGINT NOT NULL DEFAULT 0,
    seen BIGINT NOT NULL DEFAULT 0
);
INSERT INTO event_rollup_state (one) VALUES (true) ON CONFLICT DO NOTHING;
-- hourly counts from before src_scope: emptied once and counted again from the events (rollup.loop, in slices), so
-- the From filter of the 7 / 30 day views is exact
DO $$ BEGIN
    IF NOT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_name = 'event_rollup' AND column_name = 'src_scope') THEN
        TRUNCATE event_rollup;
        UPDATE event_rollup_state SET upto = 0, seen = 0;
        ALTER TABLE event_rollup ADD COLUMN src_scope TEXT NOT NULL DEFAULT '';
        ALTER TABLE event_rollup DROP CONSTRAINT IF EXISTS event_rollup_pkey;
        ALTER TABLE event_rollup ADD PRIMARY KEY (bucket, source, action, proto, interface, direction, dst_port,
                                                  src_country, severity, src_scope);
    END IF;
END $$;

-- container packages (packages.py, Unraid › Packages): one row per image in use; its list is in /data/packages
CREATE TABLE IF NOT EXISTS image_packages (
    key        TEXT PRIMARY KEY,                   -- digest, or image id / name:tag when the digest is unknown
    image      TEXT NOT NULL,                      -- as the containers use it
    repo       TEXT NOT NULL,
    digest     TEXT,
    containers JSONB NOT NULL DEFAULT '[]',        -- [{server, name, state}]
    status     TEXT NOT NULL DEFAULT 'pending',    -- ok | error | pending
    error      TEXT,
    read_at    TIMESTAMPTZ,
    source     TEXT,                               -- registry (exact digest) | Docker API export | registry (tag)
    packages   INTEGER,
    distro     TEXT,
    created    TEXT,                               -- when its containers were (re)created, when read
    seen_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- backups (backups.py, Infrastructure › Backups): one row per run of a backup tool, the same for every tool (Backrest
-- now, others later). Kept after the tool itself forgets the run; removed after 400 days (housekeeping).
CREATE TABLE IF NOT EXISTS backup_runs (
    source          TEXT NOT NULL,                -- backrest
    ext_id          TEXT NOT NULL,                -- the tool's own id of the run
    kind            TEXT NOT NULL,                -- backup | forget | prune | check | stats | restore
    job             TEXT NOT NULL DEFAULT '',     -- the backup job (Backrest: plan); '' for repository tasks
    repo            TEXT NOT NULL DEFAULT '',     -- where it is stored (Backrest: repository id)
    status          TEXT NOT NULL,                -- success | warning | error | running | pending | cancelled | unknown
    started         TIMESTAMPTZ,
    ended           TIMESTAMPTZ,
    duration_s      DOUBLE PRECISION,
    bytes_processed BIGINT,                       -- data read / scanned (restore: restored)
    bytes_added     BIGINT,                       -- new data written to the repository
    files_new       BIGINT,
    files_changed   BIGINT,
    files_total     BIGINT,
    snapshot_id     TEXT,
    message         TEXT,                         -- error / warning text
    data            JSONB NOT NULL DEFAULT '{}',  -- tool specific: progress, errors, repository stats ...
    seen_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source, ext_id)
);
CREATE INDEX IF NOT EXISTS backup_runs_started ON backup_runs (started DESC);
CREATE INDEX IF NOT EXISTS backup_runs_job ON backup_runs (source, kind, job, started DESC);
-- runs removed by hand (Backups › Backrest › remove): not stored again while the tool still lists them; removed
-- after 400 days (housekeeping), like the runs
CREATE TABLE IF NOT EXISTS backup_runs_removed (
    source     TEXT NOT NULL,
    ext_id     TEXT NOT NULL,
    started    TIMESTAMPTZ,                      -- of the removed run: a reused id (tool reset) is a new run
    removed_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (source, ext_id)
);

-- 7 / 30 day results of the Overview and the dashboards (periods.py): counted in the background on a schedule (or
-- with the refresh button) and shown from here - switching to such a period counts nothing. key = JSON
-- ["overview", hours] or ["dash", name, hours, tab]; viewed_at: those not looked at for a week are no longer refreshed
CREATE TABLE IF NOT EXISTS period_results (
    key         TEXT PRIMARY KEY,
    hours       DOUBLE PRECISION NOT NULL,
    computed_at TIMESTAMPTZ,
    viewed_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    data        JSONB,
    error       TEXT
);

-- the one-time configd cleanup (removed) marked itself done here; nothing reads these any more
DELETE FROM kv WHERE key IN ('cleanup:configd_noise', 'cleanup:configd_noise_v2', 'cleanup:configd_below_warning');

-- ------------------------------------------------------------ blocking ---
-- addresses blocked from the Alerts page or automatically (blocking.py): Looking Glass puts them in one OPNsense
-- alias (Settings › Blocking) and takes them out again when they expire. This table is the truth: the alias is
-- re-filled from it (OPNsense empties an External alias on a reboot).
CREATE TABLE IF NOT EXISTS blocks (
    id         BIGSERIAL PRIMARY KEY,
    ip         INET NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ,                       -- NULL = until you remove it
    created_by TEXT,                              -- user name, or 'auto'
    reason     TEXT,
    alert_id   BIGINT,
    auto       BOOLEAN NOT NULL DEFAULT false,
    status     TEXT NOT NULL DEFAULT 'active',    -- active | removed | expired
    removed_at TIMESTAMPTZ,
    removed_by TEXT,
    in_alias   BOOLEAN NOT NULL DEFAULT false,    -- confirmed in the OPNsense alias at the last sync
    synced_at  TIMESTAMPTZ,
    last_error TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS blocks_active_ip_idx ON blocks (ip) WHERE status = 'active';
CREATE INDEX IF NOT EXISTS blocks_created_idx ON blocks (created_at DESC);

-- -------------------------------------------------- snooze / maintenance ---
-- time windows in which matching alerts are stored silently (closed, close_reason 'muted', data.snoozed): never
-- shown as open or mailed, but they still count for attack chains and the risk score. Empty conditions = everything.
CREATE TABLE IF NOT EXISTS snoozes (
    id         BIGSERIAL PRIMARY KEY,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_by TEXT,
    name       TEXT,
    starts_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    ends_at    TIMESTAMPTZ NOT NULL,
    networks   TEXT,                              -- comma separated IPs / CIDRs, source or destination
    rules      TEXT[] NOT NULL DEFAULT '{}',
    hits       BIGINT NOT NULL DEFAULT 0,
    last_hit   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS snoozes_ends_idx ON snoozes (ends_at);

-- ---------------------------------------------------------- WAN quality ---
-- per gateway and (local) day: latency, jitter, loss and downtime from the gateway metrics (wan.py). Kept for two
-- years, independent of the metrics retention, so slow degradation over weeks stays visible.
CREATE TABLE IF NOT EXISTS wan_daily (
    gateway      TEXT NOT NULL,
    day          DATE NOT NULL,
    samples      INTEGER NOT NULL,
    delay_avg    DOUBLE PRECISION,
    delay_p50    DOUBLE PRECISION,
    delay_p95    DOUBLE PRECISION,
    delay_max    DOUBLE PRECISION,
    stddev_avg   DOUBLE PRECISION,
    loss_avg     DOUBLE PRECISION,
    loss_max     DOUBLE PRECISION,
    down_samples INTEGER NOT NULL DEFAULT 0,
    up_samples   INTEGER NOT NULL DEFAULT 0,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (gateway, day)
);

-- ------------------------------------------------------------ audit log ---
-- who did what in the web UI: logins (also failed ones), every change made through the API, backups downloaded
CREATE TABLE IF NOT EXISTS audit_log (
    id       BIGSERIAL PRIMARY KEY,
    ts       TIMESTAMPTZ NOT NULL DEFAULT now(),
    username TEXT,
    ip       TEXT,
    action   TEXT NOT NULL,                       -- login | login_failed | logout | change | backup ...
    target   TEXT,                                -- e.g. "PUT /api/settings"
    status   INTEGER,                             -- HTTP status of a change
    detail   JSONB
);
CREATE INDEX IF NOT EXISTS audit_log_ts_idx ON audit_log (ts DESC);

-- ====================================================================================================================
-- newer features (feature_config.py)
-- ====================================================================================================================
-- device tags (Devices › tags): free labels such as iot, kids, servers - usable in alert filters, notification rules,
-- custom rules, reports, the maps and the "devices to leave out" lists (tag:name)
ALTER TABLE devices ADD COLUMN IF NOT EXISTS tags TEXT[] NOT NULL DEFAULT '{}';
CREATE INDEX IF NOT EXISTS devices_tags_idx ON devices USING GIN (tags);
ALTER TABLE alert_filters ADD COLUMN IF NOT EXISTS tags TEXT;        -- comma separated: the alert's device has any of them
ALTER TABLE notification_rules ADD COLUMN IF NOT EXISTS tags TEXT;

-- risk score per device and day (device page: its history); risk_scores only holds the current one
CREATE TABLE IF NOT EXISTS risk_history (
    entity TEXT NOT NULL,
    day    DATE NOT NULL,
    score  DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (entity, day)
);

-- your own detection rules (custom_rules.py, General › Custom rules)
CREATE TABLE IF NOT EXISTS custom_rules (
    id           BIGSERIAL PRIMARY KEY,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    name         TEXT NOT NULL,
    enabled      BOOLEAN NOT NULL DEFAULT true,
    description  TEXT,
    filter       JSONB NOT NULL DEFAULT '{}',     -- Event search fields (event_filter.build)
    tags         TEXT,                            -- only events of devices with one of these tags
    group_by     TEXT NOT NULL DEFAULT 'src_ip',  -- src_ip | dst_ip | username | domain | host | none
    count_of     TEXT NOT NULL DEFAULT 'events',  -- events | a column: the number of different values counts
    threshold    INTEGER NOT NULL DEFAULT 10,
    window_min   INTEGER NOT NULL DEFAULT 10,
    severity     TEXT NOT NULL DEFAULT 'medium',
    title        TEXT,
    mitre        TEXT,
    cooldown_min INTEGER NOT NULL DEFAULT 60,
    hits         BIGINT NOT NULL DEFAULT 0,
    last_hit     TIMESTAMPTZ,
    last_run     TIMESTAMPTZ,
    last_error   TEXT
);

-- container vulnerabilities (vulns.py): what Grype finds in the image of every container, one row per
-- image + vulnerability + package. "counts" = passes the filters of Settings › Container vulnerabilities right now
CREATE TABLE IF NOT EXISTS vuln_findings (
    image_key   TEXT NOT NULL,
    vuln_id     TEXT NOT NULL,
    package     TEXT NOT NULL,
    version     TEXT NOT NULL DEFAULT '',
    pkg_type    TEXT,
    severity    TEXT,
    cvss        DOUBLE PRECISION,
    epss        DOUBLE PRECISION,                 -- percent
    kev         BOOLEAN NOT NULL DEFAULT false,
    fix_state   TEXT,
    fix_versions TEXT,
    match_type  TEXT,
    namespace   TEXT,
    locations   TEXT,
    description TEXT,
    url         TEXT,
    counts      BOOLEAN NOT NULL DEFAULT false,
    why_not     TEXT,                             -- why it does not count (which setting left it out)
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    fixed_at    TIMESTAMPTZ,                      -- no longer found (image updated)
    PRIMARY KEY (image_key, vuln_id, package, version)
);
CREATE INDEX IF NOT EXISTS vuln_findings_counts_idx ON vuln_findings (counts) WHERE fixed_at IS NULL;
ALTER TABLE image_packages ADD COLUMN IF NOT EXISTS vuln_first_at TIMESTAMPTZ;  -- the first vulnerability check of this image
ALTER TABLE vuln_findings ADD COLUMN IF NOT EXISTS detail JSONB;             -- aliases, upstream packages, lists
ALTER TABLE image_packages ADD COLUMN IF NOT EXISTS vuln_at TIMESTAMPTZ;      -- last vulnerability check
ALTER TABLE image_packages ADD COLUMN IF NOT EXISTS vuln_error TEXT;
ALTER TABLE image_packages ADD COLUMN IF NOT EXISTS vuln_first BOOLEAN NOT NULL DEFAULT true;  -- not checked before
ALTER TABLE image_packages ADD COLUMN IF NOT EXISTS distro_id TEXT;           -- debian / alpine ... (os match)
ALTER TABLE image_packages ADD COLUMN IF NOT EXISTS distro_version TEXT;

-- how every container is set up (drift.py): the accepted setup and, while a change is open, what differs
CREATE TABLE IF NOT EXISTS container_baseline (
    server_id  BIGINT NOT NULL,
    name       TEXT NOT NULL,
    accepted   JSONB NOT NULL,
    current    JSONB,
    changes    JSONB,                             -- [{what, text, severity}] while current differs from accepted
    changed_at TIMESTAMPTZ,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    seen_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (server_id, name)
);

-- upload / download per device and hour (exfil.py), from traffic counters
CREATE TABLE IF NOT EXISTS device_traffic (
    key   TEXT NOT NULL,                          -- MAC
    hour  TIMESTAMPTZ NOT NULL,
    up    BIGINT NOT NULL DEFAULT 0,
    down  BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (key, hour)
);
CREATE INDEX IF NOT EXISTS device_traffic_hour_idx ON device_traffic (hour);

-- AI token use (ai_usage.py): one row per model request
CREATE TABLE IF NOT EXISTS ai_usage (
    id         BIGSERIAL PRIMARY KEY,
    ts         TIMESTAMPTZ NOT NULL DEFAULT now(),
    kind       TEXT NOT NULL,                     -- chat | report | triage | search | other
    ref        TEXT,                              -- chat id / report id / alert id
    model      TEXT,
    tokens_in  BIGINT NOT NULL DEFAULT 0,
    tokens_out BIGINT NOT NULL DEFAULT 0,
    estimated  BOOLEAN NOT NULL DEFAULT false,    -- the endpoint reported no usage: counted as characters / 4
    cost       DOUBLE PRECISION NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS ai_usage_ts_idx ON ai_usage (ts DESC);
CREATE INDEX IF NOT EXISTS ai_usage_ref_idx ON ai_usage (kind, ref);
-- the model a request went to (ai_models.py: its ai_api_models id; 'default' before there were several) and its name then
ALTER TABLE ai_usage ADD COLUMN IF NOT EXISTS profile TEXT;
ALTER TABLE ai_usage ADD COLUMN IF NOT EXISTS profile_name TEXT;

-- the AI analyst's API connections and models (Settings › AI analyst, ai_models.py): a connection = an address and API
-- key; a model = a model of a connection with your name for it and its prices. One model is the default: alert
-- triage, reports and plain-language search use it.
CREATE TABLE IF NOT EXISTS ai_api_connections (
    id          BIGSERIAL PRIMARY KEY,
    name        TEXT NOT NULL,
    base_url    TEXT NOT NULL,
    api_key     TEXT NOT NULL DEFAULT '',         -- encrypted (crypto.py)
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ai_api_models (
    id            BIGSERIAL PRIMARY KEY,
    name          TEXT NOT NULL,
    connection_id BIGINT NOT NULL REFERENCES ai_api_connections (id) ON DELETE CASCADE,
    model         TEXT NOT NULL,                  -- the provider's model name, e.g. gpt-5
    price_in      TEXT NOT NULL DEFAULT '0',      -- per million tokens
    price_out     TEXT NOT NULL DEFAULT '0',
    is_default    BOOLEAN NOT NULL DEFAULT false,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS ai_api_models_default_idx ON ai_api_models ((true)) WHERE is_default;

-- key figures per month (stats.py): they outlive the event retention - year in review, month over month
CREATE TABLE IF NOT EXISTS stats_monthly (
    month   DATE NOT NULL,
    key     TEXT NOT NULL,
    value   JSONB NOT NULL,
    updated TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (month, key)
);

-- blocking: more targets (CrowdSec decision, UniFi block by MAC) and quarantine of internal devices
ALTER TABLE blocks ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'block';   -- block | quarantine
ALTER TABLE blocks ADD COLUMN IF NOT EXISTS mac TEXT;                             -- the device's MAC (UniFi block)
ALTER TABLE blocks ADD COLUMN IF NOT EXISTS targets JSONB NOT NULL DEFAULT '{}';  -- {crowdsec: {ok, error, at}, unifi: {...}}
DROP INDEX IF EXISTS blocks_active_ip_idx;
CREATE UNIQUE INDEX IF NOT EXISTS blocks_active_ip_kind_idx ON blocks (ip, kind) WHERE status = 'active';

-- reports of one device / network / tag, year in review
ALTER TABLE reports ADD COLUMN IF NOT EXISTS kind TEXT;                           -- NULL = standard | scope | year
ALTER TABLE reports ADD COLUMN IF NOT EXISTS scope JSONB;

-- removed checks (certificates, external exposure, firewall rule hygiene): their tables, settings, state and alerts
DROP TABLE IF EXISTS cert_checks, exposure_scans, fw_rule_stats;
DELETE FROM app_settings WHERE key LIKE 'extscan\_%' OR key LIKE 'fwrules\_%';
-- certificates came back later (certs.py) with the same names: what the old check left is removed once, not at every start
DELETE FROM app_settings WHERE key LIKE 'cert\_%' AND NOT EXISTS (SELECT 1 FROM kv WHERE key = 'cleanup:old_certs');
DELETE FROM alerts WHERE rule IN ('cert_expiry', 'cert_changed', 'cert_unreachable')
    AND NOT EXISTS (SELECT 1 FROM kv WHERE key = 'cleanup:old_certs');
INSERT INTO kv (key, value) VALUES ('cleanup:old_certs', 'true') ON CONFLICT DO NOTHING;
DELETE FROM kv WHERE key LIKE 'extscan:%' OR key LIKE 'fwrules:%' OR key LIKE 'certs:%';
DELETE FROM alerts WHERE rule IN ('cert_mismatch', 'exposure_port', 'exposure_vuln', 'fw_rule_hygiene');
DELETE FROM app_settings WHERE key LIKE 'netmap\_%';
DELETE FROM app_settings WHERE key IN ('ai_sub_token', 'ai_sub_url', 'ai_sub_headers');
DROP TABLE IF EXISTS speedtest_results;
DELETE FROM app_settings WHERE key LIKE 'speedtest\_%';
DELETE FROM kv WHERE key LIKE 'speedtest:%';
DELETE FROM alerts WHERE rule IN ('speedtest_slow', 'speedtest_failed');

-- incidents (incidents.py): related alerts about one device or attacker, collapsed into one case with a status,
-- notes and a combined timeline. alerts.incident_id points here (no foreign key, like alert_comments: TRUNCATE works)
CREATE TABLE IF NOT EXISTS incidents (
    id          BIGSERIAL PRIMARY KEY,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at   TIMESTAMPTZ,
    title       TEXT NOT NULL,
    status      TEXT NOT NULL DEFAULT 'open',   -- open | investigating | contained | closed
    subject     TEXT,                           -- 'device:<mac>' | 'ip:<address>' | NULL (put together by hand)
    auto        BOOLEAN NOT NULL DEFAULT false, -- made by the automatic grouping
    created_by  TEXT
);
CREATE INDEX IF NOT EXISTS incidents_status_idx ON incidents (status, updated_at DESC);
CREATE INDEX IF NOT EXISTS incidents_subject_idx ON incidents (subject) WHERE status <> 'closed';
-- notes on an incident, and its history (kind 'status': opened, status changes, alerts added / taken out)
CREATE TABLE IF NOT EXISTS incident_notes (
    id          BIGSERIAL PRIMARY KEY,
    incident_id BIGINT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    author      TEXT,
    kind        TEXT NOT NULL DEFAULT 'note',   -- note | status
    body        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incident_notes_incident_idx ON incident_notes (incident_id, created_at);
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS incident_id BIGINT;
-- taken out of an incident by hand (or its incident was deleted): the automatic grouping leaves it alone
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS incident_skip BOOLEAN NOT NULL DEFAULT false;
CREATE INDEX IF NOT EXISTS alerts_incident_idx ON alerts (incident_id) WHERE incident_id IS NOT NULL;

-- response checklists (checklists.py): what to do per kind of alert, and the steps copied into an incident
CREATE TABLE IF NOT EXISTS checklists (
    id      BIGSERIAL PRIMARY KEY,
    name    TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT true,
    rules   TEXT[] NOT NULL DEFAULT '{}',         -- alert rules, '*' = every incident
    steps   TEXT[] NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS incident_steps (
    id          BIGSERIAL PRIMARY KEY,
    incident_id BIGINT NOT NULL,
    checklist   TEXT,                             -- the name of the checklist it came from, NULL = added by hand
    body        TEXT NOT NULL,
    done_at     TIMESTAMPTZ,
    done_by     TEXT,
    removed     BOOLEAN NOT NULL DEFAULT false,   -- taken out by hand: not added again
    UNIQUE (incident_id, body)
);

-- certificate monitor (certs.py): the certificate every monitored host shows now
CREATE TABLE IF NOT EXISTS cert_status (
    target      TEXT PRIMARY KEY,                 -- host:port
    label       TEXT,                             -- the integration it belongs to
    origin      TEXT,                             -- list (Settings › Certificates) | integration
    checked_at  TIMESTAMPTZ,
    ok_at       TIMESTAMPTZ,                      -- last check that got a certificate
    error       TEXT,
    fails       INTEGER NOT NULL DEFAULT 0,       -- failed checks in a row
    fingerprint TEXT,
    subject     TEXT,
    issuer      TEXT,
    issuer_org  TEXT,
    sans        TEXT[],
    self_signed BOOLEAN,
    not_before  TIMESTAMPTZ,
    not_after   TIMESTAMPTZ,
    trusted     BOOLEAN,
    trust_error TEXT,
    tls_version TEXT,
    changed_at  TIMESTAMPTZ,
    previous    JSONB                             -- the certificate before this one
);

-- what AbuseIPDB / GreyNoise said about an internet address (reputation.py), a cache
CREATE TABLE IF NOT EXISTS ip_reputation (
    ip         INET NOT NULL,
    provider   TEXT NOT NULL,                     -- abuseipdb | greynoise
    checked_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    score      INTEGER,                           -- abuseipdb: confidence of abuse, 0-100
    verdict    TEXT NOT NULL,                     -- malicious | suspicious | benign | unknown
    text       TEXT,
    data       JSONB NOT NULL DEFAULT '{}',
    PRIMARY KEY (ip, provider)
);

-- capacity forecast (capacity.py): the average per day of everything that can fill up; percent or bytes
CREATE TABLE IF NOT EXISTS capacity_daily (
    kind TEXT NOT NULL,                           -- opnsense | pools | disks | shares | database | repositories
    key  TEXT NOT NULL,
    day  DATE NOT NULL,
    used DOUBLE PRECISION NOT NULL,
    PRIMARY KEY (kind, key, day)
);

-- SMART trends (smart.py): one value per disk, attribute and day
CREATE TABLE IF NOT EXISTS smart_daily (
    server_id BIGINT NOT NULL,
    disk      TEXT NOT NULL,                      -- the slot: disk3, parity, cache
    serial    TEXT NOT NULL DEFAULT '',           -- which disk is in it: a replaced one starts anew
    attr      TEXT NOT NULL,                      -- SMART id, or media | defects | wear | io
    day       DATE NOT NULL,
    value     BIGINT NOT NULL,
    source    TEXT NOT NULL,                      -- folder | notification | array
    PRIMARY KEY (server_id, disk, serial, attr, day)
);

-- security score (score.py), the last one of every day
CREATE TABLE IF NOT EXISTS score_history (
    day   DATE PRIMARY KEY,
    score INTEGER NOT NULL,
    parts JSONB NOT NULL DEFAULT '{}'
);
