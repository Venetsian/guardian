"""
WP-Guardian Database Module
SQLite schema setup and data access layer.
"""

import sqlite3
import time
import os
import json
import ipaddress
import logging

logger = logging.getLogger('wp-guardian.db')


class _SQLDialect:
    """
    Minimal abstraction over SQLite-vs-MySQL syntax differences.
    v1.4 ships with SQLite-only implementation. v1.5 adds MySQL.

    Foundation for the pluggable-backend refactor. Bare SQL strings
    in this module should reference these constants when they need
    the dialect-specific form, so swapping drivers later touches
    a small, well-defined surface.
    """

    PLACEHOLDER = '?'  # SQLite. v1.5 MySQL: '%s'
    AUTOINC_PRIMARY_KEY = 'INTEGER PRIMARY KEY AUTOINCREMENT'  # v1.5 MySQL: 'INT AUTO_INCREMENT PRIMARY KEY'
    INSERT_OR_IGNORE = 'INSERT OR IGNORE'  # v1.5 MySQL: 'INSERT IGNORE'

    @staticmethod
    def time_minus(seconds):
        """SQL fragment for 'now minus N seconds'."""
        # SQLite: datetime('now', '-Ns'). MySQL: NOW() - INTERVAL N SECOND.
        return "datetime('now', '-{n} seconds')".format(n=int(seconds))


class GuardianDB:
    def __init__(self, db_path, base_dir=None):
        self.db_path = db_path
        self._base_dir = base_dir or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        os.makedirs(os.path.dirname(db_path), exist_ok=True)

        is_fresh = not os.path.exists(db_path) or os.path.getsize(db_path) == 0

        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")  # Better concurrent read performance
        self.conn.execute("PRAGMA busy_timeout=5000")
        self._create_tables()

        # Run database migrations
        self._run_migrations(is_fresh)

    def _create_tables(self):
        cursor = self.conn.cursor()

        cursor.executescript("""
            CREATE TABLE IF NOT EXISTS ip_history (
                ip              TEXT PRIMARY KEY,
                first_seen      INTEGER NOT NULL,
                last_seen       INTEGER NOT NULL,
                total_hits      INTEGER DEFAULT 0,
                current_tier    INTEGER DEFAULT 0,
                tier_changed_at INTEGER DEFAULT 0,
                block_count     INTEGER DEFAULT 0,
                last_block_reason  TEXT DEFAULT '',
                last_block_service TEXT DEFAULT '',
                geoip_country   TEXT DEFAULT '',
                geoip_city      TEXT DEFAULT '',
                geoip_asn       INTEGER DEFAULT 0,
                geoip_asn_org   TEXT DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS auth_sessions (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ip          TEXT NOT NULL,
                timestamp   INTEGER NOT NULL,
                service     TEXT NOT NULL,
                username    TEXT NOT NULL,
                site        TEXT DEFAULT '',
                geoip_country TEXT DEFAULT '',
                geoip_city  TEXT DEFAULT '',
                geoip_asn   INTEGER DEFAULT 0,
                geoip_asn_org TEXT DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_auth_ip ON auth_sessions(ip);
            CREATE INDEX IF NOT EXISTS idx_auth_service_user ON auth_sessions(service, username);
            CREATE INDEX IF NOT EXISTS idx_auth_timestamp ON auth_sessions(timestamp);
            CREATE INDEX IF NOT EXISTS idx_auth_username_ts ON auth_sessions(username, timestamp);
            CREATE INDEX IF NOT EXISTS idx_auth_country_ts ON auth_sessions(geoip_country, timestamp);

            CREATE TABLE IF NOT EXISTS compromise_events (
                id                  INTEGER PRIMARY KEY AUTOINCREMENT,
                detected_at         INTEGER NOT NULL,
                username            TEXT NOT NULL,
                service             TEXT NOT NULL,
                trigger_rule        TEXT NOT NULL,
                trigger_count       INTEGER NOT NULL,
                window_seconds      INTEGER NOT NULL,
                distinct_ips        INTEGER NOT NULL,
                distinct_countries  INTEGER NOT NULL,
                distinct_asns       INTEGER NOT NULL,
                sample_ips          TEXT DEFAULT '',
                sample_countries    TEXT DEFAULT '',
                action_taken        TEXT NOT NULL,
                mailbox_disabled    INTEGER DEFAULT 0,
                ips_blocked_count   INTEGER DEFAULT 0,
                notes               TEXT DEFAULT '',
                resolved_at         INTEGER DEFAULT 0,
                resolved_by         TEXT DEFAULT '',
                confirmed_at        INTEGER DEFAULT 0,
                confirmed_by        TEXT DEFAULT '',
                auto_reversed_at    INTEGER DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_compromise_username ON compromise_events(username);
            CREATE INDEX IF NOT EXISTS idx_compromise_detected ON compromise_events(detected_at);
            CREATE INDEX IF NOT EXISTS idx_compromise_open ON compromise_events(resolved_at);
            CREATE INDEX IF NOT EXISTS idx_compromise_pending_reverse
                ON compromise_events(mailbox_disabled, confirmed_at, auto_reversed_at, detected_at);

            CREATE TABLE IF NOT EXISTS mailbox_actions (
                id                      INTEGER PRIMARY KEY AUTOINCREMENT,
                performed_at            INTEGER NOT NULL,
                username                TEXT NOT NULL,
                action                  TEXT NOT NULL,
                actor                   TEXT NOT NULL,
                reason                  TEXT DEFAULT '',
                related_compromise_id   INTEGER DEFAULT 0,
                success                 INTEGER NOT NULL,
                error_message           TEXT DEFAULT '',
                original_password_hash  TEXT DEFAULT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_mailbox_actions_username ON mailbox_actions(username);
            CREATE INDEX IF NOT EXISTS idx_mailbox_actions_performed ON mailbox_actions(performed_at);

            CREATE TABLE IF NOT EXISTS alert_digest_buffer (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                queued_at       INTEGER NOT NULL,
                event_type      TEXT NOT NULL,
                severity        TEXT NOT NULL,
                summary         TEXT NOT NULL,
                payload_json    TEXT DEFAULT '',
                flushed         INTEGER DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_digest_unflushed ON alert_digest_buffer(flushed, queued_at);

            CREATE TABLE IF NOT EXISTS account_baselines (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT NOT NULL,
                service     TEXT NOT NULL,
                country     TEXT NOT NULL,
                city        TEXT DEFAULT '',
                first_seen  INTEGER NOT NULL,
                last_seen   INTEGER NOT NULL,
                hit_count   INTEGER DEFAULT 1,
                UNIQUE(username, service, country, city)
            );

            CREATE TABLE IF NOT EXISTS tripwires (
                path        TEXT PRIMARY KEY,
                category    TEXT DEFAULT 'unknown',
                hit_count   INTEGER DEFAULT 0,
                first_seen  INTEGER NOT NULL,
                last_updated INTEGER NOT NULL,
                active      INTEGER DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS whitelist (
                ip          TEXT PRIMARY KEY,
                type        TEXT NOT NULL,
                added_at    INTEGER NOT NULL,
                expires_at  INTEGER DEFAULT NULL,
                reason      TEXT DEFAULT '',
                added_by    TEXT DEFAULT 'system'
            );

            CREATE TABLE IF NOT EXISTS block_log (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ip          TEXT NOT NULL,
                timestamp   INTEGER NOT NULL,
                tier        INTEGER NOT NULL,
                reason      TEXT NOT NULL,
                service     TEXT NOT NULL,
                blocker     TEXT NOT NULL,
                duration    TEXT NOT NULL,
                cleared_at  INTEGER DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_block_ip ON block_log(ip);
            CREATE INDEX IF NOT EXISTS idx_block_timestamp ON block_log(timestamp);

            CREATE TABLE IF NOT EXISTS login_isolation (
                ip              TEXT PRIMARY KEY,
                first_seen      INTEGER NOT NULL,
                last_seen       INTEGER NOT NULL,
                login_hits      INTEGER DEFAULT 0,
                has_css         INTEGER DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_login_iso_last ON login_isolation(last_seen);

            CREATE TABLE IF NOT EXISTS cms_sites (
                site         TEXT PRIMARY KEY,
                cms          TEXT NOT NULL DEFAULT 'unknown',
                docroot      TEXT DEFAULT '',
                admin_paths  TEXT DEFAULT '',
                detected_at  INTEGER NOT NULL,
                overridden   INTEGER DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_cms_sites_cms ON cms_sites(cms);

            CREATE TABLE IF NOT EXISTS outbound_activity (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                username    TEXT NOT NULL,
                ip          TEXT DEFAULT '',
                timestamp   INTEGER NOT NULL,
                queue_id    TEXT DEFAULT '',
                nrcpt       INTEGER DEFAULT 1,
                size_bytes  INTEGER DEFAULT 0
            );

            CREATE INDEX IF NOT EXISTS idx_outbound_user_time
                ON outbound_activity(username, timestamp);
            CREATE INDEX IF NOT EXISTS idx_outbound_time
                ON outbound_activity(timestamp);

            CREATE TABLE IF NOT EXISTS cidr_blocks (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                subnet      TEXT NOT NULL,
                blocked_at  INTEGER NOT NULL,
                expires_at  INTEGER NOT NULL DEFAULT 0,
                duration    TEXT NOT NULL,
                source      TEXT NOT NULL,
                status      TEXT NOT NULL DEFAULT 'active',
                ended_at    INTEGER DEFAULT 0,
                reason      TEXT DEFAULT '',
                service     TEXT DEFAULT '',
                backend     TEXT DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_cidr_blocks_subnet
                ON cidr_blocks(subnet);
            CREATE INDEX IF NOT EXISTS idx_cidr_blocks_status_expires
                ON cidr_blocks(status, expires_at);
        """)

        self.conn.commit()
        logger.info(f"Database initialized: {self.db_path}")

    def _run_migrations(self, is_fresh):
        """Run database migrations on startup."""
        try:
            from modules.migrator import run_migrations, initialize_fresh_db, get_schema_version

            migrations_dir = os.path.join(self._base_dir, 'migrations')

            if is_fresh:
                initialize_fresh_db(self.conn, migrations_dir)
            else:
                applied = run_migrations(self.conn, migrations_dir)
                if applied > 0:
                    logger.info(f"Applied {applied} database migration(s)")

            version = get_schema_version(self.conn)
            logger.debug(f"Database schema version: {version}")
        except ImportError:
            logger.debug("Migration module not available, skipping")
        except Exception as e:
            logger.warning(f"Migration check failed (non-fatal): {e}")

    def get_schema_version(self):
        """Get current database schema version."""
        try:
            from modules.migrator import get_schema_version
            return get_schema_version(self.conn)
        except Exception:
            return 0

    # ------------------------------------------------------------------
    # IP History
    # ------------------------------------------------------------------
    def get_ip(self, ip):
        """Get full history for an IP."""
        cursor = self.conn.execute("SELECT * FROM ip_history WHERE ip = ?", (ip,))
        return cursor.fetchone()

    def track_ip(self, ip, service='web', country='', city='', geo=None):
        """Record a hit for an IP. Creates entry if new.

        Accepts either legacy country=/city= kwargs or a geo dict with keys
        country/city/asn/asn_org (v1.4+). A geo dict takes precedence.
        """
        now = int(time.time())

        if geo:
            country = geo.get('country', country) or country
            city = geo.get('city', city) or city
            asn = int(geo.get('asn', 0) or 0)
            asn_org = geo.get('asn_org', '') or ''
        else:
            asn = 0
            asn_org = ''

        existing = self.get_ip(ip)

        if existing:
            self.conn.execute("""
                UPDATE ip_history
                SET last_seen = ?, total_hits = total_hits + 1,
                    geoip_country = COALESCE(NULLIF(?, ''), geoip_country),
                    geoip_city = COALESCE(NULLIF(?, ''), geoip_city),
                    geoip_asn = CASE WHEN ? > 0 THEN ? ELSE geoip_asn END,
                    geoip_asn_org = COALESCE(NULLIF(?, ''), geoip_asn_org)
                WHERE ip = ?
            """, (now, country, city, asn, asn, asn_org, ip))
        else:
            self.conn.execute("""
                INSERT INTO ip_history
                    (ip, first_seen, last_seen, total_hits,
                     geoip_country, geoip_city, geoip_asn, geoip_asn_org)
                VALUES (?, ?, ?, 1, ?, ?, ?, ?)
            """, (ip, now, now, country, city, asn, asn_org))

        self.conn.commit()

    def record_block(self, ip, tier, reason, service, blocker, duration):
        """Record a block action and update IP history."""
        now = int(time.time())

        # Update ip_history
        self.conn.execute("""
            UPDATE ip_history
            SET current_tier = ?, tier_changed_at = ?,
                block_count = block_count + 1,
                last_block_reason = ?, last_block_service = ?
            WHERE ip = ?
        """, (tier, now, reason, service, ip))

        # Add to block_log
        self.conn.execute("""
            INSERT INTO block_log (ip, timestamp, tier, reason, service, blocker, duration)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (ip, now, tier, reason, service, blocker, duration))

        self.conn.commit()

    # block_log.blocker value for simulated (dry-run) blocks.
    DRY_RUN_BLOCKER = 'dry-run'

    def record_simulated_block(self, ip, tier, reason, service, duration):
        """Log a dry-run block for review WITHOUT creating enforcement state.

        record_block() also sets ip_history.current_tier. For a simulated block
        that was a trap: block() then short-circuits on "already blocked" for
        a real detection of the same IP (tier 3 = never blocked, ever), and
        determine_tier()/count_blocked_in_subnet() treat the simulation as
        escalation evidence. So a dry run writes the review row and nothing
        else -- ip_history is not touched.
        """
        now = int(time.time())
        self.conn.execute("""
            INSERT INTO block_log (ip, timestamp, tier, reason, service, blocker, duration)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (ip, now, tier, reason, service, self.DRY_RUN_BLOCKER, duration))
        self.conn.commit()

    def count_blocked_in_subnet(self, subnet_prefix):
        """Count unique IPs with current_tier > 0 that start with the given prefix.
        subnet_prefix should be like '192.0.2.' for a /24 check."""
        cursor = self.conn.execute(
            "SELECT COUNT(*) FROM ip_history WHERE ip LIKE ? AND current_tier > 0",
            (subnet_prefix + '%',)
        )
        return cursor.fetchone()[0]

    def get_blocked_ips_in_subnet(self, subnet_prefix):
        """Get all blocked IPs in a subnet (for logging/alerting)."""
        cursor = self.conn.execute(
            "SELECT ip FROM ip_history WHERE ip LIKE ? AND current_tier > 0",
            (subnet_prefix + '%',)
        )
        return [row['ip'] for row in cursor.fetchall()]

    def get_block_history(self, ip):
        """Get all block records for an IP."""
        cursor = self.conn.execute(
            "SELECT * FROM block_log WHERE ip = ? ORDER BY timestamp DESC", (ip,)
        )
        return cursor.fetchall()

    def get_recent_block(self, ip, lookback_seconds):
        """Check if IP was blocked within the lookback period.

        Rows an operator explicitly cleared (cleared_at > 0) are ignored —
        unblocking a false positive must reset the escalation ladder, not
        arm the next rung. Blocks retired by the reaper keep cleared_at = 0
        and still escalate on return, which is the point of the tier design.

        Simulated (dry-run) rows are ignored too: a block that never reached
        a firewall is not evidence that the attacker came back.
        """
        cutoff = int(time.time()) - lookback_seconds
        cursor = self.conn.execute(
            "SELECT * FROM block_log WHERE ip = ? AND timestamp > ? AND cleared_at = 0 "
            "AND blocker != ? "
            "ORDER BY timestamp DESC LIMIT 1",
            (ip, cutoff, self.DRY_RUN_BLOCKER)
        )
        return cursor.fetchone()

    def clear_block_history(self, ip):
        """Mark every uncleared block_log row for an IP as operator-cleared.

        Called by Blocker.unblock() so the next block for this IP starts at
        tier 1 again. Returns the number of rows cleared.
        """
        now = int(time.time())
        result = self.conn.execute(
            "UPDATE block_log SET cleared_at = ? WHERE ip = ? AND cleared_at = 0",
            (now, ip)
        )
        self.conn.commit()
        return result.rowcount

    def determine_tier(self, ip, tier2_lookback_seconds):
        """Determine what tier to assign based on block history."""
        ip_data = self.get_ip(ip)

        if not ip_data:
            return 1

        current_tier = ip_data['current_tier']

        # Already permanent
        if current_tier >= 3:
            return 3

        # Check if there's a recent block (within lookback window)
        recent = self.get_recent_block(ip, tier2_lookback_seconds)

        if recent:
            previous_tier = recent['tier']
            if previous_tier >= 2:
                return 3  # Was tier 2, now tier 3 (permanent)
            elif previous_tier >= 1:
                return 2  # Was tier 1, now tier 2 (30 days)

        return 1  # First offense or long time since last block

    # ------------------------------------------------------------------
    # Block expiry (v1.7.9)
    # ------------------------------------------------------------------
    def get_expired_blocks(self, tier1_seconds, tier2_seconds, limit=500):
        """IPs whose tier-1 / tier-2 block has outlived its configured duration.

        Expiry is derived from ip_history.tier_changed_at rather than a stored
        expires_at column: tier_changed_at is already written by record_block()
        on every block, so this works on databases that predate the reaper with
        no backfill. Tier 3 is permanent and never returned.

        Ordered oldest-first so a capped sweep drains the longest-standing
        blocks before the recent ones.
        """
        now = int(time.time())
        cursor = self.conn.execute(
            "SELECT ip, current_tier, tier_changed_at, last_block_reason, last_block_service "
            "FROM ip_history "
            "WHERE (current_tier = 1 AND tier_changed_at < ?) "
            "   OR (current_tier = 2 AND tier_changed_at < ?) "
            "ORDER BY tier_changed_at ASC LIMIT ?",
            (now - int(tier1_seconds), now - int(tier2_seconds), int(limit))
        )
        return [
            {
                'ip': row['ip'],
                'tier': row['current_tier'],
                'blocked_at': row['tier_changed_at'],
                'reason': row['last_block_reason'] or '',
                'service': row['last_block_service'] or '',
            }
            for row in cursor.fetchall()
        ]

    def count_expired_blocks(self, tier1_seconds, tier2_seconds):
        """Total blocks eligible for expiry — used for reaper progress logging."""
        now = int(time.time())
        row = self.conn.execute(
            "SELECT COUNT(*) FROM ip_history "
            "WHERE (current_tier = 1 AND tier_changed_at < ?) "
            "   OR (current_tier = 2 AND tier_changed_at < ?)",
            (now - int(tier1_seconds), now - int(tier2_seconds))
        ).fetchone()
        return row[0] if row else 0

    def expire_block_tier(self, ip):
        """Reset an IP's tier to 0 after its block duration elapsed.

        Deliberately does NOT touch block_log — those rows drive escalation,
        so a returning attacker gets tier 2 as designed.
        """
        self.conn.execute(
            "UPDATE ip_history SET current_tier = 0 WHERE ip = ?", (ip,)
        )
        self.conn.commit()

    # ------------------------------------------------------------------
    # CIDR block records (v1.7.19)
    # ------------------------------------------------------------------
    # One row per subnet block. status: 'active' (enforced, or overdue and
    # waiting for the reaper), 'expired' (its duration ran out: a repeat-
    # offender candidate) or 'removed' (an operator lifted it: never re-blocked
    # on sight). expires_at = 0 is permanent.
    def insert_cidr_block(self, subnet, expires_at, duration, source, reason='',
                          service='', backend='', blocked_at=None,
                          status='active', ended_at=0, commit=True):
        """Record a subnet block and return its row id.

        There is at most one 'active' row per subnet, and SQLite 3.7 has no
        partial unique index to say so, so it is enforced here: inserting an
        active row first retires any active row the subnet already has.
        Callers that care how the old row ends (manual re-apply) end it
        themselves before calling.
        """
        now = int(time.time())
        if blocked_at is None:
            blocked_at = now
        if status == 'active':
            self._end_active_cidr_rows(subnet, now)
        cursor = self.conn.execute("""
            INSERT INTO cidr_blocks
                (subnet, blocked_at, expires_at, duration, source, status,
                 ended_at, reason, service, backend)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (subnet, int(blocked_at), int(expires_at), duration, source, status,
              int(ended_at), reason or '', service or '', backend or ''))
        if commit:
            self.conn.commit()
        return cursor.lastrowid

    def _end_active_cidr_rows(self, subnet, now):
        """Retire a subnet's active rows. Overdue ones ended by their own
        duration ('expired'), the rest were replaced ('removed')."""
        rows = self.conn.execute(
            "SELECT id, expires_at FROM cidr_blocks "
            "WHERE subnet = ? AND status = 'active'", (subnet,)
        ).fetchall()
        for row in rows:
            if 0 < row['expires_at'] <= now:
                status, ended = 'expired', row['expires_at']
            else:
                status, ended = 'removed', now
            self.conn.execute(
                "UPDATE cidr_blocks SET status = ?, ended_at = ? WHERE id = ?",
                (status, ended, row['id'])
            )

    def get_cidr_block(self, subnet):
        """The active row for exactly this subnet, overdue or not."""
        return self.conn.execute(
            "SELECT * FROM cidr_blocks WHERE subnet = ? AND status = 'active' "
            "ORDER BY id DESC LIMIT 1", (subnet,)
        ).fetchone()

    def get_latest_cidr_record(self, subnet):
        """The newest row for exactly this subnet, whatever its status."""
        return self.conn.execute(
            "SELECT * FROM cidr_blocks WHERE subnet = ? ORDER BY id DESC LIMIT 1",
            (subnet,)
        ).fetchone()

    def get_cidr_block_by_id(self, block_id):
        return self.conn.execute(
            "SELECT * FROM cidr_blocks WHERE id = ?", (block_id,)
        ).fetchone()

    def get_live_cidr_block(self, subnet, now=None):
        """The active row for exactly this subnet that is not past expiry."""
        now = int(time.time()) if now is None else int(now)
        return self.conn.execute(
            "SELECT * FROM cidr_blocks WHERE subnet = ? AND status = 'active' "
            "AND (expires_at = 0 OR expires_at > ?) ORDER BY id DESC LIMIT 1",
            (subnet, now)
        ).fetchone()

    def get_active_cidr_covering(self, ip, now=None, include_overdue=False):
        """The active row whose range contains this IPv4, or None.

        Auto blocks are /24s, so the exact /24 is one indexed lookup. Manual
        blocks can be anything from /16 to /32, so the few active rows that are
        not /24s are scanned and tested for real containment. include_overdue
        also accepts rows past their expiry (a backend that cannot expire its
        own entries is still dropping the range until the reaper gets there).
        """
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if not isinstance(addr, ipaddress.IPv4Address):
            return None
        now = int(time.time()) if now is None else int(now)
        live = "" if include_overdue else " AND (expires_at = 0 OR expires_at > ?)"
        live_args = () if include_overdue else (now,)

        octets = str(addr).split('.')
        exact = '.'.join(octets[:3]) + '.0/24'
        row = self.conn.execute(
            "SELECT * FROM cidr_blocks WHERE subnet = ? AND status = 'active'"
            + live + " ORDER BY id DESC LIMIT 1", (exact,) + live_args
        ).fetchone()
        if row:
            return row

        rows = self.conn.execute(
            "SELECT * FROM cidr_blocks WHERE status = 'active' "
            "AND subnet NOT LIKE '%/24'" + live + " ORDER BY id", live_args
        ).fetchall()
        for row in rows:
            try:
                if addr in ipaddress.ip_network(row['subnet'], strict=False):
                    return row
            except ValueError:
                continue
        return None

    def get_overdue_cidr_blocks(self, now, limit):
        """Active rows past their expiry, longest-overdue first (the reaper's queue)."""
        return self.conn.execute(
            "SELECT * FROM cidr_blocks WHERE status = 'active' "
            "AND expires_at > 0 AND expires_at <= ? "
            "ORDER BY expires_at ASC, id ASC LIMIT ?", (int(now), int(limit))
        ).fetchall()

    def count_overdue_cidr_blocks(self, now):
        return self.conn.execute(
            "SELECT COUNT(*) FROM cidr_blocks WHERE status = 'active' "
            "AND expires_at > 0 AND expires_at <= ?", (int(now),)
        ).fetchone()[0]

    def end_cidr_block(self, block_id, status, ended_at=None, commit=True):
        """Close an active row as 'expired' or 'removed'. Returns rows changed
        (0 when it was no longer active, so a lost race is harmless)."""
        ended_at = int(time.time()) if ended_at is None else int(ended_at)
        result = self.conn.execute(
            "UPDATE cidr_blocks SET status = ?, ended_at = ? "
            "WHERE id = ? AND status = 'active'", (status, ended_at, block_id)
        )
        if commit:
            self.conn.commit()
        return result.rowcount

    def clear_cidr_memory(self, subnet):
        """Forget that a subnet ever expired, so it is no longer a repeat-
        offender candidate. The 'expired' rows become 'removed', the same as a
        cleared false positive. Returns rows changed."""
        result = self.conn.execute(
            "UPDATE cidr_blocks SET status = 'removed', ended_at = ? "
            "WHERE subnet = ? AND status = 'expired'", (int(time.time()), subnet)
        )
        self.conn.commit()
        return result.rowcount

    def get_expired_cidr(self, subnet):
        """The most recent 'expired' row for a subnet (repeat-offender lookup)."""
        return self.conn.execute(
            "SELECT * FROM cidr_blocks WHERE subnet = ? AND status = 'expired' "
            "ORDER BY ended_at DESC, id DESC LIMIT 1", (subnet,)
        ).fetchone()

    def cidr_table_empty(self):
        return self.conn.execute(
            "SELECT COUNT(*) FROM cidr_blocks").fetchone()[0] == 0

    def cidr_counts(self, now=None):
        """{'active', 'permanent', 'overdue', 'watch'} for --status and /cidrs.

        active counts every active row, overdue ones included. watch is the
        number of subnets on repeat-offender probation: expired, with no
        active row now.
        """
        now = int(time.time()) if now is None else int(now)
        q = self.conn.execute
        return {
            'active': q("SELECT COUNT(*) FROM cidr_blocks "
                        "WHERE status = 'active'").fetchone()[0],
            'permanent': q("SELECT COUNT(*) FROM cidr_blocks WHERE status = 'active' "
                           "AND expires_at = 0").fetchone()[0],
            'overdue': self.count_overdue_cidr_blocks(now),
            'watch': q(
                "SELECT COUNT(DISTINCT e.subnet) FROM cidr_blocks e "
                "WHERE e.status = 'expired' AND NOT EXISTS ("
                "SELECT 1 FROM cidr_blocks a "
                "WHERE a.subnet = e.subnet AND a.status = 'active')"
            ).fetchone()[0],
        }

    def list_active_cidr_blocks(self, limit=None, now=None, include_overdue=True):
        """Active rows, soonest-expiring first and permanent ones last."""
        now = int(time.time()) if now is None else int(now)
        live = "" if include_overdue else " AND (expires_at = 0 OR expires_at > ?)"
        args = () if include_overdue else (now,)
        return self.conn.execute(
            "SELECT * FROM cidr_blocks WHERE status = 'active'" + live
            + " ORDER BY (expires_at = 0), expires_at ASC, id ASC LIMIT ?",
            args + (-1 if limit is None else int(limit),)
        ).fetchall()

    # ------------------------------------------------------------------
    # Authenticated Sessions
    # ------------------------------------------------------------------
    def record_auth(self, ip, service, username, site='', country='', city='',
                    geo=None, timestamp=None):
        """Record a successful authentication.

        Accepts either legacy country=/city= kwargs (v1.3) or a geo dict
        with keys country/city/asn/asn_org (v1.4+). If both are provided,
        keys present in the geo dict take precedence.

        An explicit `timestamp` may be provided for historical inserts
        (used by the backfill tool). Defaults to current time.
        """
        if timestamp is None:
            timestamp = int(time.time())

        if geo:
            country = geo.get('country', country) or country
            city = geo.get('city', city) or city
            asn = int(geo.get('asn', 0) or 0)
            asn_org = geo.get('asn_org', '') or ''
        else:
            asn = 0
            asn_org = ''

        self.conn.execute("""
            INSERT INTO auth_sessions
                (ip, timestamp, service, username, site,
                 geoip_country, geoip_city, geoip_asn, geoip_asn_org)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (ip, int(timestamp), service, username, site,
              country, city, asn, asn_org))
        self.conn.commit()

    def auth_session_exists(self, ip, username, timestamp, tolerance=2):
        """Idempotency check for the backfill tool.
        Returns True if a near-identical auth row already exists."""
        cursor = self.conn.execute(
            "SELECT 1 FROM auth_sessions WHERE ip = ? AND username = ? "
            "AND timestamp BETWEEN ? AND ? LIMIT 1",
            (ip, username, int(timestamp) - tolerance, int(timestamp) + tolerance)
        )
        return cursor.fetchone() is not None

    def is_ip_authenticated(self, ip, trust_duration_seconds):
        """Check if IP has ANY recent successful authentication.

        Service-agnostic by design: a successful login on any protocol
        (WordPress, IMAP, POP3, SMTP, SSH) marks the IP as a known user.
        Real takeover of those credentials is caught by DistributedAuthDetector,
        which watches for the same username authenticating from multiple
        countries/ASNs in a short window — regardless of trust state.
        """
        cutoff = int(time.time()) - trust_duration_seconds
        cursor = self.conn.execute(
            "SELECT 1 FROM auth_sessions WHERE ip = ? AND timestamp > ? LIMIT 1",
            (ip, cutoff)
        )
        return cursor.fetchone() is not None

    def has_auth_history(self, ip, username, lookback_seconds):
        """Has this IP ever successfully authenticated as this username?

        Narrower than is_ip_authenticated(): that one asks "is this IP a known
        human anywhere", this one asks "is this IP a known client OF THIS
        ACCOUNT". Used to suppress escalation for a mailbox Guardian itself
        disabled, without handing an attacker a free pass to hammer a known
        disabled account from anywhere.
        """
        if not ip or not username:
            return False
        cutoff = int(time.time()) - int(lookback_seconds)
        cursor = self.conn.execute(
            "SELECT 1 FROM auth_sessions "
            "WHERE ip = ? AND username = ? AND timestamp > ? LIMIT 1",
            (ip, username, cutoff)
        )
        return cursor.fetchone() is not None

    def ip_has_login_as(self, ip, username, lookback_seconds):
        """Has this IP logged in successfully as THIS username lately?

        The "owner IP" test of the spray detector (v1.8.0). Like
        has_auth_history() but the user name is compared case-insensitively,
        because the log writes whatever case the client typed and the detector
        folds it to lower case. The ip index narrows the scan to one address.
        """
        if not ip or not username:
            return False
        cutoff = int(time.time()) - int(lookback_seconds)
        cursor = self.conn.execute(
            "SELECT 1 FROM auth_sessions "
            "WHERE ip = ? AND timestamp > ? AND lower(username) = ? LIMIT 1",
            (ip, cutoff, username.strip().lower())
        )
        return cursor.fetchone() is not None

    def login_networks(self, username, lookback_seconds):
        """The networks this username logged in from lately, as a set of
        (asn, country) pairs.

        The "owner network" test of the spray detector (v1.8.1): a phone on a
        mobile carrier has a new address every few hours but stays in one
        network, so the address alone makes its owner look like a stranger.
        Rows without an ASN are left out; they prove nothing. The name is
        compared case-insensitively, which no index serves: this is a scan,
        and the detector caches the answer per name.
        """
        if not username:
            return set()
        cutoff = int(time.time()) - int(lookback_seconds)
        cursor = self.conn.execute(
            "SELECT DISTINCT geoip_asn, geoip_country FROM auth_sessions "
            "WHERE timestamp > ? AND geoip_asn > 0 AND lower(username) = ?",
            (cutoff, username.strip().lower())
        )
        return set((int(row[0]), row[1] or '') for row in cursor.fetchall())

    def last_known_asn(self, ip):
        """Best-effort ASN for an IP from data we already recorded.

        Fallback for the enforcement-side trusted-ASN guard when a live GeoIP
        lookup returns nothing (resolver down, database missing an entry).
        Prefers ip_history, falls back to the most recent auth_sessions row.
        Returns 0 when unknown.
        """
        row = self.conn.execute(
            "SELECT geoip_asn FROM ip_history WHERE ip = ? AND geoip_asn > 0", (ip,)
        ).fetchone()
        if row and row['geoip_asn']:
            return int(row['geoip_asn'])

        row = self.conn.execute(
            "SELECT geoip_asn FROM auth_sessions "
            "WHERE ip = ? AND geoip_asn > 0 ORDER BY timestamp DESC LIMIT 1",
            (ip,)
        ).fetchone()
        if row and row['geoip_asn']:
            return int(row['geoip_asn'])

        return 0

    def get_account_locations(self, username, service):
        """Get all known locations for an account."""
        cursor = self.conn.execute(
            "SELECT DISTINCT geoip_country, geoip_city FROM auth_sessions WHERE username = ? AND service = ?",
            (username, service)
        )
        return cursor.fetchall()

    # ------------------------------------------------------------------
    # Account Baselines
    # ------------------------------------------------------------------
    def update_baseline(self, username, service, country, city=''):
        """Update or create a baseline entry for an account's login location."""
        now = int(time.time())
        existing = self.conn.execute(
            "SELECT id FROM account_baselines WHERE username = ? AND service = ? AND country = ? AND city = ?",
            (username, service, country, city)
        ).fetchone()

        if existing:
            self.conn.execute("""
                UPDATE account_baselines
                SET last_seen = ?, hit_count = hit_count + 1
                WHERE id = ?
            """, (now, existing['id']))
        else:
            self.conn.execute("""
                INSERT INTO account_baselines (username, service, country, city, first_seen, last_seen)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (username, service, country, city, now, now))

        self.conn.commit()

    def is_known_location(self, username, service, country):
        """Check if a country is in the account's baseline."""
        cursor = self.conn.execute(
            "SELECT 1 FROM account_baselines WHERE username = ? AND service = ? AND country = ? LIMIT 1",
            (username, service, country)
        )
        return cursor.fetchone() is not None

    def get_last_auth(self, username, service):
        """Get the most recent auth record for an account."""
        cursor = self.conn.execute(
            "SELECT * FROM auth_sessions WHERE username = ? AND service = ? ORDER BY timestamp DESC LIMIT 1",
            (username, service)
        )
        return cursor.fetchone()

    # ------------------------------------------------------------------
    # Tripwires
    # ------------------------------------------------------------------
    def load_tripwires(self):
        """Load all active tripwire paths."""
        cursor = self.conn.execute("SELECT path, category FROM tripwires WHERE active = 1")
        return {row['path']: row['category'] for row in cursor.fetchall()}

    def add_tripwire(self, path, category='unknown'):
        """Add a new tripwire path."""
        now = int(time.time())
        self.conn.execute("""
            INSERT OR REPLACE INTO tripwires (path, category, hit_count, first_seen, last_updated, active)
            VALUES (?, ?, COALESCE((SELECT hit_count FROM tripwires WHERE path = ?), 0), 
                    COALESCE((SELECT first_seen FROM tripwires WHERE path = ?), ?), ?, 1)
        """, (path, category, path, path, now, now))
        self.conn.commit()

    def record_tripwire_hit(self, path):
        """Increment hit count for a tripwire."""
        now = int(time.time())
        self.conn.execute(
            "UPDATE tripwires SET hit_count = hit_count + 1, last_updated = ? WHERE path = ?",
            (now, path)
        )
        self.conn.commit()

    def import_tripwires(self, filepath, category='log-analysis'):
        """Import tripwire paths from a file (one per line). Replaces existing entries."""
        count = 0
        with open(filepath, 'r') as f:
            for line in f:
                path = line.strip()
                if path and not path.startswith('#'):
                    self.add_tripwire(path, category)
                    count += 1
        logger.info(f"Imported {count} tripwires from {filepath}")
        return count

    def import_tripwires_incremental(self, filepath, category='auto-analysis'):
        """
        Import ONLY NEW tripwire paths from a file.
        Existing tripwires are kept untouched. Never removes old entries.
        Returns the number of NEW tripwires added.
        """
        existing = self.get_all_tripwire_paths()
        added = 0

        with open(filepath, 'r') as f:
            for line in f:
                path = line.strip().lower()
                if path and not path.startswith('#'):
                    if path not in existing:
                        self.add_tripwire(path, category)
                        existing.add(path)
                        added += 1

        logger.info(f"Incremental import: {added} new tripwires added from {filepath}")
        return added

    def get_all_tripwire_paths(self):
        """Get all tripwire paths as a set (for incremental import comparison)."""
        cursor = self.conn.execute("SELECT path FROM tripwires")
        return set(row['path'] for row in cursor.fetchall())

    def remove_tripwire(self, path):
        """Remove a tripwire path from the database.
        Returns True if the path existed and was removed, False if not found."""
        path = path.strip().lower()
        cursor = self.conn.execute("SELECT 1 FROM tripwires WHERE path = ?", (path,))
        if cursor.fetchone() is None:
            return False
        self.conn.execute("DELETE FROM tripwires WHERE path = ?", (path,))
        self.conn.commit()
        logger.info(f"Removed tripwire: {path}")
        return True

    def search_tripwires(self, pattern=None, limit=50):
        """Search tripwires by path pattern. Returns rows ordered by hit_count DESC."""
        if pattern:
            pattern = '%' + pattern.strip().lower() + '%'
            cursor = self.conn.execute(
                "SELECT path, category, hit_count FROM tripwires "
                "WHERE active = 1 AND path LIKE ? ORDER BY hit_count DESC LIMIT ?",
                (pattern, limit)
            )
        else:
            cursor = self.conn.execute(
                "SELECT path, category, hit_count FROM tripwires "
                "WHERE active = 1 ORDER BY hit_count DESC LIMIT ?",
                (limit,)
            )
        return cursor.fetchall()

    def count_tripwires(self):
        """Return total count of active tripwires."""
        cursor = self.conn.execute("SELECT COUNT(*) FROM tripwires WHERE active = 1")
        return cursor.fetchone()[0]

    # ------------------------------------------------------------------
    # CMS Site Registry (v1.5)
    # ------------------------------------------------------------------
    def cms_sites_upsert(self, site, cms, docroot='', admin_paths=None, overridden=False):
        """Record (or update) a site's CMS classification.

        admin_paths is a list of admin paths (lowercased). Stored as JSON.
        """
        import json
        now = int(time.time())
        paths_json = json.dumps(admin_paths or [])
        self.conn.execute("""
            INSERT OR REPLACE INTO cms_sites (site, cms, docroot, admin_paths, detected_at, overridden)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (site, cms, docroot, paths_json, now, 1 if overridden else 0))
        self.conn.commit()

    def cms_sites_get(self, site):
        """Return a dict {site, cms, docroot, admin_paths, detected_at, overridden}
        or None if the site has not been detected yet."""
        import json
        cursor = self.conn.execute(
            "SELECT site, cms, docroot, admin_paths, detected_at, overridden "
            "FROM cms_sites WHERE site = ?",
            (site,)
        )
        row = cursor.fetchone()
        if row is None:
            return None
        try:
            paths = json.loads(row['admin_paths'] or '[]')
        except (ValueError, TypeError):
            paths = []
        return {
            'site': row['site'],
            'cms': row['cms'],
            'docroot': row['docroot'] or '',
            'admin_paths': paths,
            'detected_at': row['detected_at'],
            'overridden': bool(row['overridden']),
        }

    def cms_sites_all(self):
        """Return all CMS site records as a dict keyed by site."""
        import json
        cursor = self.conn.execute(
            "SELECT site, cms, docroot, admin_paths, detected_at, overridden FROM cms_sites"
        )
        out = {}
        for row in cursor.fetchall():
            try:
                paths = json.loads(row['admin_paths'] or '[]')
            except (ValueError, TypeError):
                paths = []
            out[row['site']] = {
                'site': row['site'],
                'cms': row['cms'],
                'docroot': row['docroot'] or '',
                'admin_paths': paths,
                'detected_at': row['detected_at'],
                'overridden': bool(row['overridden']),
            }
        return out

    # ------------------------------------------------------------------
    # Whitelist
    # ------------------------------------------------------------------
    def is_whitelisted(self, ip):
        """Check if an IP is in the whitelist (and not expired)."""
        now = int(time.time())
        cursor = self.conn.execute(
            "SELECT 1 FROM whitelist WHERE ip = ? AND (expires_at IS NULL OR expires_at > ?)",
            (ip, now)
        )
        return cursor.fetchone() is not None

    def add_whitelist(self, ip, wl_type='permanent', duration_seconds=None, reason='', added_by='admin'):
        """Add an IP to the whitelist."""
        now = int(time.time())
        expires = now + duration_seconds if duration_seconds else None

        self.conn.execute("""
            INSERT OR REPLACE INTO whitelist (ip, type, added_at, expires_at, reason, added_by)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (ip, wl_type, now, expires, reason, added_by))
        self.conn.commit()
        logger.info(f"Whitelisted {ip} ({wl_type}) reason: {reason}")

    def remove_whitelist(self, ip):
        """Remove an IP from the whitelist."""
        self.conn.execute("DELETE FROM whitelist WHERE ip = ?", (ip,))
        self.conn.commit()

    def get_whitelist(self):
        """Get all active whitelist entries."""
        now = int(time.time())
        cursor = self.conn.execute(
            "SELECT * FROM whitelist WHERE expires_at IS NULL OR expires_at > ?", (now,)
        )
        return cursor.fetchall()

    # ------------------------------------------------------------------
    # Login Isolation Tracking
    # ------------------------------------------------------------------
    def login_isolation_record_hit(self, ip):
        """Record a wp-login.php hit. Returns (login_hits, has_css)."""
        now = int(time.time())
        existing = self.conn.execute(
            "SELECT login_hits, has_css FROM login_isolation WHERE ip = ?", (ip,)
        ).fetchone()

        if existing:
            new_count = existing['login_hits'] + 1
            self.conn.execute(
                "UPDATE login_isolation SET login_hits = ?, last_seen = ? WHERE ip = ?",
                (new_count, now, ip)
            )
            self.conn.commit()
            return (new_count, existing['has_css'])
        else:
            self.conn.execute(
                "INSERT INTO login_isolation (ip, first_seen, last_seen, login_hits, has_css) "
                "VALUES (?, ?, ?, 1, 0)",
                (ip, now, now)
            )
            self.conn.commit()
            return (1, 0)

    def login_isolation_record_css(self, ip):
        """Record a real-browser signal for this IP.

        Named for the original `.css`-only signal and kept that way so the
        column, PostFloodDetector's signal A and this method stay in step.
        The caller decides what qualifies — since v1.7.17 that is any static
        asset, not just a stylesheet. See detectors/web.py is_browser_asset().
        """
        now = int(time.time())
        existing = self.conn.execute(
            "SELECT 1 FROM login_isolation WHERE ip = ?", (ip,)
        ).fetchone()

        if existing:
            self.conn.execute(
                "UPDATE login_isolation SET has_css = 1, last_seen = ? WHERE ip = ?",
                (now, ip)
            )
        else:
            self.conn.execute(
                "INSERT INTO login_isolation (ip, first_seen, last_seen, login_hits, has_css) "
                "VALUES (?, ?, ?, 0, 1)",
                (ip, now, now)
            )
        self.conn.commit()

    def login_isolation_has_css(self, ip):
        """Check if IP has loaded any CSS (is a real browser)."""
        row = self.conn.execute(
            "SELECT has_css FROM login_isolation WHERE ip = ?", (ip,)
        ).fetchone()
        return row is not None and row['has_css'] == 1

    def login_isolation_cleanup(self, max_age_seconds, browser_max_age_seconds=0):
        """Remove login isolation entries older than max_age.

        Rows carrying browser evidence (has_css=1) are kept for
        `browser_max_age_seconds` instead — this is the "browser memory" that
        fixes the rule's false positives. A returning admin used to be judged
        only on the current 48h row: their stylesheets were cached (or CDN- or
        plugin-served), so the row looked exactly like a bot's and the earlier
        visit that proved they were a browser had already been deleted.

        Keeping the evidence and nothing else is what makes this safe — an IP
        with has_css=1 is never blocked by this rule anyway, so a longer
        retention cannot suppress a detection, only a false one. Measured on
        55k replayed log lines from wp.maiahost.com: 94% of false positives
        removed with 385/385 bot detections retained. 0 disables it and
        restores the single-retention behavior.
        """
        now = int(time.time())
        removed = self.conn.execute(
            "DELETE FROM login_isolation WHERE last_seen < ? AND has_css = 0",
            (now - max_age_seconds,)
        ).rowcount
        browser_age = browser_max_age_seconds or max_age_seconds
        removed += self.conn.execute(
            "DELETE FROM login_isolation WHERE last_seen < ? AND has_css = 1",
            (now - browser_age,)
        ).rowcount
        self.conn.commit()
        return removed

    # ------------------------------------------------------------------
    # v1.7.15 — Outbound activity (payload-phase corroboration)
    # ------------------------------------------------------------------
    def record_outbound(self, username, ip, nrcpt, size_bytes=0, queue_id='',
                        timestamp=None):
        """Record one authenticated outbound message.

        Written only after the queue ID has been matched against an
        authenticated smtpd line — see OutboundTracker. An unmatched qmgr line
        is inbound mail and must never reach here.
        """
        if timestamp is None:
            timestamp = int(time.time())
        self.conn.execute(
            "INSERT INTO outbound_activity "
            "(username, ip, timestamp, queue_id, nrcpt, size_bytes) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (username, ip or '', int(timestamp), queue_id or '',
             int(nrcpt or 1), int(size_bytes or 0))
        )
        self.conn.commit()

    def outbound_exists(self, queue_id, timestamp, tolerance=2):
        """Idempotency check for the backfill tool.

        Deliberately NOT called by record_outbound: the live daemon writes each
        queue ID exactly once by construction (the pending entry is popped on
        match), so it must not pay a SELECT per message. A backfill can be
        re-run over overlapping rotated logs, so it checks first.
        """
        if not queue_id:
            return False
        cursor = self.conn.execute(
            "SELECT 1 FROM outbound_activity WHERE queue_id = ? "
            "AND timestamp BETWEEN ? AND ? LIMIT 1",
            (queue_id, int(timestamp) - tolerance, int(timestamp) + tolerance)
        )
        return cursor.fetchone() is not None

    def outbound_observation_days(self):
        """Days of outbound history in the table, across ALL accounts.

        Gates the volume baseline. An account with no send history is only
        meaningfully "silent" if Guardian has been watching long enough to
        know the difference between a quiet mailbox and a fresh install —
        without this the feature would read every account as anomalous on the
        day it is switched on.
        """
        row = self.conn.execute(
            "SELECT MIN(timestamp) AS first_seen FROM outbound_activity"
        ).fetchone()
        if not row or not row['first_seen']:
            return 0.0
        return max(0.0, (time.time() - row['first_seen']) / 86400.0)

    def outbound_window_stats(self, username, window_seconds):
        """Send activity for one account over the recent window.

        Returns {'messages': int, 'recipients': int, 'max_nrcpt': int}.
        """
        cutoff = int(time.time()) - int(window_seconds)
        row = self.conn.execute(
            "SELECT COUNT(*) AS messages, "
            "       COALESCE(SUM(nrcpt), 0) AS recipients, "
            "       COALESCE(MAX(nrcpt), 0) AS max_nrcpt "
            "FROM outbound_activity WHERE username = ? AND timestamp >= ?",
            (username, cutoff)
        ).fetchone()
        if not row:
            return {'messages': 0, 'recipients': 0, 'max_nrcpt': 0}
        return {
            'messages': row['messages'] or 0,
            'recipients': row['recipients'] or 0,
            'max_nrcpt': row['max_nrcpt'] or 0,
        }

    def outbound_baseline(self, username, baseline_seconds, exclude_recent_seconds=0):
        """The account's own normal send rate, in messages per hour.

        `exclude_recent_seconds` holds the recent window out of the baseline.
        Without it a burst inflates the very baseline it is measured against,
        which is self-defeating for the one comparison that matters.

        The denominator is the account's OWN span inside the window, not the
        window length, whenever the account has any history there. A mailbox
        created three days ago inside a thirty-day window would otherwise have
        its rate divided by ten, understating the baseline and making the
        multiplier trip on ordinary traffic — an error in the direction that
        manufactures evidence.

        Returns {'messages': int, 'hours': float, 'per_hour': float} or None
        when the window is degenerate.
        """
        now = int(time.time())
        end = now - int(exclude_recent_seconds)
        start = now - int(baseline_seconds)
        if end <= start:
            return None

        row = self.conn.execute(
            "SELECT COUNT(*) AS messages, MIN(timestamp) AS first_seen "
            "FROM outbound_activity "
            "WHERE username = ? AND timestamp >= ? AND timestamp < ?",
            (username, start, end)
        ).fetchone()

        messages = (row['messages'] or 0) if row else 0
        if messages and row['first_seen']:
            # Only count the span in which this account actually existed.
            hours = max(1.0, (end - row['first_seen']) / 3600.0)
        else:
            # Genuinely silent for the whole window. The global observation
            # gate has already established that the silence is real history
            # rather than an empty table.
            hours = (end - start) / 3600.0

        return {
            'messages': messages,
            'hours': hours,
            'per_hour': (messages / hours) if hours > 0 else 0.0,
        }

    def outbound_top_senders(self, days=1, limit=20):
        """Busiest senders over the last `days`. Operator reporting only."""
        cutoff = int(time.time()) - int(days) * 86400
        cursor = self.conn.execute(
            "SELECT username, COUNT(*) AS messages, "
            "       COALESCE(SUM(nrcpt), 0) AS recipients, "
            "       COALESCE(MAX(nrcpt), 0) AS max_nrcpt, "
            "       MAX(timestamp) AS last_seen "
            "FROM outbound_activity WHERE timestamp >= ? "
            "GROUP BY username ORDER BY messages DESC LIMIT ?",
            (cutoff, int(limit))
        )
        return [
            {
                'username': row['username'],
                'messages': row['messages'] or 0,
                'recipients': row['recipients'] or 0,
                'max_nrcpt': row['max_nrcpt'] or 0,
                'last_seen': row['last_seen'] or 0,
            }
            for row in cursor.fetchall()
        ]

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------
    def cleanup_expired(self, auth_retention_days=90, history_retention_days=180,
                        outbound_retention_days=30):
        """Remove old data beyond retention periods."""
        now = int(time.time())
        auth_cutoff = now - (auth_retention_days * 86400)
        history_cutoff = now - (history_retention_days * 86400)
        outbound_cutoff = now - (outbound_retention_days * 86400)

        # Clean old auth sessions
        r1 = self.conn.execute("DELETE FROM auth_sessions WHERE timestamp < ?", (auth_cutoff,))

        # Clean old block logs
        r2 = self.conn.execute("DELETE FROM block_log WHERE timestamp < ?", (history_cutoff,))

        # Clean expired whitelist entries
        r3 = self.conn.execute("DELETE FROM whitelist WHERE expires_at IS NOT NULL AND expires_at < ?", (now,))

        # Clean old baselines
        baseline_cutoff = now - (auth_retention_days * 86400)
        r4 = self.conn.execute("DELETE FROM account_baselines WHERE last_seen < ?", (baseline_cutoff,))

        # Clean old outbound send records (v1.7.15). Shorter retention than
        # auth_sessions on purpose — this table grows per message, and its
        # only consumer is a baseline that looks back 30 days.
        r5 = self.conn.execute("DELETE FROM outbound_activity WHERE timestamp < ?", (outbound_cutoff,))

        self.conn.commit()

        total = r1.rowcount + r2.rowcount + r3.rowcount + r4.rowcount + r5.rowcount
        if total > 0:
            logger.info(f"Cleanup: removed {r1.rowcount} auth sessions, {r2.rowcount} block logs, "
                       f"{r3.rowcount} expired whitelist, {r4.rowcount} old baselines, "
                       f"{r5.rowcount} old outbound records")

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------
    def get_stats(self):
        """Get current statistics."""
        now = int(time.time())
        today_start = now - (now % 86400)

        stats = {}
        stats['total_ips_tracked'] = self.conn.execute("SELECT COUNT(*) FROM ip_history").fetchone()[0]
        stats['total_blocks_today'] = self.conn.execute(
            "SELECT COUNT(*) FROM block_log WHERE timestamp > ?", (today_start,)
        ).fetchone()[0]
        stats['active_tier1'] = self.conn.execute(
            "SELECT COUNT(*) FROM ip_history WHERE current_tier = 1"
        ).fetchone()[0]
        stats['active_tier2'] = self.conn.execute(
            "SELECT COUNT(*) FROM ip_history WHERE current_tier = 2"
        ).fetchone()[0]
        stats['active_tier3'] = self.conn.execute(
            "SELECT COUNT(*) FROM ip_history WHERE current_tier = 3"
        ).fetchone()[0]
        stats['whitelist_count'] = self.conn.execute(
            "SELECT COUNT(*) FROM whitelist WHERE expires_at IS NULL OR expires_at > ?", (now,)
        ).fetchone()[0]
        stats['tripwire_count'] = self.conn.execute(
            "SELECT COUNT(*) FROM tripwires WHERE active = 1"
        ).fetchone()[0]
        stats['auth_sessions_today'] = self.conn.execute(
            "SELECT COUNT(*) FROM auth_sessions WHERE timestamp > ?", (today_start,)
        ).fetchone()[0]

        return stats

    # ------------------------------------------------------------------
    # v1.4 — Compromise detection queries (auth-map, distributed-auth)
    # ------------------------------------------------------------------
    def distinct_auth_counts(self, username, window_seconds, trusted_asns=None):
        """Count distinct dimensions across successful auths for a user
        over the sliding window. Used by DistributedAuthDetector on every
        successful auth.

        trusted_asns is an optional iterable of integer ASNs. Rows whose
        geoip_asn is in this set are excluded from the countries and asns
        counts (cloud mail providers like Microsoft 365 relay through many
        DCs and would otherwise look like distributed credential abuse).
        The ips count is unaffected — volumetric abuse via a trusted ASN
        should still trip threshold_distinct_ips.

        Returns: {'countries': int, 'asns': int, 'ips': int}
        """
        cutoff = int(time.time()) - int(window_seconds)

        trusted = [int(a) for a in (trusted_asns or []) if int(a) > 0]
        if trusted:
            placeholders = ','.join(['?'] * len(trusted))
            country_expr = (
                "COUNT(DISTINCT CASE WHEN geoip_country != '' "
                "AND (geoip_asn IS NULL OR geoip_asn = 0 "
                "OR geoip_asn NOT IN ({p})) "
                "THEN geoip_country END)"
            ).format(p=placeholders)
            asn_expr = (
                "COUNT(DISTINCT CASE WHEN geoip_asn > 0 "
                "AND geoip_asn NOT IN ({p}) "
                "THEN geoip_asn END)"
            ).format(p=placeholders)
            params = tuple(trusted) + tuple(trusted) + (username, cutoff)
        else:
            country_expr = (
                "COUNT(DISTINCT CASE WHEN geoip_country != '' "
                "THEN geoip_country END)"
            )
            asn_expr = (
                "COUNT(DISTINCT CASE WHEN geoip_asn > 0 THEN geoip_asn END)"
            )
            params = (username, cutoff)

        sql = (
            "SELECT {c} AS countries, "
            "       {a} AS asns, "
            "       COUNT(DISTINCT ip) AS ips "
            "FROM auth_sessions WHERE username = ? AND timestamp >= ?"
        ).format(c=country_expr, a=asn_expr)

        row = self.conn.execute(sql, params).fetchone()
        if not row:
            return {'countries': 0, 'asns': 0, 'ips': 0}
        return {
            'countries': row['countries'] or 0,
            'asns': row['asns'] or 0,
            'ips': row['ips'] or 0,
        }

    def recent_auth_ips(self, username, window_seconds, limit=1000):
        """Return distinct IPs that authenticated as this user in the window."""
        cutoff = int(time.time()) - int(window_seconds)
        cursor = self.conn.execute(
            "SELECT DISTINCT ip FROM auth_sessions "
            "WHERE username = ? AND timestamp >= ? LIMIT ?",
            (username, cutoff, limit)
        )
        return [row['ip'] for row in cursor.fetchall()]

    def recent_auth_ips_with_asn(self, username, window_seconds, limit=1000):
        """Distinct IPs that authenticated as this user, each with its ASN.

        Enforcement counterpart to distinct_auth_counts(). CompromiseAction
        uses the ASN to skip firewall-dropping cloud mail relays: a trusted
        ASN is excluded from the *evidence* by distinct_auth_counts(), so
        dropping it as an *attacker* is never justified — you cannot stop an
        attacker that way, you only cut off the legitimate cloud client.

        Returns [{'ip': str, 'asn': int}], newest activity first.
        """
        cutoff = int(time.time()) - int(window_seconds)
        cursor = self.conn.execute(
            "SELECT ip, MAX(geoip_asn) AS asn, MAX(timestamp) AS last_seen "
            "FROM auth_sessions WHERE username = ? AND timestamp >= ? "
            "GROUP BY ip ORDER BY last_seen DESC LIMIT ?",
            (username, cutoff, limit)
        )
        return [
            {'ip': row['ip'], 'asn': int(row['asn'] or 0)}
            for row in cursor.fetchall()
        ]

    def recent_auth_countries(self, username, window_seconds):
        """Return distinct countries for this user in the window."""
        cutoff = int(time.time()) - int(window_seconds)
        cursor = self.conn.execute(
            "SELECT DISTINCT geoip_country FROM auth_sessions "
            "WHERE username = ? AND timestamp >= ? AND geoip_country != ''",
            (username, cutoff)
        )
        return [row['geoip_country'] for row in cursor.fetchall()]

    def auth_map_for_user(self, username, days=30):
        """Per-IP auth summary for a user over the last `days`.

        Returns a list of dicts ordered by last_seen DESC.
        """
        cutoff = int(time.time()) - int(days) * 86400
        cursor = self.conn.execute(
            "SELECT ip, "
            "       MAX(geoip_country) AS country, "
            "       MAX(geoip_city) AS city, "
            "       MAX(geoip_asn) AS asn, "
            "       MAX(geoip_asn_org) AS asn_org, "
            "       MIN(timestamp) AS first_seen, "
            "       MAX(timestamp) AS last_seen, "
            "       COUNT(*) AS hit_count, "
            "       GROUP_CONCAT(DISTINCT service) AS services "
            "FROM auth_sessions "
            "WHERE username = ? AND timestamp >= ? "
            "GROUP BY ip "
            "ORDER BY last_seen DESC",
            (username, cutoff)
        )
        results = []
        for row in cursor.fetchall():
            services = (row['services'] or '').split(',') if row['services'] else []
            results.append({
                'ip': row['ip'],
                'country': row['country'] or '',
                'city': row['city'] or '',
                'asn': row['asn'] or 0,
                'asn_org': row['asn_org'] or '',
                'first_seen': row['first_seen'],
                'last_seen': row['last_seen'],
                'count': row['hit_count'],
                'services': services,
            })
        return results

    def auth_map_summary(self, username, days=30):
        """Aggregate totals for --auth-map footer."""
        cutoff = int(time.time()) - int(days) * 86400
        row = self.conn.execute(
            "SELECT COUNT(*) AS total, "
            "       COUNT(DISTINCT ip) AS ips, "
            "       COUNT(DISTINCT CASE WHEN geoip_country != '' THEN geoip_country END) AS countries, "
            "       COUNT(DISTINCT CASE WHEN geoip_asn > 0 THEN geoip_asn END) AS asns, "
            "       MIN(timestamp) AS first_seen, "
            "       MAX(timestamp) AS last_seen "
            "FROM auth_sessions WHERE username = ? AND timestamp >= ?",
            (username, cutoff)
        ).fetchone()
        return {
            'total_auths': row['total'] or 0,
            'distinct_ips': row['ips'] or 0,
            'distinct_countries': row['countries'] or 0,
            'distinct_asns': row['asns'] or 0,
            'first_seen': row['first_seen'],
            'last_seen': row['last_seen'],
        }

    def suspect_accounts(self, days=7, min_distinct_ips=10):
        """Find accounts with distributed-source auth patterns."""
        cutoff = int(time.time()) - int(days) * 86400
        cursor = self.conn.execute(
            "SELECT username, "
            "       COUNT(DISTINCT ip) AS ips, "
            "       COUNT(DISTINCT CASE WHEN geoip_country != '' THEN geoip_country END) AS countries, "
            "       COUNT(DISTINCT CASE WHEN geoip_asn > 0 THEN geoip_asn END) AS asns, "
            "       COUNT(*) AS total, "
            "       MIN(timestamp) AS first_seen, "
            "       MAX(timestamp) AS last_seen "
            "FROM auth_sessions "
            "WHERE timestamp >= ? AND username != '' "
            "GROUP BY username "
            "HAVING ips >= ? "
            "ORDER BY ips DESC",
            (cutoff, int(min_distinct_ips))
        )
        results = []
        for row in cursor.fetchall():
            sample_cursor = self.conn.execute(
                "SELECT DISTINCT ip FROM auth_sessions "
                "WHERE username = ? AND timestamp >= ? LIMIT 10",
                (row['username'], cutoff)
            )
            sample = [r['ip'] for r in sample_cursor.fetchall()]
            results.append({
                'username': row['username'],
                'distinct_ips': row['ips'],
                'distinct_countries': row['countries'],
                'distinct_asns': row['asns'],
                'total_auths': row['total'],
                'first_seen': row['first_seen'],
                'last_seen': row['last_seen'],
                'sample_ips': sample,
            })
        return results

    # ------------------------------------------------------------------
    # v1.4 — compromise_events
    # ------------------------------------------------------------------
    def insert_compromise_event(self, username, service, trigger_rule, counts,
                                window_seconds, sample_ips=None, sample_countries=None,
                                action_taken='pending', notes=''):
        """Insert a compromise_events row; returns new id."""
        now = int(time.time())
        trigger_count = counts.get(trigger_rule, 0)
        cursor = self.conn.execute(
            "INSERT INTO compromise_events "
            "(detected_at, username, service, trigger_rule, trigger_count, window_seconds, "
            " distinct_ips, distinct_countries, distinct_asns, "
            " sample_ips, sample_countries, action_taken, notes) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (now, username, service, trigger_rule, trigger_count, int(window_seconds),
             counts.get('ips', 0), counts.get('countries', 0), counts.get('asns', 0),
             json.dumps(list(sample_ips or [])[:20]),
             json.dumps(list(sample_countries or [])[:20]),
             action_taken, notes)
        )
        self.conn.commit()
        return cursor.lastrowid

    def update_compromise_event(self, event_id, updates):
        """Update arbitrary columns on a compromise_events row."""
        if not updates:
            return
        cols = ', '.join("{k} = ?".format(k=k) for k in updates.keys())
        values = list(updates.values()) + [event_id]
        self.conn.execute(
            "UPDATE compromise_events SET {cols} WHERE id = ?".format(cols=cols),
            values
        )
        self.conn.commit()

    def list_compromise_events(self, open_only=False, limit=50):
        """List recent compromise_events rows."""
        if open_only:
            cursor = self.conn.execute(
                "SELECT * FROM compromise_events WHERE resolved_at = 0 "
                "ORDER BY detected_at DESC LIMIT ?", (limit,)
            )
        else:
            cursor = self.conn.execute(
                "SELECT * FROM compromise_events ORDER BY detected_at DESC LIMIT ?",
                (limit,)
            )
        return cursor.fetchall()

    def get_compromise_event(self, event_id):
        cursor = self.conn.execute(
            "SELECT * FROM compromise_events WHERE id = ?", (event_id,)
        )
        return cursor.fetchone()

    def has_open_compromise(self, username):
        """True if the user currently has an unresolved compromise_event."""
        cursor = self.conn.execute(
            "SELECT 1 FROM compromise_events WHERE username = ? AND resolved_at = 0 LIMIT 1",
            (username,)
        )
        return cursor.fetchone() is not None

    def resolve_compromise_event(self, event_id, resolved_by='cli', note=''):
        """Mark a compromise event as resolved."""
        now = int(time.time())
        if note:
            self.conn.execute(
                "UPDATE compromise_events SET resolved_at = ?, resolved_by = ?, "
                "notes = CASE WHEN notes = '' THEN ? ELSE notes || char(10) || ? END "
                "WHERE id = ?",
                (now, resolved_by, note, note, event_id)
            )
        else:
            self.conn.execute(
                "UPDATE compromise_events SET resolved_at = ?, resolved_by = ? WHERE id = ?",
                (now, resolved_by, event_id)
            )
        self.conn.commit()

    def confirm_compromise_event(self, event_id, confirmed_by='cli', note=''):
        """Mark a compromise as genuine, pinning its mailbox disable.

        Separate from resolve_compromise_event() on purpose. "Resolved" closes
        the incident; "confirmed" asserts the compromise was real, which is
        what the auto-reenable reaper checks before reversing a disable. An
        event can legitimately be confirmed but still open (attacker active,
        being worked) or resolved but never confirmed (dismissed as a false
        positive).
        """
        now = int(time.time())
        if note:
            self.conn.execute(
                "UPDATE compromise_events SET confirmed_at = ?, confirmed_by = ?, "
                "notes = CASE WHEN notes = '' THEN ? ELSE notes || char(10) || ? END "
                "WHERE id = ?",
                (now, confirmed_by, note, note, event_id)
            )
        else:
            self.conn.execute(
                "UPDATE compromise_events SET confirmed_at = ?, confirmed_by = ? WHERE id = ?",
                (now, confirmed_by, event_id)
            )
        self.conn.commit()

    def append_compromise_note(self, event_id, note):
        """Append a line to an event's notes without changing its status."""
        if not note:
            return
        self.conn.execute(
            "UPDATE compromise_events SET "
            "notes = CASE WHEN notes = '' THEN ? ELSE notes || char(10) || ? END "
            "WHERE id = ?",
            (note, note, event_id)
        )
        self.conn.commit()

    def mark_compromise_auto_reversed(self, event_id, note=''):
        """Stamp that the reaper restored this event's mailbox.

        mailbox_disabled is left at 1 — it records what the event did when it
        fired, which is forensic history and must not be rewritten. This flag
        is what stops the event coming back as a reaper candidate on every
        subsequent sweep.
        """
        now = int(time.time())
        if note:
            self.conn.execute(
                "UPDATE compromise_events SET auto_reversed_at = ?, "
                "notes = CASE WHEN notes = '' THEN ? ELSE notes || char(10) || ? END "
                "WHERE id = ?",
                (now, note, note, event_id)
            )
        else:
            self.conn.execute(
                "UPDATE compromise_events SET auto_reversed_at = ? WHERE id = ?",
                (now, event_id)
            )
        self.conn.commit()

    def get_auto_reenable_candidates(self, cutoff, limit=50):
        """Compromise events whose provisional mailbox disable is now due for
        reversal: mailbox actually disabled, not already auto-reversed, never
        confirmed by an operator, and older than `cutoff` (epoch seconds).

        resolved_at is deliberately NOT filtered on. Resolving an event says
        "I've dealt with this"; if the operator dealt with it by re-enabling
        the mailbox themselves, is_mailbox_disabled_by_guardian() already
        makes the reaper skip it. Excluding resolved events here would instead
        strand any mailbox that was resolved-as-noted but left disabled — the
        exact 16-hour outage this feature exists to prevent.
        """
        cursor = self.conn.execute(
            "SELECT id, username, service, trigger_rule, detected_at "
            "FROM compromise_events "
            "WHERE mailbox_disabled = 1 AND confirmed_at = 0 "
            "AND auto_reversed_at = 0 AND detected_at <= ? "
            "ORDER BY detected_at ASC LIMIT ?",
            (int(cutoff), int(limit))
        )
        return [dict(row) for row in cursor.fetchall()]

    # ------------------------------------------------------------------
    # v1.4 — mailbox_actions
    # ------------------------------------------------------------------
    def insert_mailbox_action(self, username, action, actor, reason='',
                              related_compromise_id=0, success=True,
                              error_message='', original_password_hash=None):
        """Record a mailbox enable/disable action."""
        now = int(time.time())
        self.conn.execute(
            "INSERT INTO mailbox_actions "
            "(performed_at, username, action, actor, reason, "
            " related_compromise_id, success, error_message, original_password_hash) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (now, username, action, actor, reason,
             int(related_compromise_id), 1 if success else 0, error_message,
             original_password_hash)
        )
        self.conn.commit()

    # Actions that take a mailbox out of service, and the ones that restore it.
    _MAILBOX_DISABLE_ACTIONS = ('disable', 'password_reset_disable')
    _MAILBOX_ENABLE_ACTIONS = ('enable', 'password_restore_enable')

    def is_mailbox_disabled_by_guardian(self, username):
        """Is this mailbox currently out of service because Guardian disabled it?

        True when the latest successful disable action for the account is newer
        than the latest successful enable. Guardian-disabled mailboxes generate
        auth failures from the owner's own client on every retry — those
        failures are Guardian's own doing and must not feed the brute-force
        escalation ladder.

        Only successful actions count: a disable that errored left the mailbox
        working, so its failures are real evidence.
        """
        if not username:
            return False

        disable_placeholders = ','.join(['?'] * len(self._MAILBOX_DISABLE_ACTIONS))
        enable_placeholders = ','.join(['?'] * len(self._MAILBOX_ENABLE_ACTIONS))

        row = self.conn.execute(
            "SELECT "
            "  (SELECT MAX(id) FROM mailbox_actions "
            "   WHERE username = ? AND success = 1 AND action IN ({d})) AS last_disable, "
            "  (SELECT MAX(id) FROM mailbox_actions "
            "   WHERE username = ? AND success = 1 AND action IN ({e})) AS last_enable".format(
                d=disable_placeholders, e=enable_placeholders
            ),
            (username,) + self._MAILBOX_DISABLE_ACTIONS
            + (username,) + self._MAILBOX_ENABLE_ACTIONS
        ).fetchone()

        if not row or not row['last_disable']:
            return False
        return row['last_disable'] > (row['last_enable'] or 0)

    def get_original_password_hash(self, email):
        """Get the stored original password hash from the most recent
        password_reset_disable action that hasn't been restored yet.
        Returns the hash string or None."""
        cursor = self.conn.execute(
            "SELECT original_password_hash FROM mailbox_actions "
            "WHERE username = ? AND action = 'password_reset_disable' "
            "AND original_password_hash IS NOT NULL "
            "AND id > COALESCE("
            "  (SELECT MAX(id) FROM mailbox_actions "
            "   WHERE username = ? AND action = 'password_restore_enable'), 0"
            ") "
            "ORDER BY performed_at DESC LIMIT 1",
            (email, email)
        )
        row = cursor.fetchone()
        if row:
            return row[0]
        return None

    def recent_mailbox_actions(self, username=None, limit=20):
        if username:
            cursor = self.conn.execute(
                "SELECT * FROM mailbox_actions WHERE username = ? "
                "ORDER BY performed_at DESC LIMIT ?", (username, limit)
            )
        else:
            cursor = self.conn.execute(
                "SELECT * FROM mailbox_actions ORDER BY performed_at DESC LIMIT ?",
                (limit,)
            )
        return cursor.fetchall()

    # ------------------------------------------------------------------
    # v1.4 — alert digest buffer
    # ------------------------------------------------------------------
    def digest_queue(self, event_type, severity, summary, payload=None):
        """Buffer a low-priority alert for later digest flush."""
        now = int(time.time())
        payload_json = json.dumps(payload) if payload else ''
        self.conn.execute(
            "INSERT INTO alert_digest_buffer "
            "(queued_at, event_type, severity, summary, payload_json, flushed) "
            "VALUES (?, ?, ?, ?, ?, 0)",
            (now, event_type, severity, summary, payload_json)
        )
        self.conn.commit()

    def digest_pending(self, max_events=100):
        """Return unflushed digest events, oldest first."""
        cursor = self.conn.execute(
            "SELECT * FROM alert_digest_buffer WHERE flushed = 0 "
            "ORDER BY queued_at ASC LIMIT ?", (max_events,)
        )
        return cursor.fetchall()

    def digest_mark_flushed(self, ids):
        """Mark a batch of digest ids as flushed."""
        if not ids:
            return
        placeholders = ','.join('?' * len(ids))
        self.conn.execute(
            "UPDATE alert_digest_buffer SET flushed = 1 WHERE id IN ({ph})".format(ph=placeholders),
            list(ids)
        )
        self.conn.commit()

    def digest_count_pending(self):
        cursor = self.conn.execute(
            "SELECT COUNT(*) FROM alert_digest_buffer WHERE flushed = 0"
        )
        return cursor.fetchone()[0]

    # ------------------------------------------------------------------
    # Posture audit + host-health (task #122)
    # ------------------------------------------------------------------
    # Three tables back the new modules:
    #   host_profile    — flags driving check applicability (one row/host)
    #   posture_state   — current value of every (host, module, check_id)
    #   posture_events  — append-only transitions log, 30-day TTL
    #
    # All writes commit immediately to keep a crash-safe audit trail.

    def host_profile_get(self, host):
        """Return the stored profile dict for `host`, or None if not detected yet."""
        cursor = self.conn.execute(
            "SELECT host, is_linux, is_cloudlinux, is_multi_tenant, is_single_site, "
            "       web_server, db_server, mta, has_modsec, behind_perimeter_firewall, "
            "       distro_id, distro_version, extras_json, detected_at, detection_method "
            "FROM host_profile WHERE host = ?",
            (host,)
        )
        row = cursor.fetchone()
        if row is None:
            return None
        try:
            extras = json.loads(row['extras_json'] or '{}')
        except (ValueError, TypeError):
            extras = {}
        return {
            'host': row['host'],
            'is_linux': bool(row['is_linux']),
            'is_cloudlinux': bool(row['is_cloudlinux']),
            'is_multi_tenant': bool(row['is_multi_tenant']),
            'is_single_site': bool(row['is_single_site']),
            'web_server': row['web_server'],
            'db_server': row['db_server'],
            'mta': row['mta'],
            'has_modsec': bool(row['has_modsec']),
            'behind_perimeter_firewall': bool(row['behind_perimeter_firewall']),
            'distro_id': row['distro_id'] or '',
            'distro_version': row['distro_version'] or '',
            'extras': extras,
            'detected_at': row['detected_at'],
            'detection_method': row['detection_method'],
        }

    def host_profile_upsert(self, host, profile, detection_method='auto'):
        """Insert or replace the host's profile row.

        `profile` is a dict with the bool/str fields from host_profile_get
        (extras key optional). detected_at is set automatically.
        """
        now = int(time.time())
        extras = profile.get('extras') or {}
        try:
            extras_json = json.dumps(extras)
        except (TypeError, ValueError):
            extras_json = '{}'

        self.conn.execute("""
            INSERT OR REPLACE INTO host_profile
                (host, is_linux, is_cloudlinux, is_multi_tenant, is_single_site,
                 web_server, db_server, mta, has_modsec, behind_perimeter_firewall,
                 distro_id, distro_version, extras_json, detected_at, detection_method)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            host,
            1 if profile.get('is_linux', True) else 0,
            1 if profile.get('is_cloudlinux') else 0,
            1 if profile.get('is_multi_tenant') else 0,
            1 if profile.get('is_single_site') else 0,
            profile.get('web_server') or 'none',
            profile.get('db_server') or 'none',
            profile.get('mta') or 'none',
            1 if profile.get('has_modsec') else 0,
            1 if profile.get('behind_perimeter_firewall') else 0,
            profile.get('distro_id') or '',
            profile.get('distro_version') or '',
            extras_json,
            now,
            detection_method,
        ))
        self.conn.commit()

    def posture_state_get(self, host, module, check_id):
        """Return the latest stored state for one check, or None."""
        cursor = self.conn.execute(
            "SELECT host, module, check_id, status, severity, current_value, "
            "       detail, last_run_at, last_change_at "
            "FROM posture_state WHERE host = ? AND module = ? AND check_id = ?",
            (host, module, check_id)
        )
        row = cursor.fetchone()
        if row is None:
            return None
        return {
            'host': row['host'],
            'module': row['module'],
            'check_id': row['check_id'],
            'status': row['status'],
            'severity': row['severity'],
            'current_value': row['current_value'] or '',
            'detail': row['detail'] or '',
            'last_run_at': row['last_run_at'],
            'last_change_at': row['last_change_at'],
        }

    def posture_state_upsert(self, host, module, check_id, status, severity,
                             current_value='', detail='', changed=False):
        """Upsert a posture_state row. `changed` should be True when the
        caller has detected a transition vs. the previous value/status — that
        bumps last_change_at; otherwise the previous last_change_at is kept
        and only last_run_at moves forward."""
        now = int(time.time())
        if changed:
            last_change = now
        else:
            existing = self.conn.execute(
                "SELECT last_change_at FROM posture_state "
                "WHERE host = ? AND module = ? AND check_id = ?",
                (host, module, check_id)
            ).fetchone()
            last_change = existing['last_change_at'] if existing else 0
        self.conn.execute("""
            INSERT OR REPLACE INTO posture_state
                (host, module, check_id, status, severity, current_value,
                 detail, last_run_at, last_change_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (host, module, check_id, status, severity, current_value or '',
              detail or '', now, last_change))
        self.conn.commit()

    def posture_state_all(self, host=None, module=None):
        """Return all posture_state rows, optionally filtered by host/module."""
        sql = ("SELECT host, module, check_id, status, severity, current_value, "
               "       detail, last_run_at, last_change_at FROM posture_state ")
        clauses = []
        params = []
        if host:
            clauses.append("host = ?")
            params.append(host)
        if module:
            clauses.append("module = ?")
            params.append(module)
        if clauses:
            sql += "WHERE " + " AND ".join(clauses) + " "
        sql += "ORDER BY module, check_id"
        rows = self.conn.execute(sql, tuple(params)).fetchall()
        return [{
            'host': r['host'],
            'module': r['module'],
            'check_id': r['check_id'],
            'status': r['status'],
            'severity': r['severity'],
            'current_value': r['current_value'] or '',
            'detail': r['detail'] or '',
            'last_run_at': r['last_run_at'],
            'last_change_at': r['last_change_at'],
        } for r in rows]

    def posture_event_insert(self, host, module, check_id, from_status, to_status,
                             from_value='', to_value='', severity='low', detail=''):
        """Append a transition row to posture_events. Returns the new id."""
        now = int(time.time())
        cursor = self.conn.execute("""
            INSERT INTO posture_events
                (host, module, check_id, occurred_at, from_status, to_status,
                 from_value, to_value, severity, detail, alerted)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
        """, (host, module, check_id, now, from_status or '', to_status,
              from_value or '', to_value or '', severity, detail or ''))
        self.conn.commit()
        return cursor.lastrowid

    def posture_event_mark_alerted(self, event_id):
        """Mark a posture event as having been alerted on, to avoid duplicates."""
        self.conn.execute(
            "UPDATE posture_events SET alerted = 1 WHERE id = ?", (event_id,)
        )
        self.conn.commit()

    def posture_events_recent(self, host=None, module=None, severity_min=None,
                              since_ts=None, limit=100):
        """Return recent posture events, newest first.

        severity_min: optional set of severities to include (e.g. {'high','critical'}).
        """
        sql = ("SELECT id, host, module, check_id, occurred_at, from_status, to_status, "
               "       from_value, to_value, severity, detail, alerted "
               "FROM posture_events ")
        clauses = []
        params = []
        if host:
            clauses.append("host = ?")
            params.append(host)
        if module:
            clauses.append("module = ?")
            params.append(module)
        if since_ts:
            clauses.append("occurred_at >= ?")
            params.append(int(since_ts))
        if severity_min:
            placeholders = ','.join(['?'] * len(severity_min))
            clauses.append("severity IN ({p})".format(p=placeholders))
            params.extend(list(severity_min))
        if clauses:
            sql += "WHERE " + " AND ".join(clauses) + " "
        sql += "ORDER BY occurred_at DESC LIMIT ?"
        params.append(int(limit))
        rows = self.conn.execute(sql, tuple(params)).fetchall()
        return [{
            'id': r['id'],
            'host': r['host'],
            'module': r['module'],
            'check_id': r['check_id'],
            'occurred_at': r['occurred_at'],
            'from_status': r['from_status'] or '',
            'to_status': r['to_status'],
            'from_value': r['from_value'] or '',
            'to_value': r['to_value'] or '',
            'severity': r['severity'],
            'detail': r['detail'] or '',
            'alerted': bool(r['alerted']),
        } for r in rows]

    def posture_events_cleanup(self, retention_days=30):
        """Delete posture_events older than retention_days. Returns row count."""
        cutoff = int(time.time()) - int(retention_days) * 86400
        result = self.conn.execute(
            "DELETE FROM posture_events WHERE occurred_at < ?", (cutoff,)
        )
        self.conn.commit()
        return result.rowcount

    def close(self):
        """Close the database connection."""
        self.conn.close()
