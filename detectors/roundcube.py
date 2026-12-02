"""Roundcube webmail error log detector.

Parses /var/www/roundcube/logs/errors.log for failed webmail logins.

v1.5: extracted from wp-guardian.py with no behavior change.
v1.7.20: the record is matched from its start and a line that can be read two
ways is dropped — see parse_login_failure().
"""

import re
import time
import logging

from .base import HitTracker, is_guardian_disabled_client
from modules.syslog_line import IPV4, parse_syslog

# Longest attempted user name shown in a block reason / alert.
USERNAME_DISPLAY_MAX = 64

# `[14-Apr-2026 15:11:15 +0000]: <abc> IMAP Error: Login failed for `
_HEAD_RE = re.compile(
    r'^\[[^\]]+\]: (?:<[^>\s]*> )?IMAP Error:\s*Login failed for '
)
# The same record under `log_driver = syslog`, after the syslog header:
# `roundcube: <abc> IMAP Error: Login failed for `
_SYSLOG_HEAD_RE = re.compile(r'^(?:<[^>\s]*> )?IMAP Error:\s*Login failed for ')

# ` against localhost from 198.51.100.21. ` — and, when the request carried
# the headers, ` from 198.51.100.21(X-Forwarded-For: ...). `
_SOURCE_RE = re.compile(
    r' against \S+ from (?P<ip>' + IPV4 + r')'
    r'(?=\.(?:\s|$)|\((?:X-Real-IP|X-Forwarded-For): )'
)


def parse_login_failure(line):
    """Read one Roundcube errors.log line.

    Returns (username, ip) for a failed login, ('', '') for a failed-login
    line that cannot be attributed, or None for any other line.

    Roundcube writes

        Login failed for <user> against <host> from <addr>[(<headers>)]. <error>

    <user> is whatever was typed into the login form and <headers> are the
    request's X-Real-IP / X-Forwarded-For values, so the client controls the
    text on BOTH sides of the address Roundcube saw. A user name of
    "x against y from 203.0.113.7" puts a second, earlier " against ... from
    <ip>" in the line; the same words in X-Forwarded-For put a later one.
    Neither "first" nor "last" is therefore safe, and when the candidates
    name different addresses nothing in the line says which is real. Such a
    line is dropped: blocking the wrong address on a stranger's say-so is
    worse than missing one failed login. No legitimate login produces one.
    """
    head = _HEAD_RE.match(line)
    if head:
        rest = line[head.end():]
    else:
        record = parse_syslog(line)
        if record is None or not record.tag.startswith('roundcube'):
            return None
        head = _SYSLOG_HEAD_RE.match(record.msg)
        if not head:
            return None
        rest = record.msg[head.end():]
    candidates = list(_SOURCE_RE.finditer(rest))
    if not candidates:
        return None
    if len(set(c.group('ip') for c in candidates)) > 1:
        return ('', '')
    return (rest[:candidates[0].start()], candidates[0].group('ip'))


class RoundcubeDetector:
    """Parses Roundcube errors.log for failed webmail logins.

    Log line example:
        [14-Apr-2026 15:11:15 +0000]: <abc> IMAP Error: Login failed for
        user@example.com against localhost from 198.51.100.21. ...
    """

    def __init__(self, config, blocker, db, whitelist=None, corroborator=None,
                 spray_detector=None):
        self.blocker = blocker
        self.db = db
        self.whitelist = whitelist
        self.corroborator = corroborator
        self.spray_detector = spray_detector
        self.time_window = config.getint('thresholds', 'time_window', fallback=300)
        self.threshold = config.getint('thresholds', 'roundcube_fail_threshold', fallback=10)
        self.trust_duration = config.getint('auth_tracking', 'mail_trust_duration', fallback=24) * 3600
        self.hits = HitTracker(self.time_window)
        self._last_ambiguous_log = 0

    def process_line(self, line):
        parsed = parse_login_failure(line)
        if parsed is None:
            return
        username, ip = parsed
        if not ip:
            # At most one log line a minute: the sender chooses the rate.
            now = time.time()
            if now - self._last_ambiguous_log >= 60:
                self._last_ambiguous_log = now
                logging.getLogger('wp-guardian.roundcube').warning(
                    "Roundcube login failure names more than one source "
                    "address (crafted user name or X-Forwarded-For) — not "
                    "counted against any of them: %r", line[:300]
                )
            return

        if self.whitelist and self.whitelist.is_whitelisted(ip):
            return

        # Per-username failure counter for compromise corroboration. After the
        # whitelist bypass on purpose — see MailDetector._record_failure.
        if self.corroborator and username:
            self.corroborator.record_auth_failure(username)

        # Spray detector (v1.8.0), also after the whitelist bypass.
        if self.spray_detector and username:
            self.spray_detector.record_failure(ip, username, 'roundcube')

        count = self.hits.add(ip)
        if count >= self.threshold:
            shown = username[:USERNAME_DISPLAY_MAX]
            if self.db.is_ip_authenticated(ip, self.trust_duration):
                logging.getLogger('wp-guardian.roundcube').warning(
                    "Authenticated IP {ip} hit Roundcube fail threshold ({c} in {w}s, last user={u}) — not blocking".format(
                        ip=ip, c=count, w=self.time_window, u=shown
                    )
                )
                self.blocker.alert_trusted_skip(ip, 'roundcube', count, self.time_window, username)
                return
            if is_guardian_disabled_client(self.db, ip, username, 'roundcube',
                                           'wp-guardian.roundcube'):
                self.blocker.alert_guardian_disabled_skip(
                    ip, 'roundcube', username, count, self.time_window)
                return
            self.blocker.block(
                ip,
                "Roundcube auth brute force ({c} fails in {w}s, last user={u})".format(
                    c=count, w=self.time_window, u=shown
                ),
                service='roundcube',
                username=shown,
                rule='roundcube',
            )
