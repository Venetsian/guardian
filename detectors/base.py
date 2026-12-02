"""Shared detector infrastructure.

HitTracker is the in-memory sliding-window counter used by every detector
that has a "N hits in M seconds → block" rule.
"""

import logging
import threading
import time
from collections import defaultdict

# How far back an IP may have last authenticated as a username and still count
# as that account's own client. Generous on purpose: a mailbox Guardian
# disabled cannot produce fresh successes, so the evidence is always stale.
GUARDIAN_DISABLED_CLIENT_LOOKBACK = 30 * 86400


def is_guardian_disabled_client(db, ip, username, service, logger_name):
    """True when this auth failure is Guardian's own remediation echoing back.

    When a mailbox is disabled after a compromise event, Dovecot's
    password_query filters on `AND enabled = 1`, so the account owner's mail
    client turns into a failed-auth generator on every retry. Left alone, the
    brute-force detector then blocks — and escalates — the victim's own IP.
    The remediation manufactures the evidence for the next punishment, which
    is exactly how a false positive became a permanent ban.

    Deliberately narrow. Suppression requires BOTH:
      1. Guardian currently has that mailbox disabled, and
      2. this IP has previously authenticated successfully as that username.

    Requirement 2 matters: without it, knowing the name of a disabled mailbox
    would buy an attacker unlimited free attempts from anywhere.
    """
    if not username:
        return False

    try:
        if not db.is_mailbox_disabled_by_guardian(username):
            return False
        if not db.has_auth_history(ip, username, GUARDIAN_DISABLED_CLIENT_LOOKBACK):
            return False
    except Exception as e:
        logging.getLogger(logger_name).error(
            "Guardian-disabled mailbox check failed for {u}: {e}".format(u=username, e=e)
        )
        return False

    logging.getLogger(logger_name).warning(
        "{ip} failing {svc} auth as {u} — mailbox is disabled BY GUARDIAN and this "
        "IP is a known client of that account. Not blocking (our own remediation "
        "is causing these failures).".format(ip=ip, svc=service.upper(), u=username)
    )
    return True


class HitTracker:
    """Tracks hit counts per IP within a sliding time window."""

    def __init__(self, time_window=300, max_keys=0):
        self.time_window = time_window
        # 0 = unbounded (every caller before v1.8.0). A positive cap is for
        # trackers keyed by something the remote side chooses, such as a
        # user name.
        self.max_keys = max_keys
        self._hits = defaultdict(list)  # ip -> [timestamp, timestamp, ...]
        # Shared by a tailer thread and the main loop's 5-minute sweep (and,
        # for the corroboration counter, by two tailers): every method takes
        # this lock, and nothing outside the class touches _hits.
        self._lock = threading.Lock()

    def add(self, ip):
        """Record a hit and return current count within window."""
        now = time.time()
        with self._lock:
            if self.max_keys and ip not in self._hits and len(self._hits) >= self.max_keys:
                self._make_room()
            cutoff = now - self.time_window
            fresh = [t for t in self._hits.get(ip, ()) if t > cutoff]
            fresh.append(now)
            self._hits[ip] = fresh
            return len(fresh)

    def get_count(self, ip):
        """Get current hit count within window (never creates a key)."""
        cutoff = time.time() - self.time_window
        with self._lock:
            hits = self._hits.get(ip)
            if hits is None:
                return 0
            fresh = [t for t in hits if t > cutoff]
            self._hits[ip] = fresh
            return len(fresh)

    def cleanup(self):
        """Remove stale entries."""
        with self._lock:
            self._cleanup_locked()

    def _cleanup_locked(self):
        cutoff = time.time() - self.time_window
        stale = [ip for ip, hits in list(self._hits.items())
                 if not hits or hits[-1] < cutoff]
        for ip in stale:
            self._hits.pop(ip, None)

    def _make_room(self):
        """At the cap (lock held): drop expired keys, then the least recently
        hit tenth."""
        self._cleanup_locked()
        if len(self._hits) < self.max_keys:
            return
        drop = max(1, self.max_keys // 10)
        oldest = sorted(list(self._hits.items()),
                        key=lambda kv: kv[1][-1] if kv[1] else 0)
        for key, _hits in oldest[:drop]:
            self._hits.pop(key, None)

    def size(self):
        """Number of keys currently held (for tests and diagnostics)."""
        with self._lock:
            return len(self._hits)


def cleanup_trackers(*owners):
    """Prune every HitTracker held by these objects.

    add() and get_count() trim an IP's timestamp list but never drop the key,
    so without this every IP the daemon has ever seen keeps a dict entry for
    the life of the process. The 5-minute tick in wp-guardian.py that was
    meant to do this had an empty body, so none of the eleven trackers across
    the five detectors was ever swept.

    It matters more since v1.7.16: WebDetector.hits_success records every
    2xx/3xx response, so the web trackers now grow with ordinary visitors
    rather than only with attack traffic.
    """
    for owner in owners:
        if owner is None:
            continue
        for value in vars(owner).values():
            if isinstance(value, HitTracker):
                value.cleanup()
