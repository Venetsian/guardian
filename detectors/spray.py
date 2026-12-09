"""Mail password-spray detector (v1.8.0).

The per-IP mail thresholds cannot see a distributed spray: thousands of
addresses each try one or two passwords, so no single address ever reaches
"10 failures in 5 minutes". What every attempt does leave is the name it tried
(Postfix `sasl_username=`, Dovecot `user=<...>`, the Roundcube login form), and
that is enough to ask three questions the per-IP counters cannot:

    spray_unknown_user   this IP keeps trying names that are not mailboxes here
    spray_multi_user     this IP tries many different names
    spray_target         this IP fails against a mailbox that many OTHER IPs
                         are failing against right now (a "sprayed" mailbox)

and a fourth that only alerts:

    spray_success        a login to a sprayed mailbox from an IP and a network
                         the mailbox has never logged in from

THE DETECTOR BLOCKS IPS, NEVER MAILBOXES. Failed logins are written by the
attacker; a rule that locked a mailbox on them would be a free denial of
service against the customer. Nothing in this module touches the mail backend
except to READ the list of mailboxes that exist.

An exempt failure counts for nothing, not even toward a mailbox's sprayed
state: the whitelist (bypassed upstream, and re-checked here), an IP that
authenticated anywhere lately, an IP that has logged in as THIS name within
`known_ip_days`, an IP in a network that has (below), and the "Guardian
disabled this mailbox" echo. Anything that cannot be checked is treated as
exempt, and the rules that need to know whether a name exists are skipped when
the mailbox list is unavailable.

KNOWN NETWORK (v1.8.1, `known_network`, needs GeoIP). The owner is recognised
by network as well as by address: a network is an (ASN, country) pair, and it
is known for a mailbox when the mailbox logged in from it within
`known_ip_days`. A phone on a mobile carrier changes address every few hours
and many customers share one carrier address, so the address alone made every
owner a stranger (81 alerts in a week, none of them a stranger) and would have
blocked a shared address on an owner's single typo. A failure from a known
network counts for nothing, like one from a known IP; the per-IP mail
thresholds still see it. That exemption is looked up only for a name the
mailbox list confirms, so an invented name can never buy a scan of
auth_sessions. The two paths fail in opposite directions on purpose:
when the network cannot be told, a failure is judged on the address alone
(GeoIP has no answer) or not counted (the lookup raised), and a login is
alerted.

`mode = observe` (the default) logs WOULD-BLOCK and counts per rule but never
calls the blocker. State is memory only and bounded; losing it on restart
costs at most one window.

Python 3.6 compatible.
"""

import html
import ipaddress
import logging
import threading
import time
from collections import OrderedDict

from .base import is_guardian_disabled_client

logger = logging.getLogger('wp-guardian.spray')

BLOCK_RULES = ('spray_unknown_user', 'spray_multi_user', 'spray_target')
SUCCESS_RULE = 'spray_success'

SECTION = 'spray_detection'
MAX_NAME_LEN = 254           # longest address; keys are attacker-chosen text
IP_EVENT_CAP = 200           # most failures remembered per IP
USER_EVENT_CAP = 2000        # most failures remembered per name
ENFORCE_COOLDOWN = 300       # seconds before the same IP is acted on again
CACHE_RETRY = 60             # seconds before a failed mailbox read is retried
SUCCESS_ALERT_COOLDOWN = 86400
NETWORK_CACHE = 3600         # seconds one name's login networks are remembered
SUMMARY_NAMES = 10           # sprayed mailboxes named in the daily summary


class SprayDetector:
    """See the module docstring. Fed by MailDetector and RoundcubeDetector."""

    def __init__(self, config, blocker, db, mail_backend=None, whitelist=None,
                 geoip=None):
        self.blocker = blocker
        self.db = db
        self.mail_backend = mail_backend
        self.whitelist = whitelist
        self.geoip = geoip

        def geti(key, default, minimum=1):
            return max(minimum, config.getint(SECTION, key, fallback=default))

        self.enabled = config.getboolean(SECTION, 'enabled', fallback=False)
        mode = config.get(SECTION, 'mode', fallback='observe').strip().lower()
        if mode not in ('observe', 'enforce'):
            logger.warning("[spray_detection] mode '{m}' is not observe|enforce; "
                           "using observe".format(m=mode))
            mode = 'observe'
        self.mode = mode

        self.user_window = geti('user_window', 21600)
        self.user_ip_threshold = geti('user_distinct_ips_threshold', 10)
        self.spray_hold = geti('spray_hold', 21600)
        self.sprayed_ip_threshold = geti('sprayed_ip_threshold', 2)
        self.ip_window = geti('ip_window', 86400)
        self.ip_users_threshold = geti('ip_distinct_users_threshold', 3)
        self.nonexistent_threshold = geti('nonexistent_user_threshold', 2)
        self.require_full_address = config.getboolean(
            SECTION, 'require_full_address', fallback=False)
        self.known_ip_seconds = geti('known_ip_days', 90) * 86400
        self.known_network = config.getboolean(
            SECTION, 'known_network', fallback=True)
        self.cache_seconds = geti('mailbox_cache_seconds', 600)
        self.max_tracked = geti('max_tracked_users', 20000, minimum=100)
        self.trust_duration = config.getint(
            'auth_tracking', 'mail_trust_duration', fallback=24) * 3600

        self._lock = threading.Lock()
        self._users = OrderedDict()     # name -> [(ts, ip)]
        self._ips = OrderedDict()       # ip -> [(ts, name, unknown)]
        self._sprayed = {}              # name -> ts of last qualifying failure
        self._actioned = {}             # ip -> ts it was last acted on
        self._success_alerted = {}      # (name, network or ip) -> ts
        self._networks = OrderedDict()  # name -> [read at, set((asn, country))]
        self._cache = (0.0, None, None)  # (read at, addresses, local parts)
        self._counts = self._fresh_counts()

        if self.enabled:
            if not self.known_network:
                owner = 'IP only'
            elif self._geoip_ready():
                owner = 'IP or network'
            else:
                owner = 'IP only (known_network needs [geoip])'
            logger.info(
                "Spray detection ENABLED mode={m} (target >={t} IPs/{w}s, "
                "{i} IP-failures vs sprayed, {u} unknown, {d} names/{iw}s, "
                "owner by {o})".format(
                    m=self.mode, t=self.user_ip_threshold, w=self.user_window,
                    i=self.sprayed_ip_threshold, u=self.nonexistent_threshold,
                    d=self.ip_users_threshold, iw=self.ip_window, o=owner))

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _fresh_counts():
        counts = {'blocks': {}, 'would': {}, 'success_alerts': 0,
                  'network_logins': 0, 'network_skips': 0}
        for rule in BLOCK_RULES:
            counts['blocks'][rule] = 0
            counts['would'][rule] = 0
        return counts

    @staticmethod
    def normalize(username):
        """Same fold as AbuseCorroborator._normalize (strip, lower case), plus
        a length bound. Duplicated, not imported: corroboration imports
        detectors.base, so importing it here would be a cycle."""
        return (username or '').strip().lower()[:MAX_NAME_LEN]

    @staticmethod
    def _ignore_ip(ip):
        """Loopback is Roundcube's own hop (maillog shows webmail as 127.0.0.1)
        and an unparseable address cannot be attributed to anyone."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        return addr.is_loopback or addr.is_unspecified

    def _exempt(self, ip, name, service):
        """True when this failure must count for nothing."""
        try:
            if self.db.is_ip_authenticated(ip, self.trust_duration):
                return True
            if self.db.ip_has_login_as(ip, name, self.known_ip_seconds):
                return True
            if is_guardian_disabled_client(self.db, ip, name, service,
                                           'wp-guardian.spray'):
                return True
        except Exception as e:
            # Cannot tell: fail toward not counting, so toward no block.
            logger.error("Spray exemption check failed for {ip}: {e}".format(ip=ip, e=e))
            return True
        return False

    # -- known network (v1.8.1) -----------------------------------------
    def _geoip_ready(self):
        return self.geoip is not None and getattr(self.geoip, 'enabled', False)

    def _geo(self, ip):
        """{'net': (asn, country), 'org': name} for an address, or None when
        the network cannot be told (feature off, no GeoIP, no ASN on record).
        Raises what the resolver raises: the two callers fail differently."""
        if not self.known_network or not self._geoip_ready():
            return None
        geo = self.geoip.lookup(ip) or {}
        asn = int(geo.get('asn', 0) or 0)
        if asn <= 0:
            return None
        return {'net': (asn, geo.get('country') or ''),
                'org': geo.get('asn_org') or ''}

    def _login_networks(self, name):
        """A copy of the networks `name` logged in from within known_ip_days.
        One table scan per name per NETWORK_CACHE; on_success keeps the cached
        set current in between."""
        now = time.time()
        with self._lock:
            entry = self._networks.get(name)
            if entry is not None and now - entry[0] < NETWORK_CACHE:
                self._networks.move_to_end(name)
                return set(entry[1])
        found = set(self.db.login_networks(name, self.known_ip_seconds))
        with self._lock:
            self._networks[name] = [now, found]
            self._networks.move_to_end(name)
            self._evict(self._networks)
            return set(found)

    def _network_exempt(self, ip, name):
        """True when this failure comes from a network `name` logs in from, so
        it must count for nothing. No answer from GeoIP is not an exemption
        (the address rules decide, as before v1.8.1); an error is, like every
        other exemption check that cannot run."""
        try:
            geo = self._geo(ip)
            known = geo is not None and geo['net'] in self._login_networks(name)
        except Exception as e:
            logger.error("Spray network check failed for {ip}: {e}".format(ip=ip, e=e))
            return True
        if known:
            with self._lock:
                self._counts['network_skips'] += 1
            logger.debug("Spray: failure from a known network not counted "
                         "ip={ip} user={u!r} asn={a}".format(
                             ip=ip, u=name, a=geo['net'][0]))
        return known

    def _learn_network(self, ip, name):
        """Add the network of a login to the cached set for `name`, so the
        cache never lags behind what record_auth() is about to store."""
        with self._lock:
            if name not in self._networks:
                return
        try:
            geo = self._geo(ip)
        except Exception:
            return
        if geo is None:
            return
        with self._lock:
            entry = self._networks.get(name)
            if entry is not None:
                entry[1].add(geo['net'])

    def _mailboxes(self):
        """(addresses, local parts) of the mailboxes that exist, or (None, None).

        None means "could not find out" and switches the existence-based rules
        off. An empty list is treated the same way: a mail database with no
        mailboxes is far more likely a broken read than the truth.
        """
        now = time.time()
        read_at, boxes, parts = self._cache
        if read_at and now - read_at < self.cache_seconds:
            return boxes, parts
        found = None
        backend = self.mail_backend
        if backend is not None and getattr(backend, 'enabled', False):
            try:
                found = backend.list_mailboxes()
            except Exception as e:
                logger.warning("Mailbox list read failed: {e}".format(e=e))
        if found:
            parts = set(addr.split('@')[0] for addr in found)
            self._cache = (now, found, parts)
            return found, parts
        # Retry soon, not on every failure line.
        self._cache = (now - max(0, self.cache_seconds - CACHE_RETRY), None, None)
        return None, None

    def _mailbox_state(self, name):
        """True = a mailbox, False = not one, None = cannot tell."""
        if self.require_full_address and '@' not in name:
            return False
        boxes, parts = self._mailboxes()
        if boxes is None:
            return None
        if name in boxes:
            return True
        # A name without a domain is a login only where Dovecot has a default
        # realm; there it IS that mailbox, so it must not read as nonexistent.
        if '@' not in name and name in parts:
            return True
        return False

    @staticmethod
    def _trim(entries, cutoff):
        entries[:] = [e for e in entries if e[0] > cutoff]

    def _evict(self, table):
        while len(table) > self.max_tracked:
            table.popitem(last=False)

    # ------------------------------------------------------------------
    # Failures
    # ------------------------------------------------------------------
    def record_failure(self, ip, username, service='smtp'):
        """Feed one failed login. Call AFTER the whitelist bypass.

        Returns True when the IP was blocked (enforce) or would have been
        (observe) by this call.
        """
        if not self.enabled:
            return False
        try:
            return self._record_failure(ip, username, service)
        except Exception as e:
            logger.error("Spray detector error on {ip}: {e}".format(ip=ip, e=e))
            return False

    def _record_failure(self, ip, username, service):
        name = self.normalize(username)
        if not name or not ip or self._ignore_ip(ip):
            return False
        if self.whitelist and self.whitelist.is_whitelisted(ip):
            return False
        if self._exempt(ip, name, service):
            return False

        state = self._mailbox_state(name)
        unknown = state is False
        # Only for a name known to be a mailbox: the answer costs a table scan,
        # and the name is the attacker's text. Without the mailbox list nothing
        # is exempt by network (and nothing is "sprayed" either).
        if state is True and self._network_exempt(ip, name):
            return False
        now = time.time()

        with self._lock:
            # Per mailbox: which distinct IPs failed against it lately.
            users = self._users.get(name)
            if users is None:
                users = []
                self._users[name] = users
                self._evict(self._users)
            else:
                self._users.move_to_end(name)
            self._trim(users, now - self.user_window)
            users.append((now, ip))
            del users[:-USER_EVENT_CAP]
            distinct_ips = len(set(i for _, i in users))
            mine = sum(1 for _, i in users if i == ip)

            # Per IP: which names it failed against lately.
            events = self._ips.get(ip)
            if events is None:
                events = []
                self._ips[ip] = events
                self._evict(self._ips)
            else:
                self._ips.move_to_end(ip)
            self._trim(events, now - self.ip_window)
            events.append((now, name, unknown))
            del events[:-IP_EVENT_CAP]
            distinct_names = len(set(n for _, n, _u in events))
            unknown_count = sum(1 for _, _n, u in events if u)

            # A mailbox is sprayed only when it exists (needs the list).
            if state is True and distinct_ips >= self.user_ip_threshold:
                self._sprayed[name] = now
            sprayed_at = self._sprayed.get(name)
            sprayed = (state is True and sprayed_at is not None
                       and now - sprayed_at <= self.spray_hold)

            rule = reason = None
            if sprayed and mine >= self.sprayed_ip_threshold:
                rule = 'spray_target'
                reason = ("Spray: {m} failed login(s) against a mailbox under "
                          "spray ({n} IPs in {w}s)".format(
                              m=mine, n=distinct_ips, w=self.user_window))
            elif unknown and unknown_count >= self.nonexistent_threshold:
                rule = 'spray_unknown_user'
                reason = ("Spray: {c} failed logins against names that are not "
                          "mailboxes in {w}s".format(c=unknown_count, w=self.ip_window))
            elif distinct_names >= self.ip_users_threshold:
                rule = 'spray_multi_user'
                reason = ("Spray: failed logins against {n} different usernames "
                          "in {w}s".format(n=distinct_names, w=self.ip_window))

            if rule is None:
                return False
            cooldown = self.ip_window if self.mode == 'observe' else ENFORCE_COOLDOWN
            if now - self._actioned.get(ip, 0) < cooldown:
                return False
            self._actioned[ip] = now

        return self._act(ip, rule, reason, service, name)

    def _act(self, ip, rule, reason, service, name):
        if self.mode == 'observe':
            with self._lock:
                self._counts['would'][rule] += 1
            logger.warning("WOULD-BLOCK ip={ip} rule={r} service={s} user={u!r} "
                           "reason={x}".format(ip=ip, r=rule, s=service, u=name, x=reason))
            return True
        try:
            blocked = self.blocker.block(ip, reason, service=service,
                                         username=name[:64], rule=rule)
        except Exception as e:
            logger.error("Spray block of {ip} failed: {e}".format(ip=ip, e=e))
            blocked = False
        with self._lock:
            if blocked:
                self._counts['blocks'][rule] += 1
            else:
                # Skipped or failed (whitelist, trusted relay ASN, outage):
                # let the next failure try again.
                self._actioned.pop(ip, None)
        return bool(blocked)

    # ------------------------------------------------------------------
    # Successes
    # ------------------------------------------------------------------
    def on_success(self, ip, service, username):
        """Feed one successful login. Call BEFORE db.record_auth(), which would
        otherwise make every login look like it came from a known IP."""
        if not self.enabled:
            return
        try:
            self._on_success(ip, service, username)
        except Exception as e:
            logger.error("Spray success check error on {ip}: {e}".format(ip=ip, e=e))

    def _on_success(self, ip, service, username):
        name = self.normalize(username)
        if not name or not ip or self._ignore_ip(ip):
            return
        try:
            self._check_success(ip, service, name)
        finally:
            self._learn_network(ip, name)

    def _check_success(self, ip, service, name):
        now = time.time()
        with self._lock:
            sprayed_at = self._sprayed.get(name)
            if sprayed_at is None or now - sprayed_at > self.spray_hold:
                return
            cutoff = now - self.user_window
            distinct_ips = len(set(i for t, i in self._users.get(name, [])
                                   if t > cutoff))
        if self.whitelist and self.whitelist.is_whitelisted(ip):
            return
        # A returning owner, an office, a roaming phone: not news.
        if self.db.is_ip_authenticated(ip, self.trust_duration):
            return
        if self.db.ip_has_login_as(ip, name, self.known_ip_seconds):
            return
        # A new address in a network the mailbox already logs in from is a
        # phone that moved, not a stranger. If the network cannot be told the
        # login is judged on the address alone, so toward the alert.
        geo = nets = None
        try:
            geo = self._geo(ip)
            if geo is not None:
                nets = self._login_networks(name)
        except Exception as e:
            logger.error("Spray network check failed for {ip}: {e}".format(ip=ip, e=e))
            geo = nets = None
        if geo is not None and geo['net'] in nets:
            with self._lock:
                self._counts['network_logins'] += 1
            logger.info("SPRAY-KNOWN-NETWORK ip={ip} service={s} user={u!r} "
                        "asn={a}".format(ip=ip, s=service, u=name, a=geo['net'][0]))
            return
        with self._lock:
            key = (name, geo['net'] if geo is not None else ip)
            if now - self._success_alerted.get(key, 0) < SUCCESS_ALERT_COOLDOWN:
                return
            self._success_alerted[key] = now
            self._counts['success_alerts'] += 1
        logger.warning("SPRAY-SUCCESS ip={ip} service={s} user={u!r}".format(
            ip=ip, s=service, u=name))
        if geo is None:
            origin = "IP: <code>{ip}</code> ({s}) has never logged in as it before.".format(
                ip=html.escape(ip), s=html.escape(service))
        else:
            asn, country = geo['net']
            days = max(1, self.known_ip_seconds // 86400)
            origin = (
                "IP: <code>{ip}</code> ({s}), {org} (AS{asn}{c}).\n"
                "The mailbox has not logged in from that network in the last "
                "{d} days"
            ).format(ip=html.escape(ip), s=html.escape(service),
                     org=html.escape(geo['org'] or 'unknown network'), asn=asn,
                     c=(', ' + html.escape(country)) if country else '', d=days)
            if not country:
                origin += "."
            elif country in set(c for _a, c in nets):
                origin += "; it does log in from {c}.".format(c=html.escape(country))
            else:
                origin += ", and never from {c}.".format(c=html.escape(country))
        msg = (
            "\U0001F6A8 <b>WP-Guardian - login to a SPRAYED mailbox</b>\n"
            "Mailbox: <code>{u}</code>\n"
            "{o}\n"
            "The mailbox is under a password spray ({n} IPs failed against it "
            "within {h}h). Check that this is the owner; if not, reset the "
            "password. Guardian did NOT lock the mailbox."
        ).format(u=html.escape(name), o=origin,
                 n=distinct_ips, h=max(1, self.user_window // 3600))
        try:
            self.blocker.telegram.send(msg, priority='HIGH')
        except Exception as e:
            logger.error("spray_success alert failed: {e}".format(e=e))

    # ------------------------------------------------------------------
    # Housekeeping and reporting
    # ------------------------------------------------------------------
    def cleanup(self):
        """Age out windows and drop empty entries (5-minute tick)."""
        if not self.enabled:
            return
        now = time.time()
        with self._lock:
            for table, window in ((self._users, self.user_window),
                                  (self._ips, self.ip_window)):
                for key in list(table):
                    self._trim(table[key], now - window)
                    if not table[key]:
                        del table[key]
            for name in [n for n, ts in self._sprayed.items()
                         if now - ts > self.spray_hold]:
                del self._sprayed[name]
            horizon = max(self.ip_window, ENFORCE_COOLDOWN)
            for ip in [i for i, ts in self._actioned.items() if now - ts > horizon]:
                del self._actioned[ip]
            for key in [k for k, ts in self._success_alerted.items()
                        if now - ts > SUCCESS_ALERT_COOLDOWN]:
                del self._success_alerted[key]
            for name in [n for n, entry in self._networks.items()
                         if now - entry[0] > NETWORK_CACHE]:
                del self._networks[name]

    def summary(self, reset=True):
        """Counts for the daily summary; None when the detector is off."""
        if not self.enabled:
            return None
        now = time.time()
        with self._lock:
            sprayed = sorted(n for n, ts in self._sprayed.items()
                             if now - ts <= self.spray_hold)
            out = {
                'mode': self.mode,
                'sprayed': sprayed,
                'blocks': dict(self._counts['blocks']),
                'would_block': dict(self._counts['would']),
                'success_alerts': self._counts['success_alerts'],
                'network_logins': self._counts['network_logins'],
                'network_skips': self._counts['network_skips'],
            }
            if reset:
                self._counts = self._fresh_counts()
        return out

    def format_summary(self, data):
        """Plain-text lines for the daily Telegram summary (HTML-escaped)."""
        if not data:
            return ''
        names = data['sprayed']
        shown = ', '.join('<code>{n}</code>'.format(n=html.escape(n))
                          for n in names[:SUMMARY_NAMES])
        if len(names) > SUMMARY_NAMES:
            shown += ' +{n} more'.format(n=len(names) - SUMMARY_NAMES)
        key = 'would_block' if data['mode'] == 'observe' else 'blocks'
        label = 'would-block' if data['mode'] == 'observe' else 'blocked'
        per_rule = ', '.join('{r}={n}'.format(r=r[len('spray_'):], n=data[key].get(r, 0))
                             for r in BLOCK_RULES)
        return (
            "Spray ({m}): {c} sprayed mailbox(es){s}\n"
            "Spray {l} (distinct IPs): {p}\n"
            "Spray success alerts: {a}\n"
            "Spray known network: {k} login(s) not alerted, "
            "{f} failure(s) not counted"
        ).format(m=data['mode'], c=len(names), s=(': ' + shown) if names else '',
                 l=label, p=per_rule, a=data['success_alerts'],
                 k=data.get('network_logins', 0), f=data.get('network_skips', 0))
