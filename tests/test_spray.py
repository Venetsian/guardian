"""v1.8.0: mail password-spray defence, lock-column mailbox mode, tracker sweep.

A distributed spray never trips a per-IP counter: thousands of addresses each
try one or two passwords. What every attempt does leave is the name it tried,
so SprayDetector counts failures per name and per IP. These tests pin the
parts that must not drift:

  * an exempt failure counts for nothing, not even toward "sprayed";
  * anything that cannot be checked fails toward NO block;
  * observe mode never reaches the blocker;
  * the detector never touches a mailbox;
  * the mail backend's lock mode sets and clears only its own marker.

RFC 5737 addresses and RFC 2606 names only: the repo is public.
"""

import configparser
import importlib.util
import logging
import os
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import crypt  # noqa: F401
except ImportError:
    # Removed in Python 3.13. The hosts run 3.9, where the real module exists;
    # these tests never reach the password_reset strategy that uses it.
    sys.modules['crypt'] = types.ModuleType('crypt')

from fakes_enforcement import (  # noqa: E402
    DBFixture, FakeFirewall, FakeTelegram, make_config,
)
from detectors.base import HitTracker  # noqa: E402
from detectors.mail import MailDetector  # noqa: E402
from detectors.roundcube import RoundcubeDetector  # noqa: E402
from detectors.spray import NETWORK_CACHE, SprayDetector  # noqa: E402
from modules.compromise import CompromiseAction  # noqa: E402
from modules.corroboration import AbuseCorroborator, MAX_TRACKED_USERNAMES  # noqa: E402
from modules.mail_backend import MailBackend  # noqa: E402
from modules.verbosity import (  # noqa: E402
    ALWAYS_IMMEDIATE_RULES, DEFAULTS, VerbosityRouter,
)

ALICE = 'alice@example.com'
BOB = 'bob@example.net'
CAROL = 'carol@example.org'
BOXES = {ALICE, BOB, CAROL}

SMTPD = 'Nov 18 10:00:00 mail postfix/smtpd[2211]: '
DOVECOT = 'Nov 18 10:00:00 mail dovecot: '
RC = '[18-Nov-2026 10:00:00 +0000]: <abcd1234> '
SMTP_FAIL = (SMTPD + 'warning: unknown[{ip}]: SASL LOGIN authentication failed: '
             'UGFzc3dvcmQ6, sasl_username={user}')
IMAP_FAIL = (DOVECOT + 'imap-login: Disconnected (auth failed, 1 attempts in 2 secs): '
             'user=<{user}>, method=PLAIN, rip={ip}, lip=192.0.2.1, TLS, session=<q1w2>')
IMAP_OK = (DOVECOT + 'imap-login: Login: user=<{user}>, method=PLAIN, rip={ip}, '
           'lip=192.0.2.1, mpid=4321, TLS, session=<abc>')
RC_FAIL = (RC + 'IMAP Error: Login failed for {user} against localhost from {ip}. '
           'AUTHENTICATIONFAILED Authentication failed. in /var/www/roundcube/'
           'program/lib/Roundcube/rcube_imap.php on line 211 (POST /?_task=login)')


def ipn(i):
    """The i-th distinct documentation address (762 of them)."""
    blocks = ('198.51.100', '203.0.113', '192.0.2')
    return '{b}.{n}'.format(b=blocks[(i // 254) % 3], n=i % 254 + 1)


class FakeMailboxes(object):
    """The mail backend as the spray detector sees it: one read method."""

    def __init__(self, boxes=BOXES, raises=False):
        self.enabled = True
        self.boxes = boxes
        self.raises = raises
        self.calls = 0

    def list_mailboxes(self):
        self.calls += 1
        if self.raises:
            raise RuntimeError('mail database down')
        return None if self.boxes is None else set(self.boxes)


class FakeGeoIP(object):
    """GeoIP as the spray detector sees it: `enabled` and `lookup(ip)`.
    `geos` maps ip -> geo dict; any other address gets `default` (no ASN)."""

    def __init__(self, geos=None, default=None, raises=False):
        self.enabled = True
        self.geos = geos or {}
        self.default = default or {'asn': 0, 'country': '', 'asn_org': ''}
        self.raises = raises
        self.calls = 0

    def lookup(self, ip):
        self.calls += 1
        if self.raises:
            raise RuntimeError('geoip database unreadable')
        return dict(self.geos.get(ip, self.default))


def geo(asn, country, org='Example Mobile'):
    return {'asn': asn, 'country': country, 'asn_org': org}


class SprayCase(unittest.TestCase):
    def setUp(self):
        self.fx = DBFixture()
        self.addCleanup(self.fx.close)
        self.fw = FakeFirewall()
        self.tg = FakeTelegram()
        self.blocker = self.fx.blocker(firewall=self.fw, telegram=self.tg)
        self.calls = []
        real = self.blocker.block

        def spy(ip, reason, **kw):
            self.calls.append((ip, kw.get('rule'), reason))
            return real(ip, reason, **kw)
        self.blocker.block = spy

    def build(self, backend='default', mode='enforce', geoip=None, **opts):
        sec = {'enabled': 'true', 'mode': mode}
        sec.update(opts)
        cfg = make_config(spray_detection=sec)
        if backend == 'default':
            backend = FakeMailboxes()
        self.backend = backend
        return SprayDetector(cfg, self.blocker, self.fx.db, backend,
                             whitelist=self.fx.whitelist, geoip=geoip)

    def rules(self):
        return [r for _ip, r, _why in self.calls]

    def blocked(self):
        return [ip for ip, _t in self.fw.blocked]

    def spray(self, det, name=ALICE, count=10, start=100, service='smtp'):
        """`count` distinct IPs each fail once against `name`."""
        for i in range(count):
            det.record_failure(ipn(start + i), name, service)

    def login(self, ip, user, days_ago=0):
        self.fx.db.record_auth(ip, 'imap', user,
                               timestamp=int(time.time()) - int(days_ago * 86400))

    def login_geo(self, ip, user, geo_dict, days_ago=0):
        self.fx.db.record_auth(ip, 'imap', user, geo=geo_dict,
                               timestamp=int(time.time()) - int(days_ago * 86400))


# ----------------------------------------------------------------------
# Rule: spray_target
# ----------------------------------------------------------------------
class TestSprayTarget(SprayCase):
    def test_mailbox_becomes_sprayed_then_the_next_ip_is_blocked(self):
        det = self.build(sprayed_ip_threshold=1)
        self.spray(det, count=9)
        self.assertEqual(self.calls, [])
        self.assertEqual(det.summary(reset=False)['sprayed'], [])
        det.record_failure(ipn(109), ALICE)       # the 10th IP makes it sprayed
        self.assertEqual(det.summary(reset=False)['sprayed'], [ALICE])
        det.record_failure(ipn(200), ALICE)       # an unknown 11th IP
        self.assertEqual(self.rules(), ['spray_target', 'spray_target'])
        self.assertEqual(self.blocked(), [ipn(109), ipn(200)])
        self.assertIn('under spray', self.calls[-1][2])

    def test_default_threshold_two_needs_a_second_failure(self):
        det = self.build()                         # sprayed_ip_threshold defaults to 2
        self.spray(det, count=10)
        det.record_failure(ipn(200), ALICE)
        self.assertEqual(self.calls, [])
        det.record_failure(ipn(200), ALICE)
        self.assertEqual(self.rules(), ['spray_target'])
        self.assertEqual(self.blocked(), [ipn(200)])

    def test_a_mailbox_that_does_not_exist_is_never_sprayed(self):
        det = self.build(sprayed_ip_threshold=1)
        self.spray(det, name='nobody@example.com', count=12)
        self.assertNotIn('spray_target', self.rules())
        self.assertEqual(det.summary(reset=False)['sprayed'], [])

    def test_sprayed_state_lapses_after_the_hold(self):
        det = self.build(sprayed_ip_threshold=1, spray_hold=3600)
        self.spray(det, count=10)
        self.assertEqual(det.summary(reset=False)['sprayed'], [ALICE])
        # Hold and window both lapse: ten IPs inside the window would re-mark it.
        det._sprayed[ALICE] -= 7200
        det._users[ALICE][:] = [(ts - 30000, ip) for ts, ip in det._users[ALICE]]
        self.assertEqual(det.summary(reset=False)['sprayed'], [])
        det.record_failure(ipn(250), ALICE)
        self.assertNotIn(ipn(250), self.blocked())

    def test_name_is_folded_to_lower_case(self):
        det = self.build(sprayed_ip_threshold=1)
        for i in range(10):
            det.record_failure(ipn(100 + i), '  Alice@Example.COM ')
        self.assertEqual(det.summary(reset=False)['sprayed'], [ALICE])

    def test_never_touches_a_mailbox(self):
        class Trap(FakeMailboxes):
            touched = []

            def disable_mailbox(self, email):
                self.touched.append(('disable', email))
                raise AssertionError('spray detector disabled a mailbox')

            def enable_mailbox(self, email):
                self.touched.append(('enable', email))
                raise AssertionError('spray detector enabled a mailbox')

            def lock_mailbox(self, email):
                self.touched.append(('lock', email))
                raise AssertionError('spray detector locked a mailbox')

        trap = Trap()
        det = self.build(backend=trap, sprayed_ip_threshold=1)
        self.spray(det, count=15)                                      # target
        for _ in range(3):
            det.record_failure(ipn(300), 'nobody@example.com')         # unknown
        for name in (BOB, CAROL, 'x@example.com'):
            det.record_failure(ipn(301), name)                         # multi
        det.on_success(ipn(500), 'imap', ALICE)                        # success alert
        self.assertEqual(set(self.rules()),
                         {'spray_target', 'spray_unknown_user', 'spray_multi_user'})
        self.assertEqual(Trap.touched, [])
        self.assertEqual(trap.calls, 1)                    # one list read, nothing else
        self.assertFalse(self.fx.db.is_mailbox_disabled_by_guardian(ALICE))
        self.assertEqual(self.fx.db.conn.execute(
            "SELECT COUNT(*) FROM mailbox_actions").fetchone()[0], 0)

    def test_one_name_hammered_keeps_a_bounded_event_list(self):
        det = self.build(mode='observe')
        for i in range(2500):
            det.record_failure(ipn(i % 700), ALICE)
        self.assertLessEqual(len(det._users[ALICE]), 2000)

    def test_success_alert_counts_only_ips_inside_the_window(self):
        det = self.build()
        self.spray(det, count=10)
        old = time.time() - 40000
        det._users[ALICE][:] = ([(old, ipn(600 + i)) for i in range(20)]
                                + det._users[ALICE])
        det.on_success(ipn(500), 'imap', ALICE)
        text = [m for m, _p in self.tg.sent if 'SPRAYED' in m][0]
        self.assertIn('10 IPs failed', text)


# ----------------------------------------------------------------------
# Exemptions: an exempt failure counts for nothing
# ----------------------------------------------------------------------
class TestExemptions(SprayCase):
    def test_trusted_ip_is_not_blocked_and_does_not_make_a_mailbox_sprayed(self):
        det = self.build(sprayed_ip_threshold=1)
        trusted = [ipn(10 + i) for i in range(5)]
        for ip in trusted:
            self.login(ip, 'someone@example.net')         # any auth, any service
        self.spray(det, count=9)
        for ip in trusted:
            det.record_failure(ip, ALICE)
        self.assertEqual(det.summary(reset=False)['sprayed'], [])   # 9 counted, not 14
        self.assertEqual(self.calls, [])
        det.record_failure(ipn(150), ALICE)               # the 10th counted IP
        self.assertEqual(det.summary(reset=False)['sprayed'], [ALICE])
        det.record_failure(trusted[0], ALICE)             # trusted now, still exempt
        self.assertNotIn(trusted[0], self.blocked())

    def test_owner_ip_is_exempt_for_its_own_mailbox_only(self):
        det = self.build(sprayed_ip_threshold=1)
        owner = ipn(20)
        self.login(owner, ALICE.upper(), days_ago=10)     # past the 24h trust window
        self.spray(det, count=10)
        det.record_failure(owner, ALICE)
        self.assertNotIn(owner, self.blocked())
        det.record_failure(owner, BOB)                    # not its mailbox: counted
        self.assertEqual(sum(1 for _ in det._users[BOB]), 1)

    def test_owner_ip_older_than_known_ip_days_is_not_exempt(self):
        det = self.build(sprayed_ip_threshold=1, known_ip_days=30)
        owner = ipn(20)
        self.login(owner, ALICE, days_ago=60)
        self.spray(det, count=10)
        det.record_failure(owner, ALICE)
        self.assertIn(owner, self.blocked())

    def test_whitelisted_ip_never_counts(self):
        det = self.build(sprayed_ip_threshold=1)
        self.fx.whitelist.add(ipn(30))
        for name in (ALICE, BOB, CAROL, 'x@example.com'):
            det.record_failure(ipn(30), name)
        self.assertEqual(self.calls, [])
        self.assertEqual(len(det._users), 0)
        self.assertEqual(len(det._ips), 0)

    def test_guardian_disabled_mailbox_echo_is_exempt(self):
        # known_ip_days = 1 so the owner test is false; only the disabled
        # mailbox rule (30 day look-back) can save this IP.
        det = self.build(sprayed_ip_threshold=1, known_ip_days=1)
        owner = ipn(40)
        self.login(owner, ALICE, days_ago=10)
        self.fx.db.insert_mailbox_action(ALICE, 'disable', 'test', reason='x')
        self.spray(det, count=10)
        det.record_failure(owner, ALICE)
        self.assertNotIn(owner, self.blocked())
        self.assertNotIn(owner, [ip for _t, ip in det._users[ALICE]])

    def test_an_exemption_check_that_errors_counts_nothing(self):
        det = self.build(sprayed_ip_threshold=1)
        self.fx.db.is_ip_authenticated = mock.Mock(side_effect=RuntimeError('db locked'))
        self.spray(det, count=12)
        self.assertEqual(self.calls, [])
        self.assertEqual(len(det._users), 0)

    def test_loopback_is_ignored(self):
        det = self.build()
        for name in (ALICE, BOB, CAROL, 'a@example.com', 'b@example.com'):
            det.record_failure('127.0.0.1', name, 'imap')
        self.assertEqual(self.calls, [])
        self.assertEqual(len(det._ips), 0)

    def test_failure_without_a_name_is_not_attributed(self):
        det = self.build()
        for _ in range(5):
            det.record_failure(ipn(1), '')
            det.record_failure(ipn(1), '   ')
        self.assertEqual(self.calls, [])


# ----------------------------------------------------------------------
# Rule: spray_unknown_user
# ----------------------------------------------------------------------
class TestUnknownUser(SprayCase):
    def test_two_failures_against_names_that_are_not_mailboxes(self):
        det = self.build()
        det.record_failure(ipn(1), 'nobody@example.com')
        self.assertEqual(self.calls, [])
        det.record_failure(ipn(1), 'nobody@example.com')
        self.assertEqual(self.rules(), ['spray_unknown_user'])
        self.assertEqual(self.blocked(), [ipn(1)])

    def test_a_real_mailbox_is_not_unknown(self):
        det = self.build()
        for _ in range(8):
            det.record_failure(ipn(1), ALICE)
        self.assertEqual(self.calls, [])

    def test_name_without_at_sign_is_unknown_when_no_mailbox_has_that_local_part(self):
        det = self.build()
        det.record_failure(ipn(1), 'admin')
        det.record_failure(ipn(1), 'admin')
        self.assertEqual(self.rules(), ['spray_unknown_user'])

    def test_name_without_at_sign_matching_a_local_part_is_a_mailbox(self):
        # A default realm makes `alice` a valid login; it must not read as nonexistent.
        det = self.build()
        for _ in range(6):
            det.record_failure(ipn(1), 'alice')
        self.assertEqual(self.calls, [])

    def test_require_full_address_makes_a_bare_name_unknown(self):
        det = self.build(require_full_address='true')
        det.record_failure(ipn(1), 'alice')
        det.record_failure(ipn(1), 'alice')
        self.assertEqual(self.rules(), ['spray_unknown_user'])

    def test_require_full_address_does_not_need_the_mailbox_list(self):
        det = self.build(backend=None, require_full_address='true')
        det.record_failure(ipn(1), 'root')
        det.record_failure(ipn(1), 'root')
        self.assertEqual(self.rules(), ['spray_unknown_user'])

    def test_threshold_is_configurable(self):
        det = self.build(nonexistent_user_threshold=4)
        for _ in range(3):
            det.record_failure(ipn(1), 'nobody@example.com')
        self.assertEqual(self.calls, [])
        det.record_failure(ipn(1), 'nobody@example.com')
        self.assertEqual(self.rules(), ['spray_unknown_user'])


# ----------------------------------------------------------------------
# Rule: spray_multi_user
# ----------------------------------------------------------------------
class TestMultiUser(SprayCase):
    def test_three_different_names_from_one_ip(self):
        det = self.build()
        det.record_failure(ipn(1), ALICE)
        det.record_failure(ipn(1), BOB)
        self.assertEqual(self.calls, [])
        det.record_failure(ipn(1), CAROL)
        self.assertEqual(self.rules(), ['spray_multi_user'])

    def test_same_name_again_is_one_name(self):
        det = self.build()
        for _ in range(9):
            det.record_failure(ipn(1), ALICE)
            det.record_failure(ipn(1), BOB)
        self.assertEqual(self.calls, [])

    def test_works_without_the_mailbox_list(self):
        det = self.build(backend=None)
        for name in (ALICE, BOB, CAROL):
            det.record_failure(ipn(1), name)
        self.assertEqual(self.rules(), ['spray_multi_user'])

    def test_failures_older_than_the_window_do_not_count(self):
        det = self.build(ip_window=3600)
        det.record_failure(ipn(1), ALICE)
        det.record_failure(ipn(1), BOB)
        det._ips[ipn(1)] = [(ts - 7200, n, u) for ts, n, u in det._ips[ipn(1)]]
        det.record_failure(ipn(1), CAROL)
        self.assertEqual(self.calls, [])


# ----------------------------------------------------------------------
# Observe mode, enforce mode, disabled
# ----------------------------------------------------------------------
class TestModes(SprayCase):
    def test_observe_never_calls_the_blocker_but_counts_per_rule(self):
        det = self.build(mode='observe', sprayed_ip_threshold=1)
        with self.assertLogs('wp-guardian.spray', level='WARNING') as logs:
            self.spray(det, count=11)                                  # target
            for _ in range(2):
                det.record_failure(ipn(300), 'nobody@example.com')     # unknown
            for name in (BOB, CAROL, 'x@example.com'):
                det.record_failure(ipn(301), name)                     # multi
        self.assertEqual(self.calls, [])
        self.assertEqual(self.fw.blocked, [])
        summary = det.summary()
        self.assertEqual(summary['mode'], 'observe')
        self.assertEqual(summary['blocks'], {'spray_unknown_user': 0,
                                             'spray_multi_user': 0,
                                             'spray_target': 0})
        self.assertEqual(summary['would_block']['spray_unknown_user'], 1)
        self.assertEqual(summary['would_block']['spray_multi_user'], 1)
        self.assertEqual(summary['would_block']['spray_target'], 2)
        self.assertTrue(any('WOULD-BLOCK ip=' + ipn(300) + ' rule=spray_unknown_user'
                            in line for line in logs.output))

    def test_observe_counts_an_ip_once(self):
        det = self.build(mode='observe')
        for _ in range(20):
            det.record_failure(ipn(1), 'nobody@example.com')
        self.assertEqual(det.summary()['would_block']['spray_unknown_user'], 1)

    def test_observe_is_the_default_mode(self):
        cfg = make_config(spray_detection={'enabled': 'true'})
        det = SprayDetector(cfg, self.blocker, self.fx.db, FakeMailboxes())
        self.assertEqual(det.mode, 'observe')

    def test_bad_mode_falls_back_to_observe(self):
        det = self.build(mode='destroy')
        self.assertEqual(det.mode, 'observe')

    def test_enforce_counts_blocks_and_summary_resets(self):
        det = self.build()
        det.record_failure(ipn(1), 'nobody@example.com')
        det.record_failure(ipn(1), 'nobody@example.com')
        self.assertEqual(det.summary()['blocks']['spray_unknown_user'], 1)
        self.assertEqual(det.summary()['blocks']['spray_unknown_user'], 0)

    def test_enforce_retries_when_the_blocker_refuses(self):
        det = self.build()
        self.blocker.block = lambda *a, **k: False      # whitelist / relay ASN / outage
        det.record_failure(ipn(1), 'nobody@example.com')
        det.record_failure(ipn(1), 'nobody@example.com')
        self.assertEqual(det.summary()['blocks']['spray_unknown_user'], 0)
        self.assertNotIn(ipn(1), det._actioned)

    def test_disabled_changes_nothing(self):
        cfg = make_config(spray_detection={'enabled': 'false'})
        db = mock.Mock()
        det = SprayDetector(cfg, self.blocker, db, FakeMailboxes())
        for _ in range(10):
            det.record_failure(ipn(1), 'nobody@example.com')
        det.on_success(ipn(1), 'imap', ALICE)
        det.cleanup()
        self.assertEqual(self.calls, [])
        self.assertEqual(db.mock_calls, [])
        self.assertIsNone(det.summary())

    def test_absent_section_means_disabled(self):
        det = SprayDetector(make_config(), self.blocker, self.fx.db, None)
        self.assertFalse(det.enabled)


# ----------------------------------------------------------------------
# The mailbox list: unavailable means NO block
# ----------------------------------------------------------------------
class TestMailboxList(SprayCase):
    def assert_existence_rules_are_skipped(self, det):
        self.spray(det, count=12)                             # would be sprayed
        for _ in range(5):
            det.record_failure(ipn(400), 'nobody@example.com')  # would be unknown
        self.assertEqual(self.calls, [])
        self.assertEqual(det.summary(reset=False)['sprayed'], [])

    def test_no_backend(self):
        self.assert_existence_rules_are_skipped(
            self.build(backend=None, sprayed_ip_threshold=1))

    def test_read_returns_none(self):
        self.assert_existence_rules_are_skipped(
            self.build(backend=FakeMailboxes(boxes=None), sprayed_ip_threshold=1))

    def test_read_raises(self):
        self.assert_existence_rules_are_skipped(
            self.build(backend=FakeMailboxes(raises=True), sprayed_ip_threshold=1))

    def test_an_empty_list_is_a_broken_read_not_an_empty_server(self):
        self.assert_existence_rules_are_skipped(
            self.build(backend=FakeMailboxes(boxes=set()), sprayed_ip_threshold=1))

    def test_failed_read_is_not_retried_on_every_line(self):
        det = self.build(backend=FakeMailboxes(raises=True))
        for i in range(30):
            det.record_failure(ipn(i), ALICE)
        self.assertEqual(self.backend.calls, 1)

    def test_list_is_cached_and_refreshed_after_the_cache_time(self):
        det = self.build(mailbox_cache_seconds=600)
        for i in range(30):
            det.record_failure(ipn(i), ALICE)
        self.assertEqual(self.backend.calls, 1)
        det._cache = (time.time() - 601, det._cache[1], det._cache[2])
        det.record_failure(ipn(99), ALICE)
        self.assertEqual(self.backend.calls, 2)

    def test_recovery_after_a_failed_read(self):
        det = self.build(backend=FakeMailboxes(raises=True), sprayed_ip_threshold=1)
        det.record_failure(ipn(1), ALICE)
        self.backend.raises = False
        det._cache = (time.time() - 3600, None, None)
        self.spray(det, count=10)
        self.assertEqual(det.summary(reset=False)['sprayed'], [ALICE])


# ----------------------------------------------------------------------
# spray_success: alert only
# ----------------------------------------------------------------------
class TestSpraySuccess(SprayCase):
    def alerts(self):
        return [(m, p) for m, p in self.tg.sent if 'SPRAYED' in m]

    def test_new_ip_logging_in_to_a_sprayed_mailbox_alerts(self):
        det = self.build()
        self.spray(det, count=10)
        det.on_success(ipn(500), 'imap', ALICE)
        alerts = self.alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn(ALICE, alerts[0][0])
        self.assertIn(ipn(500), alerts[0][0])
        self.assertEqual(alerts[0][1], 'HIGH')
        self.assertEqual(self.calls, [])                    # alert only, no block
        self.assertEqual(det.summary()['success_alerts'], 1)

    def test_alert_is_sent_in_observe_mode_too(self):
        det = self.build(mode='observe')
        self.spray(det, count=10)
        det.on_success(ipn(500), 'imap', ALICE)
        self.assertEqual(len(self.alerts()), 1)

    def test_same_ip_and_mailbox_alert_once(self):
        det = self.build()
        self.spray(det, count=10)
        det.on_success(ipn(500), 'imap', ALICE)
        det.on_success(ipn(500), 'imap', ALICE)
        det.on_success(ipn(500), 'smtp', ALICE)
        self.assertEqual(len(self.alerts()), 1)

    def test_mailbox_that_is_not_sprayed_is_silent(self):
        det = self.build()
        self.spray(det, count=5)
        det.on_success(ipn(500), 'imap', ALICE)
        det.on_success(ipn(501), 'imap', BOB)
        self.assertEqual(self.alerts(), [])

    def test_owner_ip_trusted_ip_and_whitelist_are_silent(self):
        det = self.build()
        self.spray(det, count=10)
        self.login(ipn(510), ALICE, days_ago=5)             # owner, not in trust window
        self.login(ipn(511), BOB)                           # trusted: any auth today
        self.fx.whitelist.add(ipn(512))
        for ip in (ipn(510), ipn(511), ipn(512)):
            det.on_success(ip, 'imap', ALICE)
        self.assertEqual(self.alerts(), [])

    def test_alert_text_is_html_escaped(self):
        det = self.build()
        evil = '<b>x</b>'
        det._sprayed[evil] = time.time()
        det.on_success(ipn(500), 'imap', evil)
        self.assertNotIn('<b>x</b>', self.alerts()[0][0])

    def test_never_alerts_for_loopback(self):
        det = self.build()
        self.spray(det, count=10)
        det.on_success('127.0.0.1', 'imap', ALICE)
        self.assertEqual(self.alerts(), [])

    def test_rule_cannot_be_muted(self):
        self.assertIn('spray_success', ALWAYS_IMMEDIATE_RULES)
        self.assertEqual(DEFAULTS['spray_success'], 'immediate')
        router = VerbosityRouter(make_config(), self.fx.tmp)
        ok, _msg = router.set_override('spray_success', 'silent')
        self.assertFalse(ok)
        self.assertEqual(router.route('spray_success'), 'immediate')

    def test_block_rules_default_to_the_digest(self):
        for rule in ('spray_unknown_user', 'spray_multi_user', 'spray_target'):
            self.assertEqual(DEFAULTS[rule], 'digest')
            self.assertNotIn(rule, ALWAYS_IMMEDIATE_RULES)


# ----------------------------------------------------------------------
# Known network (v1.8.1): an (ASN, country) pair the mailbox logs in from
# ----------------------------------------------------------------------
HOME = geo(64500, 'US')
OTHER = geo(64510, 'DE', 'Example Transit')


class TestKnownNetwork(SprayCase):
    def owner(self, geoip_default=HOME, name=ALICE, net=HOME, **opts):
        """A detector whose mailbox `name` logged in from `net` 5 days ago,
        where every unmapped address resolves to `geoip_default`."""
        self.geoip = FakeGeoIP(default=geoip_default)
        opts.setdefault('sprayed_ip_threshold', 1)
        det = self.build(geoip=self.geoip, **opts)
        self.login_geo(ipn(700), name, net, days_ago=5)
        return det

    def alerts(self):
        return [m for m, _p in self.tg.sent if 'SPRAYED' in m]

    def sprayed_by_other_network(self, **opts):
        """A detector whose ALICE is sprayed by addresses in OTHER and has
        only ever logged in from HOME."""
        det = self.owner(geoip_default=OTHER, **opts)
        self.spray(det, count=10)
        self.assertEqual(det.summary(reset=False)['sprayed'], [ALICE])
        return det

    # -- failure path -----------------------------------------------------
    def test_failures_from_a_known_network_count_for_nothing(self):
        det = self.owner()
        self.spray(det, count=12)
        self.assertEqual(self.blocked(), [])
        self.assertEqual(self.calls, [])
        self.assertEqual(det.summary(reset=False)['sprayed'], [])
        self.assertEqual(det.summary(reset=False)['network_skips'], 12)

    def test_same_asn_in_another_country_is_not_the_known_network(self):
        det = self.owner(geoip_default=geo(64500, 'DE'))
        self.spray(det, count=12)
        self.assertEqual(det.summary(reset=False)['sprayed'], [ALICE])
        self.assertIn('spray_target', self.rules())
        self.assertGreaterEqual(len(self.blocked()), 1)
        self.assertEqual(det.summary(reset=False)['network_skips'], 0)

    def test_address_without_an_asn_is_judged_on_the_address_alone(self):
        det = self.owner(geoip_default=geo(0, 'US'))
        self.spray(det, count=12)
        self.assertEqual(det.summary(reset=False)['sprayed'], [ALICE])
        self.assertIn('spray_target', self.rules())
        self.assertGreaterEqual(len(self.blocked()), 1)

    def test_known_network_off_counts_failures_as_before(self):
        det = self.owner(known_network='false')
        self.spray(det, count=12)
        self.assertEqual(det.summary(reset=False)['sprayed'], [ALICE])
        self.assertIn('spray_target', self.rules())
        self.assertEqual(det.summary(reset=False)['network_skips'], 0)

    def test_without_a_geoip_object_failures_count_as_before(self):
        det = self.build(sprayed_ip_threshold=1)
        self.login_geo(ipn(700), ALICE, HOME, days_ago=5)
        self.spray(det, count=12)
        self.assertEqual(det.summary(reset=False)['sprayed'], [ALICE])
        self.assertIn('spray_target', self.rules())

    def test_disabled_geoip_counts_failures_as_before(self):
        det = self.owner()
        self.geoip.enabled = False
        self.spray(det, count=12)
        self.assertEqual(det.summary(reset=False)['sprayed'], [ALICE])
        self.assertEqual(self.geoip.calls, 0)

    def test_geoip_error_on_a_failure_counts_it_for_nothing(self):
        # Failure path: an error is "cannot tell", so toward NOT counting.
        # The success path fails the opposite way (see below).
        det = self.owner()
        self.geoip.raises = True
        with self.assertLogs('wp-guardian.spray', level='ERROR') as logs:
            self.spray(det, count=12)
        self.assert_exempted_not_aborted(det, logs)

    def test_database_error_on_a_failure_counts_it_for_nothing(self):
        det = self.owner()
        with mock.patch.object(det.db, 'login_networks',
                               side_effect=RuntimeError('db locked')):
            with self.assertLogs('wp-guardian.spray', level='ERROR') as logs:
                self.spray(det, count=12)
        self.assert_exempted_not_aborted(det, logs)

    def assert_exempted_not_aborted(self, det, logs):
        """The check itself decided "exempt"; the outer catch-all in
        record_failure(), which would also block nothing, never ran."""
        text = '\n'.join(logs.output)
        self.assertIn('Spray network check failed', text)
        self.assertNotIn('Spray detector error', text)
        self.assertEqual(self.blocked(), [])
        self.assertEqual(det.summary(reset=False)['sprayed'], [])
        self.assertEqual(len(det._users), 0)
        self.assertEqual(len(det._ips), 0)

    def test_exempt_failure_leaves_no_trace_in_the_trackers(self):
        det = self.owner()
        self.spray(det, count=3)
        self.assertEqual(len(det._users), 0)
        self.assertEqual(len(det._ips), 0)

    def test_without_the_mailbox_list_no_name_buys_a_scan(self):
        # State "cannot tell": the name is the attacker's text, so it must not
        # cost a table scan, and nothing is exempt by network.
        self.geoip = FakeGeoIP(default=HOME)
        det = self.build(backend=FakeMailboxes(boxes=None), geoip=self.geoip)
        self.login_geo(ipn(700), ALICE, HOME, days_ago=5)
        with mock.patch.object(det.db, 'login_networks',
                               wraps=det.db.login_networks) as spy:
            self.spray(det, count=5)
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(self.geoip.calls, 0)
        self.assertEqual(len(det._users[ALICE]), 5)
        self.assertEqual(det.summary(reset=False)['network_skips'], 0)

    def test_name_that_is_not_a_mailbox_never_consults_the_network(self):
        det = self.owner()
        with mock.patch.object(det.db, 'login_networks',
                               wraps=det.db.login_networks) as spy:
            det.record_failure(ipn(100), 'nobody@example.com')
            det.record_failure(ipn(100), 'nobody@example.com')
        self.assertEqual(spy.call_count, 0)
        self.assertEqual(self.geoip.calls, 0)
        self.assertEqual(self.rules(), ['spray_unknown_user'])

    def test_login_networks_is_read_once_per_name(self):
        det = self.owner(geoip_default=OTHER)
        with mock.patch.object(det.db, 'login_networks',
                               wraps=det.db.login_networks) as spy:
            self.spray(det, count=6)
        self.assertEqual(spy.call_count, 1)

    def test_cleanup_drops_a_cached_network_set_older_than_the_cache(self):
        det = self.owner(geoip_default=OTHER)
        self.spray(det, count=2)
        self.assertIn(ALICE, det._networks)
        det.cleanup()
        self.assertIn(ALICE, det._networks)                 # fresh: kept
        det._networks[ALICE][0] -= NETWORK_CACHE + 10
        det.cleanup()
        self.assertNotIn(ALICE, det._networks)

    def test_network_cache_is_capped(self):
        boxes = set('user{n}@example.com'.format(n=n) for n in range(150))
        self.geoip = FakeGeoIP(default=OTHER)
        det = self.build(backend=FakeMailboxes(boxes), geoip=self.geoip,
                         max_tracked_users=100)
        for n in range(150):
            det.record_failure(ipn(n), 'user{n}@example.com'.format(n=n))
        self.assertGreater(len(det._networks), 0)
        self.assertLessEqual(len(det._networks), 100)

    # -- success path -----------------------------------------------------
    def test_new_address_in_a_known_network_is_not_alerted(self):
        det = self.sprayed_by_other_network()
        self.geoip.geos[ipn(500)] = HOME
        det.on_success(ipn(500), 'imap', ALICE)
        self.assertEqual(self.alerts(), [])
        out = det.summary(reset=False)
        self.assertEqual(out['network_logins'], 1)
        self.assertEqual(out['success_alerts'], 0)

    def test_login_from_a_new_network_in_a_new_country_alerts(self):
        det = self.sprayed_by_other_network()
        self.geoip.geos[ipn(501)] = geo(64501, 'FR', 'Example Roaming')
        det.on_success(ipn(501), 'imap', ALICE)
        alerts = self.alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn('AS64501', alerts[0])
        self.assertIn('Example Roaming', alerts[0])
        self.assertIn('never from FR', alerts[0])
        self.assertEqual(det.summary(reset=False)['success_alerts'], 1)

    def test_login_from_a_new_asn_in_a_known_country_says_so(self):
        det = self.sprayed_by_other_network()
        self.geoip.geos[ipn(502)] = geo(64501, 'US')
        det.on_success(ipn(502), 'imap', ALICE)
        alerts = self.alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn('it does log in from US', alerts[0])
        self.assertNotIn('never from', alerts[0])

    def test_second_address_in_the_same_new_network_does_not_alert_again(self):
        det = self.sprayed_by_other_network()
        self.geoip.geos[ipn(501)] = geo(64501, 'FR')
        self.geoip.geos[ipn(503)] = geo(64501, 'FR')
        det.on_success(ipn(501), 'imap', ALICE)
        # Without the alert cooldown: the network was learned from the first
        # login, before record_auth() would have stored it.
        det._success_alerted.clear()
        det.on_success(ipn(503), 'imap', ALICE)
        self.assertEqual(len(self.alerts()), 1)
        self.assertEqual(det.summary(reset=False)['network_logins'], 1)

    def test_known_network_off_alerts_on_a_new_address_as_before(self):
        det = self.sprayed_by_other_network(known_network='false')
        self.geoip.geos[ipn(500)] = HOME
        det.on_success(ipn(500), 'imap', ALICE)
        alerts = self.alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn('has never logged in as it before', alerts[0])
        self.assertEqual(det.summary(reset=False)['network_logins'], 0)

    def test_login_from_an_address_without_an_asn_alerts_on_the_address(self):
        det = self.sprayed_by_other_network()
        self.geoip.geos[ipn(500)] = geo(0, 'US')
        det.on_success(ipn(500), 'imap', ALICE)
        alerts = self.alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn('has never logged in as it before', alerts[0])

    def test_geoip_error_on_a_login_still_alerts_with_the_address_wording(self):
        # Success path: an error is "cannot tell", so toward ALERTING. This is
        # the opposite of the failure path, on purpose.
        det = self.sprayed_by_other_network()
        self.geoip.raises = True
        det.on_success(ipn(500), 'imap', ALICE)
        alerts = self.alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn('has never logged in as it before', alerts[0])
        self.assertNotIn('AS6', alerts[0])

    def test_database_error_on_a_login_still_alerts(self):
        det = self.sprayed_by_other_network()
        self.geoip.geos[ipn(500)] = HOME
        with mock.patch.object(det.db, 'login_networks',
                               side_effect=RuntimeError('db locked')):
            det._networks.clear()
            det.on_success(ipn(500), 'imap', ALICE)
        self.assertEqual(len(self.alerts()), 1)

    def test_without_a_geoip_object_the_alert_uses_the_address_wording(self):
        det = self.build()
        self.spray(det, count=10)
        det.on_success(ipn(500), 'imap', ALICE)
        alerts = self.alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn('has never logged in as it before', alerts[0])

    def test_org_name_in_the_alert_is_html_escaped(self):
        det = self.sprayed_by_other_network()
        self.geoip.geos[ipn(501)] = geo(64501, 'FR', 'A<b>&Co')
        det.on_success(ipn(501), 'imap', ALICE)
        alerts = self.alerts()
        self.assertEqual(len(alerts), 1)
        self.assertIn('A&lt;b&gt;&amp;Co', alerts[0])
        self.assertNotIn('A<b>&Co', alerts[0])


class TestLoginNetworks(SprayCase):
    def test_name_is_compared_case_insensitively(self):
        self.login_geo(ipn(1), 'Alice@Example.com', geo(64500, 'US'))
        self.assertEqual(self.fx.db.login_networks('alice@example.com', 86400),
                         {(64500, 'US')})

    def test_rows_without_an_asn_are_left_out(self):
        self.login_geo(ipn(1), ALICE, geo(0, 'US'))
        self.login(ipn(2), ALICE)
        self.assertEqual(self.fx.db.login_networks(ALICE, 86400), set())

    def test_rows_older_than_the_lookback_are_left_out(self):
        self.login_geo(ipn(1), ALICE, geo(64500, 'US'), days_ago=10)
        self.login_geo(ipn(2), ALICE, geo(64501, 'FR'), days_ago=1)
        self.assertEqual(self.fx.db.login_networks(ALICE, 5 * 86400),
                         {(64501, 'FR')})

    def test_pairs_are_distinct_and_other_names_are_left_out(self):
        for i in range(3):
            self.login_geo(ipn(i), ALICE, geo(64500, 'US'))
        self.login_geo(ipn(5), ALICE, geo(64500, 'DE'))
        self.login_geo(ipn(6), BOB, geo(64502, 'US'))
        self.assertEqual(self.fx.db.login_networks(ALICE, 86400),
                         {(64500, 'US'), (64500, 'DE')})

    def test_empty_name_gives_an_empty_set(self):
        self.login_geo(ipn(1), ALICE, geo(64500, 'US'))
        self.assertEqual(self.fx.db.login_networks('', 86400), set())
        self.assertEqual(self.fx.db.login_networks(None, 86400), set())


class TestKnownNetworkSummary(SprayCase):
    BASE = {'mode': 'enforce', 'sprayed': [], 'blocks': {}, 'would_block': {},
            'success_alerts': 0}

    def test_summary_without_the_new_keys_shows_zero(self):
        det = self.build()
        text = det.format_summary(dict(self.BASE))
        self.assertIn('Spray known network: 0 login(s) not alerted, '
                      '0 failure(s) not counted', text)

    def test_summary_with_the_new_keys_shows_the_numbers(self):
        det = self.build()
        text = det.format_summary(dict(self.BASE, network_logins=3,
                                       network_skips=41))
        self.assertIn('Spray known network: 3 login(s) not alerted, '
                      '41 failure(s) not counted', text)


# ----------------------------------------------------------------------
# Memory: bounded and swept
# ----------------------------------------------------------------------
class TestMemory(SprayCase):
    def test_tables_are_capped_least_recently_seen_first(self):
        det = self.build(mode='observe', max_tracked_users=100)
        for i in range(300):
            det.record_failure(ipn(i), 'user{n}@example.com'.format(n=i))
        self.assertLessEqual(len(det._users), 100)
        self.assertLessEqual(len(det._ips), 100)
        self.assertIn('user299@example.com', det._users)       # newest kept
        self.assertNotIn('user0@example.com', det._users)      # oldest dropped

    def test_per_ip_history_is_capped(self):
        det = self.build(mode='observe', ip_distinct_users_threshold=100000,
                         nonexistent_user_threshold=100000)
        for i in range(500):
            det.record_failure(ipn(1), 'n{n}@example.com'.format(n=i))
        self.assertLessEqual(len(det._ips[ipn(1)]), 200)

    def test_sweep_drops_aged_out_state(self):
        det = self.build(mode='observe', sprayed_ip_threshold=1)
        self.spray(det, count=10)
        det.record_failure(ipn(1), 'nobody@example.com')
        det.record_failure(ipn(1), 'nobody@example.com')
        det.on_success(ipn(500), 'imap', ALICE)
        self.assertTrue(det._users and det._ips and det._sprayed and det._actioned
                        and det._success_alerted)
        old = time.time() - 3 * 86400
        for table in (det._users, det._ips):
            for key in table:
                table[key][:] = [(old,) + tuple(e[1:]) for e in table[key]]
        for name in det._sprayed:
            det._sprayed[name] = old
        for ip in det._actioned:
            det._actioned[ip] = old
        for key in det._success_alerted:
            det._success_alerted[key] = old
        det.cleanup()
        self.assertEqual((len(det._users), len(det._ips), len(det._sprayed),
                          len(det._actioned), len(det._success_alerted)),
                         (0, 0, 0, 0, 0))

    def test_sweep_keeps_live_entries(self):
        det = self.build(mode='observe')
        det.record_failure(ipn(1), ALICE)
        det.cleanup()
        self.assertEqual(len(det._users), 1)
        self.assertEqual(len(det._ips), 1)

    def test_normalisation_matches_the_corroboration_counter(self):
        for raw in ('  Alice@Example.COM ', 'ALICE', '', None):
            self.assertEqual(SprayDetector.normalize(raw),
                             AbuseCorroborator._normalize(raw))


# ----------------------------------------------------------------------
# Feeds: the mail and Roundcube detectors, after the whitelist bypass
# ----------------------------------------------------------------------
class RecordingSpray(object):
    def __init__(self):
        self.failures = []
        self.successes = []

    def record_failure(self, ip, username, service='smtp'):
        self.failures.append((ip, username, service))

    def on_success(self, ip, service, username):
        self.successes.append((ip, service, username))


class TestFeeds(SprayCase):
    def setUp(self):
        SprayCase.setUp(self)
        self.rec = RecordingSpray()
        self.mail = MailDetector(make_config(), self.blocker, self.fx.db,
                                 self.fx.whitelist, spray_detector=self.rec)
        self.rc = RoundcubeDetector(make_config(), self.blocker, self.fx.db,
                                    self.fx.whitelist, spray_detector=self.rec)

    def test_smtp_failure_with_a_name(self):
        self.mail.process_line(SMTP_FAIL.format(ip='198.51.100.9', user=ALICE))
        self.assertEqual(self.rec.failures, [('198.51.100.9', ALICE, 'smtp')])

    def test_smtp_failure_without_a_name_is_not_fed(self):
        self.mail.process_line(SMTPD + 'warning: unknown[198.51.100.9]: SASL LOGIN '
                               'authentication failed: UGFzc3dvcmQ6')
        self.assertEqual(self.rec.failures, [])

    def test_dovecot_failures_carry_the_protocol(self):
        self.mail.process_line(IMAP_FAIL.format(ip='198.51.100.9', user=BOB))
        self.mail.process_line(IMAP_FAIL.format(ip='198.51.100.9', user=BOB)
                               .replace('imap-login', 'pop3-login'))
        self.assertEqual(self.rec.failures, [('198.51.100.9', BOB, 'imap'),
                                             ('198.51.100.9', BOB, 'pop3')])

    def test_roundcube_failure(self):
        self.rc.process_line(RC_FAIL.format(user=CAROL, ip='198.51.100.21'))
        self.assertEqual(self.rec.failures, [('198.51.100.21', CAROL, 'roundcube')])

    def test_whitelisted_ip_is_never_fed(self):
        self.fx.whitelist.add('198.51.100.9')
        self.mail.process_line(SMTP_FAIL.format(ip='198.51.100.9', user=ALICE))
        self.mail.process_line(IMAP_FAIL.format(ip='198.51.100.9', user=ALICE))
        self.rc.process_line(RC_FAIL.format(user=ALICE, ip='198.51.100.9'))
        self.assertEqual(self.rec.failures, [])

    def test_success_is_fed_before_it_is_recorded(self):
        seen = []
        real = self.fx.db.record_auth

        def watch(*a, **k):
            seen.append(('record', len(self.rec.successes)))
            return real(*a, **k)
        self.fx.db.record_auth = watch
        self.mail.process_line(IMAP_OK.format(ip='198.51.100.9', user=ALICE))
        self.assertEqual(self.rec.successes, [('198.51.100.9', 'imap', ALICE)])
        self.assertEqual(seen, [('record', 1)])

    def test_end_to_end_multi_user_spray_over_smtp_is_blocked(self):
        det = self.build()
        mail = MailDetector(make_config(), self.blocker, self.fx.db,
                            self.fx.whitelist, spray_detector=det)
        for user in (ALICE, BOB, CAROL):
            mail.process_line(SMTP_FAIL.format(ip='198.51.100.9', user=user))
        self.assertEqual(self.blocked(), ['198.51.100.9'])
        self.assertEqual(self.rules(), ['spray_multi_user'])

    def test_end_to_end_success_alert_through_dovecot(self):
        det = self.build()
        mail = MailDetector(make_config(), self.blocker, self.fx.db,
                            self.fx.whitelist, spray_detector=det)
        self.spray(det, count=10)
        mail.process_line(IMAP_OK.format(ip='198.51.100.9', user=ALICE))
        self.assertEqual(len([m for m, _p in self.tg.sent if 'SPRAYED' in m]), 1)

    def test_detector_without_spray_is_unchanged(self):
        mail = MailDetector(make_config(), self.blocker, self.fx.db, self.fx.whitelist)
        for _ in range(9):
            mail.process_line(SMTP_FAIL.format(ip='198.51.100.9', user=ALICE))
        self.assertEqual(self.blocked(), [])
        mail.process_line(SMTP_FAIL.format(ip='198.51.100.9', user=ALICE))
        self.assertEqual(self.blocked(), ['198.51.100.9'])


# ----------------------------------------------------------------------
# F1: mail backend lock-column mode
# ----------------------------------------------------------------------
class FakeCursor(object):
    def __init__(self, conn):
        self.conn = conn
        self.rowcount = 0

    def execute(self, sql, params=()):
        self.conn.log.append((' '.join(sql.split()), tuple(params)))
        if self.conn.raise_on and self.conn.raise_on in sql:
            raise RuntimeError('boom')
        self.rowcount = self.conn.rowcount

    def fetchone(self):
        return self.conn.rows[0] if self.conn.rows else None

    def fetchall(self):
        return list(self.conn.rows)

    def close(self):
        pass


class FakeConn(object):
    def __init__(self, log, rowcount=1, rows=(), raise_on=None):
        self.log = log
        self.rowcount = rowcount
        self.rows = rows
        self.raise_on = raise_on

    def cursor(self):
        return FakeCursor(self)

    def commit(self):
        pass

    def close(self):
        pass


def backend_config(**opts):
    cfg = configparser.ConfigParser()
    cfg.add_section('mail_backend')
    base = {'type': 'custom', 'database': 'mailserver', 'user': 'wp_guardian'}
    base.update(opts)
    for k, v in base.items():
        cfg.set('mail_backend', k, v)
    return cfg


class BackendCase(unittest.TestCase):
    def make(self, rowcount=1, rows=(), raise_on=None, **opts):
        self.log = []
        fake = types.ModuleType('pymysql')
        fake.connect = lambda **kw: FakeConn(self.log, rowcount, rows, raise_on)
        patcher = mock.patch.dict(sys.modules, {'pymysql': fake})
        patcher.start()
        self.addCleanup(patcher.stop)
        backend = MailBackend(backend_config(**opts))
        self.assertTrue(backend.enabled, backend.init_error)
        self.log[:] = []                     # drop the connection test
        return backend

    def sql(self):
        return [s for s, _p in self.log]


class TestLockColumnMode(BackendCase):
    LOCK = {'lock_column': 'login_lock', 'lock_value': 'security'}

    def test_disable_sets_the_marker_only_on_an_unlocked_row(self):
        b = self.make(**self.LOCK)
        with mock.patch('modules.mail_backend.subprocess.run') as run:
            run.return_value = mock.Mock(returncode=0, stderr='')
            self.assertTrue(b.disable_mailbox(ALICE))
        self.assertEqual(self.log, [(
            'UPDATE virtual_users SET login_lock = %s '
            'WHERE email = %s AND login_lock IS NULL', ('security', ALICE))])

    def test_enable_clears_only_our_marker(self):
        b = self.make(**self.LOCK)
        self.assertTrue(b.enable_mailbox(ALICE))
        self.assertEqual(self.log, [(
            'UPDATE virtual_users SET login_lock = NULL '
            'WHERE email = %s AND login_lock = %s', (ALICE, 'security'))])

    def test_a_lock_set_by_someone_else_is_left_alone(self):
        # The WHERE clauses make the database do it; with a 'nonpayment' lock
        # both statements match no row, and the backend reports "no change".
        b = self.make(rowcount=0, **self.LOCK)
        with mock.patch('modules.mail_backend.subprocess.run') as run:
            self.assertFalse(b.disable_mailbox(ALICE))
            self.assertFalse(run.called)                # no lock, no kick
        self.assertFalse(b.enable_mailbox(ALICE))
        for sql, params in self.log:
            self.assertTrue('login_lock IS NULL' in sql or 'login_lock = %s' in sql)
            self.assertNotIn('nonpayment', sql)

    def test_enabled_column_is_never_touched(self):
        b = self.make(enabled_column='enabled', **self.LOCK)
        with mock.patch('modules.mail_backend.subprocess.run') as run:
            run.return_value = mock.Mock(returncode=0, stderr='')
            b.disable_mailbox(ALICE)
        b.enable_mailbox(ALICE)
        b.is_enabled(ALICE)
        for sql in self.sql():
            self.assertNotIn('enabled', sql)

    def test_kick_runs_after_a_lock_as_an_argument_list_without_a_shell(self):
        b = self.make(**self.LOCK)
        with mock.patch('modules.mail_backend.subprocess.run') as run:
            run.return_value = mock.Mock(returncode=0, stderr='')
            b.disable_mailbox(ALICE)
        args, kwargs = run.call_args
        self.assertEqual(args[0], ['doveadm', 'kick', ALICE])
        self.assertFalse(kwargs.get('shell', False))
        self.assertNotIn('capture_output', kwargs)
        self.assertNotIn('text', kwargs)

    def test_kick_command_is_configurable_and_substituted_per_argument(self):
        b = self.make(kick_command='sudo doveadm kick -u {email}', **self.LOCK)
        with mock.patch('modules.mail_backend.subprocess.run') as run:
            run.return_value = mock.Mock(returncode=0, stderr='')
            b.disable_mailbox('a b@example.com')        # a space must not split
        self.assertEqual(run.call_args[0][0],
                         ['sudo', 'doveadm', 'kick', '-u', 'a b@example.com'])

    def test_empty_kick_command_disables_the_kick(self):
        b = self.make(kick_command='', **self.LOCK)
        with mock.patch('modules.mail_backend.subprocess.run') as run:
            self.assertTrue(b.disable_mailbox(ALICE))
            self.assertFalse(run.called)

    def test_a_failing_kick_is_logged_not_fatal(self):
        b = self.make(**self.LOCK)
        with mock.patch('modules.mail_backend.subprocess.run',
                        side_effect=OSError('no such file')):
            with self.assertLogs('wp-guardian.mail_backend', level='WARNING') as logs:
                self.assertTrue(b.disable_mailbox(ALICE))
        self.assertTrue(any('kick' in line for line in logs.output))
        with mock.patch('modules.mail_backend.subprocess.run') as run:
            run.return_value = mock.Mock(returncode=1, stderr='no such user')
            with self.assertLogs('wp-guardian.mail_backend', level='WARNING'):
                self.assertTrue(b.disable_mailbox(ALICE))
        with mock.patch('modules.mail_backend.subprocess.run',
                        side_effect=subprocess.TimeoutExpired('doveadm', 15)):
            self.assertTrue(b.disable_mailbox(ALICE))

    def test_an_address_that_looks_like_an_option_is_not_kicked(self):
        b = self.make(**self.LOCK)
        with mock.patch('modules.mail_backend.subprocess.run') as run:
            b.disable_mailbox('-a@example.com')
            self.assertFalse(run.called)

    def test_column_names_pass_the_identifier_whitelist(self):
        b = self.make(lock_column='login_lock; DROP TABLE x', lock_value='security')
        self.assertEqual(b.lock_col, 'login_lockDROPTABLEx')
        with mock.patch('modules.mail_backend.subprocess.run') as run:
            run.return_value = mock.Mock(returncode=0, stderr='')
            b.disable_mailbox(ALICE)
        self.assertNotIn(';', self.sql()[0])
        self.assertNotIn(' DROP', self.sql()[0])

    def test_unusable_column_name_refuses_to_start(self):
        fake = types.ModuleType('pymysql')
        fake.connect = lambda **kw: FakeConn([])
        with mock.patch.dict(sys.modules, {'pymysql': fake}):
            b = MailBackend(backend_config(lock_column=';;;'))
        self.assertFalse(b.enabled)
        self.assertIn('lock_column', b.init_error)

    def test_empty_lock_value_refuses_to_start(self):
        fake = types.ModuleType('pymysql')
        fake.connect = lambda **kw: FakeConn([])
        with mock.patch.dict(sys.modules, {'pymysql': fake}):
            b = MailBackend(backend_config(lock_column='login_lock', lock_value=''))
        self.assertFalse(b.enabled)
        self.assertIn('lock_value', b.init_error)

    def test_is_enabled_reads_the_lock(self):
        self.assertTrue(self.make(rows=[(None,)], **self.LOCK).is_enabled(ALICE))
        self.assertFalse(self.make(rows=[('nonpayment',)], **self.LOCK).is_enabled(ALICE))
        self.assertIsNone(self.make(rows=[], **self.LOCK).is_enabled(ALICE))

    def test_without_lock_column_the_enabled_column_is_still_used(self):
        b = self.make()
        b.disable_mailbox(ALICE)
        self.assertEqual(self.log, [(
            'UPDATE virtual_users SET enabled = 0 WHERE email = %s AND enabled = 1',
            (ALICE,))])

    def test_cli_disable_and_enable_write_an_audit_row_in_lock_mode(self):
        from modules.mail_backend import record_cli_mailbox_action
        b = self.make(**self.LOCK)
        fx = DBFixture()
        self.addCleanup(fx.close)
        record_cli_mailbox_action(fx.db, b, ALICE, 'disable', 'manual CLI disable')
        record_cli_mailbox_action(fx.db, b, ALICE, 'enable', 'manual CLI enable')
        rows = fx.db.conn.execute(
            "SELECT action, actor, reason, success FROM mailbox_actions ORDER BY id").fetchall()
        self.assertEqual([(r['action'], r['actor'], r['success']) for r in rows],
                         [('disable', 'cli', 1), ('enable', 'cli', 1)])
        self.assertIn('lock_column login_lock=security', rows[0]['reason'])

    def test_cli_audit_row_for_toggle_and_failure_but_not_password_reset_success(self):
        from modules.mail_backend import record_cli_mailbox_action
        fx = DBFixture()
        self.addCleanup(fx.close)
        toggle = self.make()
        record_cli_mailbox_action(fx.db, toggle, ALICE, 'disable', 'r')
        pw = types.SimpleNamespace(disable_strategy='password_reset', method_label='x')
        record_cli_mailbox_action(fx.db, pw, BOB, 'disable', 'r')              # skipped
        record_cli_mailbox_action(fx.db, pw, BOB, 'disable', 'r', success=False,
                                  error='boom')                               # kept
        rows = fx.db.conn.execute(
            "SELECT username, success, error_message FROM mailbox_actions ORDER BY id").fetchall()
        self.assertEqual([(r['username'], r['success'], r['error_message']) for r in rows],
                         [(ALICE, 1, ''), (BOB, 0, 'boom')])

    def test_connection_has_read_and_write_timeouts(self):
        seen = {}
        fake = types.ModuleType('pymysql')

        def connect(**kw):
            seen.update(kw)
            return FakeConn([])
        fake.connect = connect
        with mock.patch.dict(sys.modules, {'pymysql': fake}):
            MailBackend(backend_config(**self.LOCK))
        self.assertEqual((seen['read_timeout'], seen['write_timeout']), (10, 10))

    def test_audit_row_names_the_method(self):
        b = self.make(**self.LOCK)
        self.assertEqual(b.method_label, 'lock_column login_lock=security')
        fx = DBFixture()
        self.addCleanup(fx.close)
        action = CompromiseAction.__new__(CompromiseAction)
        action.mail_backend = types.SimpleNamespace(
            disable_mailbox=lambda email: True, method_label=b.method_label)
        action.db = fx.db
        action.telegram = FakeTelegram()
        self.assertTrue(action._disable_mailbox(ALICE, 7, 'auto'))
        row = fx.db.conn.execute(
            "SELECT reason FROM mailbox_actions WHERE username = ?", (ALICE,)).fetchone()
        self.assertEqual(row['reason'], 'compromise event 7 (lock_column login_lock=security)')


class TestListMailboxes(BackendCase):
    def test_returns_a_lower_cased_set_including_locked_boxes(self):
        b = self.make(rows=[('Alice@Example.com',), (' bob@example.net ',), (None,)])
        self.assertEqual(b.list_mailboxes(), {ALICE, BOB})
        self.assertEqual(self.sql(), ['SELECT email FROM virtual_users'])

    def test_none_when_the_backend_is_off(self):
        b = MailBackend(backend_config(type='none'))
        self.assertIsNone(b.list_mailboxes())

    def test_none_when_the_read_fails(self):
        b = self.make(raise_on='SELECT email')
        with self.assertLogs('wp-guardian.mail_backend', level='WARNING'):
            self.assertIsNone(b.list_mailboxes())

    def test_none_when_the_connection_fails(self):
        b = self.make()
        b._connect = mock.Mock(side_effect=RuntimeError('refused'))
        with self.assertLogs('wp-guardian.mail_backend', level='WARNING'):
            self.assertIsNone(b.list_mailboxes())


# ----------------------------------------------------------------------
# F2: trackers swept and capped
# ----------------------------------------------------------------------
class TestTrackerSweep(unittest.TestCase):
    def corroborator(self):
        cfg = configparser.ConfigParser()
        cfg.add_section('compromise_detection')
        cfg.add_section('mail_backend')
        return AbuseCorroborator(cfg, db=None)

    def test_corroboration_failures_are_swept(self):
        c = self.corroborator()
        for i in range(40):
            c.record_auth_failure('user{n}@example.com'.format(n=i))
        self.assertEqual(c._failures.size(), 40)
        for key in c._failures._hits:
            c._failures._hits[key] = [t - 7200 for t in c._failures._hits[key]]
        c.cleanup()
        self.assertEqual(c._failures.size(), 0)

    def test_cleanup_keeps_fresh_names_and_the_burst_signal(self):
        c = self.corroborator()
        for _ in range(25):
            c.record_auth_failure(ALICE)
        c.cleanup()
        self.assertTrue(c.evaluate(ALICE))

    def test_corroboration_counter_is_capped(self):
        c = self.corroborator()
        self.assertEqual(c._failures.max_keys, MAX_TRACKED_USERNAMES)
        c._failures.max_keys = 50
        for i in range(200):
            c.record_auth_failure('user{n}@example.com'.format(n=i))
        self.assertLessEqual(c._failures.size(), 50)
        self.assertGreater(c._failures.size(), 0)
        c.record_auth_failure('last@example.com')
        self.assertEqual(c._failures.get_count('last@example.com'), 1)

    def test_hit_tracker_survives_threads_adding_while_the_sweep_runs(self):
        import threading
        t = HitTracker(300, max_keys=200)
        errors = []
        stop = threading.Event()

        def adder(base):
            try:
                for i in range(5000):
                    t.add((base, i % 1000))
                    t.get_count((base, (i + 7) % 1000))
            except Exception as e:      # RuntimeError: dict changed size, ...
                errors.append(e)

        def sweeper():
            # A short pause between sweeps: threading.Lock is not fair, and a
            # sweep in a tight loop starved the adders for minutes on a Linux
            # host (the daemon sweeps every 300 s, never in a loop).
            try:
                while not stop.is_set():
                    t.cleanup()
                    time.sleep(0.0005)
            except Exception as e:
                errors.append(e)

        threads = [threading.Thread(target=adder, args=(b,)) for b in (1, 2)]
        sweep = threading.Thread(target=sweeper)
        sweep.start()
        for th in threads:
            th.start()
        for th in threads:
            th.join()
        stop.set()
        sweep.join()
        self.assertEqual(errors, [])
        self.assertLessEqual(t.size(), 200)

    def test_get_count_does_not_create_keys(self):
        t = HitTracker(300)
        self.assertEqual(t.get_count('nobody'), 0)
        self.assertEqual(t.size(), 0)

    def test_hit_tracker_is_unbounded_by_default(self):
        t = HitTracker(300)
        self.assertEqual(t.max_keys, 0)
        for i in range(500):
            t.add(i)
        self.assertEqual(t.size(), 500)

    def test_cap_prefers_expired_keys_over_live_ones(self):
        t = HitTracker(300, max_keys=10)
        for i in range(10):
            t.add(i)
        t._hits[0] = [time.time() - 1000]               # expired
        t.add('new')
        self.assertIn('new', t._hits)
        self.assertNotIn(0, t._hits)
        self.assertEqual(t.size(), 10)


# ----------------------------------------------------------------------
# F3: retired [thresholds] keys
# ----------------------------------------------------------------------
def load_config_upgrade():
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        'tools', 'config-upgrade.py')
    spec = importlib.util.spec_from_file_location('config_upgrade', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestRetiredKeys(unittest.TestCase):
    LIVE = ('[general]\ndry_run = false\n\n[thresholds]\n'
            'smtp_auth_fail_threshold = 10\n'
            'smtp_nonexistent_user_threshold = 3\n'
            'imap_auth_fail_threshold = 10\n'
            'imap_nonexistent_user_threshold = 3\n\n[escalation]\ntier1 = 24h\n')

    def setUp(self):
        self.mod = load_config_upgrade()
        self.dir = tempfile.mkdtemp(prefix='wpg-cfg-')
        self.addCleanup(lambda: __import__('shutil').rmtree(self.dir, ignore_errors=True))
        self.live = os.path.join(self.dir, 'wp-guardian.conf')
        with open(self.live, 'w') as f:
            f.write(self.LIVE)

    def test_retired_keys_are_found_and_removed_with_a_backup(self):
        conf = self.mod.CommentPreservingConfig(self.live)
        retired = self.mod.find_retired(conf)
        self.assertEqual([(s, k) for s, k, _v in retired],
                         [('thresholds', 'imap_nonexistent_user_threshold'),
                          ('thresholds', 'smtp_nonexistent_user_threshold')])
        self.mod.retire_keys(self.live, retired)
        after = self.mod.CommentPreservingConfig(self.live)
        self.assertEqual(self.mod.find_retired(after), [])
        self.assertEqual(after.get('thresholds', 'smtp_auth_fail_threshold'), '10')
        self.assertEqual(after.get('thresholds', 'imap_auth_fail_threshold'), '10')
        self.assertEqual(after.get('escalation', 'tier1'), '24h')
        with open(self.live + '.pre-retire.bak') as f:
            self.assertEqual(f.read(), self.LIVE)

    def test_diff_only_changes_nothing(self):
        example = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               'wp-guardian.conf.example')
        argv = ['config-upgrade.py', '--diff-only', '--quiet',
                '--config', self.live, '--example', example]
        with mock.patch.object(sys, 'argv', argv), \
                mock.patch('builtins.print'):
            self.assertEqual(self.mod.main(), 1)
        with open(self.live) as f:
            self.assertEqual(f.read(), self.LIVE)

    def test_the_example_config_no_longer_carries_the_dead_keys(self):
        example = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               'wp-guardian.conf.example')
        conf = self.mod.CommentPreservingConfig(example)
        self.assertEqual(self.mod.find_retired(conf), [])
        self.assertEqual(conf.get('spray_detection', 'enabled'), 'false')
        self.assertEqual(conf.get('spray_detection', 'mode'), 'observe')
        self.assertEqual(conf.get('spray_detection', 'sprayed_ip_threshold'), '2')

    def test_example_defaults_equal_the_code_defaults(self):
        example = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               'wp-guardian.conf.example')
        cfg = configparser.ConfigParser()
        cfg.read(example)
        from_example = SprayDetector(cfg, None, None)
        from_code = SprayDetector(make_config(spray_detection={'enabled': 'false'}),
                                  None, None)
        for attr in ('mode', 'user_window', 'user_ip_threshold', 'spray_hold',
                     'sprayed_ip_threshold', 'ip_window', 'ip_users_threshold',
                     'nonexistent_threshold', 'require_full_address',
                     'known_ip_seconds', 'cache_seconds', 'max_tracked'):
            self.assertEqual(getattr(from_example, attr), getattr(from_code, attr), attr)


if __name__ == '__main__':
    logging.disable(logging.NOTSET)
    unittest.main()
