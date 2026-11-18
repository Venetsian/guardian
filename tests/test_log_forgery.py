"""v1.7.20: a remote client must not be able to write its own log events.

Each class pairs the genuine line shapes (which must keep working exactly as
before) with the forged ones that used to be accepted. The forged lines are
what the daemons really write when a client sends the text shown: sshd logs a
bad protocol banner and the requested user name verbatim, Postfix logs the
HELO argument and the envelope sender, Dovecot the user name that was tried,
Roundcube the login-form user name and the X-Forwarded-For header.

RFC 5737 addresses and RFC 2606 names only: the repo is public.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fakes_enforcement import (  # noqa: E402
    DBFixture, FakeFirewall, FakeTelegram, make_config,
)
from detectors.ssh import SSHDetector  # noqa: E402
from detectors.mail import MailDetector  # noqa: E402
from detectors.roundcube import RoundcubeDetector, parse_login_failure  # noqa: E402
from detectors.distributed_auth import DistributedAuthDetector  # noqa: E402
from modules.compromise import CompromiseAction  # noqa: E402
from modules.outbound import parse_qmgr, parse_submission  # noqa: E402
from modules.syslog_line import (  # noqa: E402
    FramingWatch, parse_syslog, parse_sshd, parse_dovecot_login,
    parse_smtpd_auth_failure, parse_smtpd_auth_success,
    SSH_INVALID_USER, SSH_FAILED_PASSWORD, SSH_ACCEPTED,
    DOVECOT_LOGIN, DOVECOT_AUTH_FAILED,
)

ATTACKER = '198.51.100.9'      # where the connection really came from
VICTIM = '203.0.113.7'         # the address the forged text names

SSHD = 'Nov 18 10:00:00 srv sshd[4242]: '
SMTPD = 'Nov 18 10:00:00 mail postfix/smtpd[2211]: '
DOVECOT = 'Nov 18 10:00:00 mail dovecot: '
RC = '[18-Nov-2026 10:00:00 +0000]: <abcd1234> '


class RecordingCorroborator(object):
    def __init__(self):
        self.failures = []

    def record_auth_failure(self, username):
        self.failures.append(username)


class FakeMailBackend(object):
    enabled = True

    def __init__(self):
        self.disabled = []

    def disable_mailbox(self, email):
        self.disabled.append(email)
        return True


class DetectorCase(unittest.TestCase):
    def setUp(self):
        self.fx = DBFixture()
        self.addCleanup(self.fx.close)
        self.fw = FakeFirewall()
        self.tg = FakeTelegram()
        self.blocker = self.fx.blocker(firewall=self.fw, telegram=self.tg)

    def blocked(self):
        return [ip for ip, _tier in self.fw.blocked]

    def auth_rows(self):
        return [tuple(r) for r in self.fx.db.conn.execute(
            "SELECT ip, service, username FROM auth_sessions ORDER BY id")]


# ----------------------------------------------------------------------
# Syslog framing
# ----------------------------------------------------------------------
class TestSyslogHeader(unittest.TestCase):
    def test_traditional_header(self):
        rec = parse_syslog('Nov 18 10:00:00 srv sshd[4242]: hello there')
        self.assertEqual((rec.tag, rec.pid, rec.msg), ('sshd', '4242', 'hello there'))

    def test_single_digit_day_is_space_padded(self):
        rec = parse_syslog('Nov  8 10:00:00 srv sshd[1]: x')
        self.assertEqual(rec.tag, 'sshd')

    def test_rfc3339_header(self):
        rec = parse_syslog('2026-11-18T10:00:00.123456+02:00 srv postfix/smtps/smtpd[9]: x')
        self.assertEqual((rec.tag, rec.msg), ('postfix/smtps/smtpd', 'x'))

    def test_tag_without_pid(self):
        rec = parse_syslog('Nov 18 10:00:00 mail dovecot: imap-login: Login: x')
        self.assertEqual((rec.tag, rec.pid), ('dovecot', ''))

    def test_a_tag_later_in_the_line_is_not_the_header(self):
        rec = parse_syslog('Nov 18 10:00:00 srv su[7]: note sshd[1]: Invalid user x '
                           'from 203.0.113.7 port 1')
        self.assertEqual(rec.tag, 'su')

    def test_not_syslog(self):
        for line in ('', 'random junk', 'sshd[1]: Invalid user x from 203.0.113.7 port 1',
                     RC + 'IMAP Error: whatever'):
            self.assertIsNone(parse_syslog(line))


class TestFramingWatch(unittest.TestCase):
    def test_reports_once_after_the_limit_and_rearms_on_a_good_line(self):
        sent = []
        watch = FramingWatch('mail log', 'wp-guardian.test',
                             notify=lambda m, priority='INFO': sent.append(m), limit=5)
        for _ in range(4):
            watch.miss('junk')
        self.assertEqual(len(sent), 0)
        for _ in range(50):
            watch.miss('junk')
        self.assertEqual(len(sent), 1)
        watch.hit()
        for _ in range(5):
            watch.miss('junk')
        self.assertEqual(len(sent), 2)

    def test_a_failing_notifier_does_not_break_the_tailer(self):
        def boom(message, priority='INFO'):
            raise RuntimeError('telegram down')
        watch = FramingWatch('SSH log', 'wp-guardian.test', notify=boom, limit=1)
        watch.miss('junk')


# ----------------------------------------------------------------------
# SSH
# ----------------------------------------------------------------------
class TestSshGenuine(DetectorCase):
    def setUp(self):
        DetectorCase.setUp(self)
        self.ssh = SSHDetector(make_config(), self.blocker, self.fx.db, self.fx.whitelist)

    def test_invalid_user_is_blocked_at_once(self):
        self.ssh.process_line(SSHD + 'Invalid user admin from 198.51.100.9 port 51000')
        self.assertEqual(self.blocked(), [ATTACKER])

    def test_failed_password_for_invalid_user_is_blocked_at_once(self):
        self.ssh.process_line(SSHD + 'Failed password for invalid user admin from '
                              '198.51.100.9 port 51000 ssh2')
        self.assertEqual(self.blocked(), [ATTACKER])

    def test_failed_password_counts_to_the_threshold(self):
        line = SSHD + 'Failed password for deploy from 198.51.100.9 port 51000 ssh2'
        self.ssh.process_line(line)
        self.ssh.process_line(line)
        self.assertEqual(self.blocked(), [])
        self.ssh.process_line(line)
        self.assertEqual(self.blocked(), [ATTACKER])

    def test_root_has_its_own_threshold(self):
        self.ssh.process_line(SSHD + 'Failed password for root from 198.51.100.9 port 51000 ssh2')
        self.assertEqual(self.blocked(), [ATTACKER])

    def test_accepted_password_and_publickey_are_recorded(self):
        self.ssh.process_line(SSHD + 'Accepted password for deploy from 192.0.2.10 port 40000 ssh2')
        self.ssh.process_line(SSHD + 'Accepted publickey for root from 192.0.2.11 port 40001 '
                              'ssh2: ED25519 SHA256:AbCdEf0123456789')
        self.assertEqual(self.auth_rows(), [('192.0.2.10', 'ssh', 'deploy'),
                                            ('192.0.2.11', 'ssh', 'root')])
        self.assertEqual(self.blocked(), [])

    def test_openssh_9_8_session_tag(self):
        self.ssh.process_line('Nov 18 10:00:00 srv sshd-session[77]: Invalid user admin '
                              'from 198.51.100.9 port 51000')
        self.assertEqual(self.blocked(), [ATTACKER])

    def test_rfc3339_timestamps(self):
        self.ssh.process_line('2026-11-18T10:00:00.000001+00:00 srv sshd[77]: Invalid user '
                              'admin from 198.51.100.9 port 51000')
        self.assertEqual(self.blocked(), [ATTACKER])

    def test_whitelisted_source_is_left_alone(self):
        self.fx.whitelist.add('198.51.100.9', reason='test')
        self.ssh.process_line(SSHD + 'Invalid user admin from 198.51.100.9 port 51000')
        self.assertEqual(self.blocked(), [])


class TestSshForgery(DetectorCase):
    def setUp(self):
        DetectorCase.setUp(self)
        self.ssh = SSHDetector(make_config(), self.blocker, self.fx.db, self.fx.whitelist)

    # What sshd writes when a client's first line is not an SSH banner.
    BANNER = SSHD + 'error: kex_exchange_identification: client sent invalid protocol identifier "{t}"'

    def test_banner_cannot_block_an_address(self):
        self.ssh.process_line(self.BANNER.format(t='Invalid user x from 203.0.113.7'))
        self.ssh.process_line(self.BANNER.format(t='Invalid user x from 203.0.113.7 port 1'))
        self.ssh.process_line(self.BANNER.format(
            t='Failed password for invalid user x from 203.0.113.7 port 1 ssh2'))
        self.assertEqual(self.blocked(), [])

    def test_banner_cannot_grant_trust(self):
        self.ssh.process_line(self.BANNER.format(
            t='Accepted password for x from 198.51.100.9 port 1 ssh2'))
        self.assertEqual(self.auth_rows(), [])
        self.assertFalse(self.fx.db.is_ip_authenticated(ATTACKER, 86400))

    def test_user_name_with_an_address_blocks_the_real_client(self):
        # `ssh -l 'x from 203.0.113.7' host` from 198.51.100.9
        self.ssh.process_line(SSHD + 'Invalid user x from 203.0.113.7 from 198.51.100.9 port 51000')
        self.assertEqual(self.blocked(), [ATTACKER])

    def test_user_name_with_a_whole_fake_tail(self):
        self.ssh.process_line(SSHD + 'Failed password for invalid user x from 203.0.113.7 '
                              'port 1 ssh2 from 198.51.100.9 port 51000 ssh2')
        self.assertEqual(self.blocked(), [ATTACKER])

    def test_other_programs_cannot_speak_for_sshd(self):
        for tag in ('su[9]', 'sudo', 'vsftpd[3]', 'sshdx[1]', 'xsshd[1]'):
            self.ssh.process_line('Nov 18 10:00:00 srv {t}: Invalid user x from '
                                  '203.0.113.7 port 1'.format(t=tag))
            self.ssh.process_line('Nov 18 10:00:00 srv {t}: Accepted password for x from '
                                  '203.0.113.7 port 1 ssh2'.format(t=tag))
        self.assertEqual(self.blocked(), [])
        self.assertEqual(self.auth_rows(), [])

    def test_unframed_line_is_ignored(self):
        self.ssh.process_line('Invalid user x from 203.0.113.7 port 1')
        self.ssh.process_line('sshd[1]: Invalid user x from 203.0.113.7 port 1')
        self.assertEqual(self.blocked(), [])

    def test_parser_classifies_from_the_first_character_only(self):
        self.assertEqual(parse_sshd('Invalid user a from 192.0.2.1 port 2').kind, SSH_INVALID_USER)
        self.assertEqual(parse_sshd('Failed password for a from 192.0.2.1 port 2 ssh2').kind,
                         SSH_FAILED_PASSWORD)
        self.assertEqual(parse_sshd('Accepted password for a from 192.0.2.1 port 2 ssh2').kind,
                         SSH_ACCEPTED)
        self.assertIsNone(parse_sshd('error: x Invalid user a from 192.0.2.1 port 2'))
        self.assertIsNone(parse_sshd(' Accepted password for a from 192.0.2.1 port 2 ssh2'))

    def test_forged_logins_cannot_trip_the_compromise_response(self):
        cfg = make_config(compromise_detection={'enabled': 'true'})
        backend = FakeMailBackend()
        action = CompromiseAction(cfg, self.fx.db, self.blocker, backend, self.tg)
        detector = DistributedAuthDetector(cfg, self.fx.db, action)
        ssh = SSHDetector(cfg, self.blocker, self.fx.db, self.fx.whitelist,
                          distributed_auth_detector=detector)
        for n in range(1, 31):
            ssh.process_line(self.BANNER.format(
                t='Accepted password for alice@example.com from 203.0.113.{n} '
                  'port 1 ssh2'.format(n=n)))
        self.assertEqual(backend.disabled, [])
        self.assertEqual(self.blocked(), [])
        self.assertEqual(self.tg.sent, [])


# ----------------------------------------------------------------------
# Postfix
# ----------------------------------------------------------------------
class MailCase(DetectorCase):
    def setUp(self):
        DetectorCase.setUp(self)
        self.corr = RecordingCorroborator()
        self.mail = MailDetector(make_config(), self.blocker, self.fx.db,
                                 self.fx.whitelist, corroborator=self.corr)


class TestPostfixGenuine(MailCase):
    FAIL = SMTPD + 'warning: unknown[198.51.100.9]: SASL LOGIN authentication failed: UGFzc3dvcmQ6'

    def test_ten_sasl_failures_block_the_client(self):
        for _ in range(9):
            self.mail.process_line(self.FAIL)
        self.assertEqual(self.blocked(), [])
        self.mail.process_line(self.FAIL)
        self.assertEqual(self.blocked(), [ATTACKER])

    def test_failure_from_a_client_with_reverse_dns(self):
        self.assertEqual(
            parse_smtpd_auth_failure('warning: mx.example.net[198.51.100.9]: SASL PLAIN '
                                     'authentication failed: authentication failure'),
            (ATTACKER, ''))

    def test_postfix_3_8_failure_names_the_account(self):
        self.mail.process_line(self.FAIL + ', sasl_username=alice@example.com')
        self.assertEqual(self.corr.failures, ['alice@example.com'])

    def test_submission_and_smtps_instances(self):
        for tag in ('postfix/submission/smtpd[5]', 'postfix/smtps/smtpd[5]',
                    'postfix-out/smtpd[5]'):
            self.mail.process_line('Nov 18 10:00:00 mail {t}: ABCDEF012345: client='
                                   'host.example.net[192.0.2.20], sasl_method=PLAIN, '
                                   'sasl_username=erin@example.com'.format(t=tag))
        self.assertEqual(self.auth_rows(), [('192.0.2.20', 'smtp', 'erin@example.com')] * 3)

    def test_sasl_sender_does_not_leak_into_the_user_name(self):
        self.assertEqual(
            parse_smtpd_auth_success('ABCDEF012345: client=unknown[192.0.2.20], '
                                     'sasl_method=LOGIN, sasl_username=erin@example.com, '
                                     'sasl_sender=other@example.com'),
            ('ABCDEF012345', '192.0.2.20', 'erin@example.com'))

    def test_client_port_logging(self):
        self.assertEqual(
            parse_smtpd_auth_success('ABCDEF012345: client=unknown[192.0.2.20]:51234, '
                                     'sasl_method=LOGIN, sasl_username=erin@example.com'),
            ('ABCDEF012345', '192.0.2.20', 'erin@example.com'))

    def test_our_own_relay_login_failing_is_not_an_attack(self):
        # The outbound smtp client, not smtpd: the bracketed address is the
        # relay we tried to log in TO.
        line = ('Nov 18 10:00:00 mail postfix/smtp[88]: ABCDEF012345: SASL authentication '
                'failed; server relay.example.net[203.0.113.7] said: 535 denied')
        for _ in range(20):
            self.mail.process_line(line)
        self.assertEqual(self.blocked(), [])


class TestPostfixForgery(MailCase):
    # What smtpd writes for a refused RCPT: the HELO argument and the envelope
    # sender are the client's, spaces and all.
    REJECT = ('Nov 18 10:00:00 mail postfix/smtpd[2211]: NOQUEUE: reject: RCPT from '
              '{client}: 554 5.7.1 <x@example.net>: Relay access denied; '
              'from=<{sender}> to=<x@example.net> proto=ESMTP helo=<{helo}>')

    def test_helo_cannot_fake_a_successful_login(self):
        self.mail.process_line(self.REJECT.format(
            client='unknown[198.51.100.9]', sender='a@example.org',
            helo='sasl_username=alice@example.com sasl_method=PLAIN client=x[198.51.100.9]'))
        self.assertEqual(self.auth_rows(), [])
        self.assertFalse(self.fx.db.is_ip_authenticated(ATTACKER, 86400))

    def test_helo_cannot_fake_failures_for_someone_else(self):
        line = self.REJECT.format(
            client='mx.example.org[198.51.100.9]', sender='a@example.org',
            helo='authentication failed unknown[203.0.113.7]')
        for _ in range(30):
            self.mail.process_line(line)
        self.assertEqual(self.blocked(), [])
        self.assertEqual(self.corr.failures, [])

    def test_sender_cannot_fake_dovecot_failures(self):
        line = self.REJECT.format(
            client='mx.example.org[198.51.100.9]',
            sender='imap-login: x (auth failed): user=<a>, rip=203.0.113.7,',
            helo='mx.example.org')
        for _ in range(30):
            self.mail.process_line(line)
        self.assertEqual(self.blocked(), [])

    def test_submission_queue_id_needs_the_real_message(self):
        self.assertEqual(parse_submission(self.REJECT.format(
            client='unknown[198.51.100.9]', sender='a@example.org',
            helo='x]: ABCDEF012345: client=x[198.51.100.9], sasl_method=PLAIN, '
                 'sasl_username=alice@example.com')), '')

    def test_sender_cannot_shrink_its_own_recipient_count(self):
        line = ('Nov 18 10:00:00 mail postfix/qmgr[31]: ABCDEF012345: '
                'from=<"a>, size=1, nrcpt=1 (queue active)"@example.org>, '
                'size=80933, nrcpt=500 (queue active)')
        self.assertEqual(parse_qmgr(line), ('ABCDEF012345', 80933, 500))


# ----------------------------------------------------------------------
# Dovecot
# ----------------------------------------------------------------------
class TestDovecot(MailCase):
    FAIL = (DOVECOT + 'imap-login: Disconnected (auth failed, 1 attempts in 2 secs): '
            'user=<{user}>, method=PLAIN, rip=198.51.100.9, lip=192.0.2.1, TLS, '
            'session=<q1w2e3r4>')

    def test_ten_failures_block_the_client(self):
        for _ in range(10):
            self.mail.process_line(self.FAIL.format(user='alice@example.com'))
        self.assertEqual(self.blocked(), [ATTACKER])
        self.assertEqual(self.corr.failures, ['alice@example.com'] * 10)

    def test_other_wordings_of_a_failed_login(self):
        for head in ('Aborted login (auth failed, 2 attempts in 4 secs)',
                     'Disconnected: Connection closed (auth failed, 1 attempts in 0 secs)',
                     'Info: Disconnected (auth failed, 1 attempts in 2 secs)',
                     'Login aborted: Connection closed (auth failed, 1 attempts in 2 secs) '
                     '(auth_failed)'):
            event = parse_dovecot_login(
                'pop3-login: ' + head + ': user=<bob@example.net>, method=PLAIN, '
                'rip=198.51.100.9, lip=192.0.2.1, session=<zz>')
            self.assertEqual((event.kind, event.proc, event.ip, event.username),
                             (DOVECOT_AUTH_FAILED, 'pop3-login', ATTACKER, 'bob@example.net'))

    def test_successful_login_is_recorded(self):
        self.mail.process_line('Nov 18 10:00:00 mail dovecot[812]: imap-login: Login: '
                               'user=<alice@example.com>, method=PLAIN, rip=192.0.2.30, '
                               'lip=192.0.2.1, mpid=4321, TLS, session=<abc>')
        self.mail.process_line(DOVECOT + 'pop3-login: Login: user=<bob@example.net>, '
                               'rip=192.0.2.31, lip=192.0.2.1')
        self.assertEqual(self.auth_rows(), [('192.0.2.30', 'imap', 'alice@example.com'),
                                            ('192.0.2.31', 'pop3', 'bob@example.net')])

    def test_no_auth_attempt_is_not_a_failure(self):
        for _ in range(30):
            self.mail.process_line(DOVECOT + 'imap-login: Disconnected (no auth attempts in '
                                   '0 secs): user=<>, rip=198.51.100.9, lip=192.0.2.1')
        self.assertEqual(self.blocked(), [])

    def test_user_name_cannot_move_the_failure_to_another_address(self):
        # Only reachable where auth_username_chars has been relaxed; with the
        # default Dovecot logs user=<> for a name like this.
        line = self.FAIL.format(user='x>, method=PLAIN, rip=203.0.113.7, lip=192.0.2.1, y')
        for _ in range(10):
            self.mail.process_line(line)
        self.assertEqual(self.blocked(), [ATTACKER])

    def test_user_name_cannot_turn_a_failure_into_a_login(self):
        self.mail.process_line(self.FAIL.format(
            user='x>, rip=203.0.113.7 imap-login: Login: user=<alice@example.com'))
        self.assertEqual(self.auth_rows(), [])
        event = parse_dovecot_login('imap-login: Login: user=<a>, rip=192.0.2.9, lip=192.0.2.1')
        self.assertEqual(event.kind, DOVECOT_LOGIN)


# ----------------------------------------------------------------------
# Roundcube
# ----------------------------------------------------------------------
class TestRoundcube(DetectorCase):
    FAIL = RC + 'IMAP Error: Login failed for {user} against localhost from {src}. ' \
                'AUTHENTICATIONFAILED Authentication failed. in /var/www/roundcube/' \
                'program/lib/Roundcube/rcube_imap.php on line 211 (POST /?_task=login&_action=login)'

    def setUp(self):
        DetectorCase.setUp(self)
        self.corr = RecordingCorroborator()
        self.rc = RoundcubeDetector(make_config(), self.blocker, self.fx.db,
                                    self.fx.whitelist, corroborator=self.corr)

    def feed(self, line, times=10):
        for _ in range(times):
            self.rc.process_line(line)

    def test_ten_failures_block_the_client(self):
        self.feed(self.FAIL.format(user='alice@example.com', src=ATTACKER))
        self.assertEqual(self.blocked(), [ATTACKER])
        self.assertEqual(self.corr.failures, ['alice@example.com'] * 10)

    def test_line_without_a_session_token(self):
        self.assertEqual(
            parse_login_failure('[18-Nov-2026 10:00:00 +0000]: IMAP Error: Login failed for '
                                'bob@example.net against mail.example.net from 198.51.100.9. x'),
            ('bob@example.net', ATTACKER))

    def test_forwarded_header_is_not_the_source(self):
        self.feed(self.FAIL.format(user='alice@example.com',
                                   src='198.51.100.9(X-Forwarded-For: 203.0.113.7)'))
        self.assertEqual(self.blocked(), [ATTACKER])

    def test_user_name_cannot_name_another_address(self):
        self.feed(self.FAIL.format(user='x against y from 203.0.113.7. z', src=ATTACKER), 30)
        self.assertEqual(self.blocked(), [])

    def test_forwarded_header_cannot_name_another_address(self):
        self.feed(self.FAIL.format(
            user='alice@example.com',
            src='198.51.100.9(X-Forwarded-For: x against y from 203.0.113.7. z)'), 30)
        self.assertEqual(self.blocked(), [])
        self.assertEqual(self.corr.failures, [])

    def test_repeating_the_same_address_is_not_ambiguous(self):
        self.feed(self.FAIL.format(user='x against y from 198.51.100.9. z', src=ATTACKER))
        self.assertEqual(self.blocked(), [ATTACKER])

    def test_the_phrase_inside_another_record_is_ignored(self):
        self.feed('[18-Nov-2026 10:00:00 +0000]: <abcd1234> PHP Error: bad input "IMAP Error: '
                  'Login failed for a against b from 203.0.113.7. " in /x.php', 30)
        self.assertEqual(self.blocked(), [])

    def test_long_account_names_keep_their_full_key(self):
        name = ('a' * 80) + '@example.com'
        self.feed(self.FAIL.format(user=name, src=ATTACKER), 1)
        self.assertEqual(self.corr.failures, [name])


# ----------------------------------------------------------------------
# Shapes other installs write (found in review, not on the fleet)
# ----------------------------------------------------------------------
class TestOtherInstalls(DetectorCase):
    def test_preauth_suffix_is_tolerated(self):
        self.assertEqual(parse_sshd('Invalid user a from 192.0.2.1 port 2 [preauth]').kind,
                         SSH_INVALID_USER)
        self.assertEqual(
            parse_sshd('Failed password for a from 192.0.2.1 port 2 ssh2 [preauth]').kind,
            SSH_FAILED_PASSWORD)
        # ...but it is a fixed suffix, not a place for more text.
        self.assertIsNone(parse_sshd('Invalid user a from 192.0.2.1 port 2 [preauth] x'))

    def test_renamed_postfix_instance(self):
        mail = MailDetector(make_config(), self.blocker, self.fx.db, self.fx.whitelist)
        mail.process_line('Nov 18 10:00:00 mail mta-in/smtpd[5]: ABCDEF012345: client='
                          'unknown[192.0.2.20], sasl_method=PLAIN, '
                          'sasl_username=erin@example.com')
        self.assertEqual(self.auth_rows(), [('192.0.2.20', 'smtp', 'erin@example.com')])
        # A bare `smtpd` tag is not Postfix's shape.
        mail.process_line('Nov 18 10:00:00 mail smtpd[5]: ABCDEF012346: client='
                          'unknown[192.0.2.21], sasl_method=PLAIN, '
                          'sasl_username=erin@example.com')
        self.assertEqual(len(self.auth_rows()), 1)

    def test_dovecot_extra_bracketed_field_does_not_pollute_the_account(self):
        event = parse_dovecot_login('imap-login: Login: user=<alice@example.com>, '
                                    'orig_user=<al>, method=PLAIN, rip=192.0.2.30, '
                                    'lip=192.0.2.1')
        self.assertEqual((event.ip, event.username), ('192.0.2.30', 'alice@example.com'))

    def test_trimming_the_account_never_moves_the_address(self):
        event = parse_dovecot_login(
            'imap-login: Disconnected (auth failed, 1 attempts in 2 secs): '
            'user=<x>, method=PLAIN, rip=203.0.113.7, lip=192.0.2.1, y>, method=PLAIN, '
            'rip=198.51.100.9, lip=192.0.2.1, session=<zz>')
        self.assertEqual((event.ip, event.username), (ATTACKER, 'x'))

    def test_roundcube_under_the_syslog_driver(self):
        line = ('Nov 18 10:00:00 mail roundcube[77]: <abcd1234> IMAP Error: Login failed '
                'for alice@example.com against localhost from 198.51.100.9. AUTHENTICATIONFAILED')
        self.assertEqual(parse_login_failure(line), ('alice@example.com', ATTACKER))
        # Another program quoting the same words is not Roundcube.
        self.assertIsNone(parse_login_failure(line.replace('roundcube[77]', 'php-fpm[77]')))

    def test_backfill_helpers_ignore_a_trailing_newline(self):
        line = ('Nov 18 10:00:00 mail postfix/qmgr[31]: ABCDEF012345: from=<a@example.org>, '
                'size=10, nrcpt=2 (queue active)\n')
        self.assertEqual(parse_qmgr(line), ('ABCDEF012345', 10, 2))


if __name__ == '__main__':
    unittest.main()
