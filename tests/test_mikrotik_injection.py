"""v1.7.20: nothing a remote client chose may reach RouterOS as syntax.

The backend sends one console line over ssh and RouterOS runs it as a script.
The block reason used to be pasted into comment="..." unchanged, and it holds
the SSH user name, the Roundcube user name or the request path. These tests
drive the real detector -> Blocker -> MikroTikBackend path with the ssh call
replaced by a recorder.

RFC 5737 addresses only: the repo is public.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fakes_enforcement import DBFixture, make_config  # noqa: E402
from backends.mikrotik import (  # noqa: E402
    MikroTikBackend, ros_text, ros_is_ip, ros_is_cidr, ros_is_time,
)
from detectors.ssh import SSHDetector  # noqa: E402
from detectors.web import WebDetector  # noqa: E402


def make_backend(sent):
    """A MikroTikBackend that records commands instead of opening ssh."""
    mk = object.__new__(MikroTikBackend)
    mk.list_tier1, mk.list_tier2 = 'wp-block-24h', 'wp-block-30d'
    mk.list_tier3, mk.list_cidr = 'wp-block-permanent', 'wp-block-cidr'
    mk.friendly_list = 'friendly'
    mk._friendly_ips = set()
    mk.tier1_timeout, mk.tier2_timeout = '24h', '30d'

    def fake_ssh(command, timeout=10):
        sent.append(command)
        return '0'

    mk._ssh_command = fake_ssh
    return mk


def adds(sent):
    return [c for c in sent if ' add list=' in c]


class TestRosHelpers(unittest.TestCase):
    def test_text_keeps_ordinary_reasons_readable(self):
        self.assertEqual(ros_text('SSH brute force (3 in 300s)'), 'SSH brute force (3 in 300s)')
        self.assertEqual(ros_text('Tripwire: /wp-content/x.php'), 'Tripwire: /wp-content/x.php')

    def test_text_drops_everything_the_parser_reads(self):
        for ch in '"\\$;[]{}#`\'\r\n\t<>|&!?*%':
            self.assertNotIn(ch, ros_text('a' + ch + 'b'), repr(ch))
        self.assertEqual(ros_text('x";/system/reboot;#'), 'x__/system/reboot__')
        self.assertEqual(ros_text(u'caf\u00e9 \u0661'), 'caf_ _')

    def test_text_is_bounded(self):
        self.assertEqual(len(ros_text('a' * 5000)), 200)

    def test_address_checks_are_whole_string(self):
        self.assertTrue(ros_is_ip('192.0.2.1'))
        for bad in ('192.0.2.1\n', '192.0.2.1"', ' 192.0.2.1', '192.0.2', '2001:db8::1',
                    u'192.0.2.\u0661', '', None, '192.0.2.1;/system/reboot'):
            self.assertFalse(ros_is_ip(bad), repr(bad))
        self.assertTrue(ros_is_cidr('192.0.2.0/24'))
        for bad in ('192.0.2.0', '192.0.2.0/24\n', '192.0.2.0/24"', '192.0.2.0/x', None):
            self.assertFalse(ros_is_cidr(bad), repr(bad))

    def test_time_values(self):
        for ok in ('24h', '30d', '1w2d', '1d00:00:00'):
            self.assertTrue(ros_is_time(ok), ok)
        for bad in ('', '30d comment=x', '30d;', '30d"', '1 d', None):
            self.assertFalse(ros_is_time(bad), repr(bad))


class TestBackendRefusesMalformedInput(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.mk = make_backend(self.sent)

    def test_block_and_unblock_send_nothing_for_a_bad_address(self):
        bad = '192.0.2.1" comment="x";/system/reboot;#'
        self.assertFalse(self.mk.block(bad, 1, 'r'))
        self.assertFalse(self.mk.unblock(bad))
        self.assertFalse(self.mk.is_blocked(bad))
        self.assertEqual(self.sent, [])

    def test_cidr_calls_send_nothing_for_a_bad_subnet_or_duration(self):
        self.assertFalse(self.mk.block_cidr('192.0.2.0/24";/system/reboot', 'r'))
        self.assertFalse(self.mk.block_cidr('192.0.2.0/24', 'r', duration='30d;/system/reboot'))
        self.assertFalse(self.mk.unblock_cidr('192.0.2.0/24" x'))
        self.assertFalse(self.mk.is_cidr_blocked('192.0.2.0/24" x'))
        self.assertEqual(self.sent, [])

    def test_a_bad_tier_duration_in_the_config_refuses_the_block(self):
        self.mk.tier1_timeout = '24h comment=x'
        self.assertFalse(self.mk.block('192.0.2.1', 1, 'r'))
        self.assertEqual(adds(self.sent), [])

    def test_ordinary_calls_are_unchanged(self):
        self.assertTrue(self.mk.block('192.0.2.1', 1, 'SSH brute force (3 in 300s)', 'ssh'))
        self.assertTrue(self.mk.block('192.0.2.2', 3, 'manual block via cli', 'manual'))
        self.assertTrue(self.mk.block_cidr('192.0.2.0/24', '5 IPs blocked', 'web', '30d'))
        self.assertTrue(self.mk.block_cidr('198.51.100.0/24', 'manual', 'manual', 'permanent'))
        cmds = adds(self.sent)
        self.assertTrue(cmds[0].startswith(
            '/ip firewall address-list add list="wp-block-24h" address="192.0.2.1" '
            'timeout=24h comment="WPG-ssh: SSH brute force (3 in 300s) ['))
        self.assertIn('list="wp-block-permanent" address="192.0.2.2"  comment="WPG-manual:',
                      cmds[1])
        self.assertIn('address="192.0.2.0/24" timeout=30d comment="WPG-CIDR-web: 5 IPs blocked [',
                      cmds[2])
        self.assertNotIn('timeout=', cmds[3])


class TestEndToEnd(unittest.TestCase):
    """Attacker text travels detector -> Blocker -> backend and stays text."""

    def setUp(self):
        self.fx = DBFixture()
        self.addCleanup(self.fx.close)
        self.sent = []
        self.blocker = self.fx.blocker(firewall=make_backend(self.sent))

    def assert_one_inert_command(self):
        cmds = adds(self.sent)
        self.assertEqual(len(cmds), 1, cmds)
        cmd = cmds[0]
        # list="..." address="..." comment="..." and nothing else quoted
        self.assertEqual(cmd.count('"'), 6, cmd)
        self.assertTrue(cmd.endswith('"'), cmd)
        for ch in ';$\\#`\n\r':
            self.assertNotIn(ch, cmd, repr(ch))
        inside = cmd.split('comment="', 1)[1][:-1]
        self.assertNotIn('"', inside)
        return cmd

    def test_ssh_user_name(self):
        ssh = SSHDetector(make_config(), self.blocker, self.fx.db, self.fx.whitelist)
        ssh.process_line('Nov 18 10:00:00 srv sshd[6000]: Invalid user x";/system/reboot;# '
                         'from 198.51.100.9 port 51000')
        cmd = self.assert_one_inert_command()
        self.assertIn('address="198.51.100.9"', cmd)
        self.assertIn('SSH invalid user: x__/system/reboot__', cmd)

    def test_ssh_user_name_with_substitution_and_spaces(self):
        ssh = SSHDetector(make_config(), self.blocker, self.fx.db, self.fx.whitelist)
        ssh.process_line('Nov 18 10:00:00 srv sshd[6000]: Invalid user a $[/system reboot] '
                         '"; /user add name=x group=full; :put " from 198.51.100.9 port 51000')
        self.assert_one_inert_command()

    def test_request_path(self):
        web = WebDetector(make_config(), self.blocker, self.fx.db, set(), self.fx.whitelist)
        web.process_line('198.51.100.9 - - [18/Nov/2026:10:00:00 +0000] '
                         '"GET /wp-content/uploads/a";/system/reboot;#.php HTTP/1.1" 404 0 '
                         '"-" "curl/8.0"')
        cmd = self.assert_one_inert_command()
        self.assertIn('address="198.51.100.9"', cmd)


if __name__ == '__main__':
    unittest.main()
