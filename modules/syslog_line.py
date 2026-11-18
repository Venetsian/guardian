"""Syslog framing and anchored message parsers for mail and SSH logs (v1.7.20).

Why this module exists
----------------------
Until v1.7.19 the mail and SSH detectors looked for a marker substring
anywhere in a line ('Invalid user', 'Accepted password', 'sasl_method=',
'auth failed') and then took the FIRST address-shaped token they could find.
Both halves were wrong. A log line is mostly written by the daemon, but parts
of it are written by whoever is on the other end of the socket:

  * sshd logs a client's bad protocol banner verbatim, so one TCP connection
    could put `Accepted password for x from <ip>` or `Invalid user x from
    <ip>` into /var/log/secure;
  * sshd logs the user name the client asked for, and a name may contain
    ` from <ip>`;
  * Postfix logs the client's HELO/EHLO argument and envelope addresses.

So a remote, unauthenticated client could get any address blocked, mark its
own address as "authenticated", or fake enough logins to trip the compromise
response for someone else's mailbox.

The rules that close it, applied by every parser below:

  1. The line must be a syslog record, and the program tag must be the daemon
     that really writes that message (sshd, postfix/.../smtpd, dovecot).
  2. The message is matched from its first character. The daemon writes the
     start of a message; the client only ever supplies text further in.
  3. Where a client-supplied field sits BEFORE the address the daemon appends
     (sshd's user name, Dovecot's user=<...>), that field is matched greedily
     and the address is taken from the daemon's own trailing fields.

What this does NOT cover: a local user can still call syslog(3) with any tag
and message. Nothing that reads /var/log/secure or /var/log/maillog can tell
such a line from a real one; that needs journald's trusted fields.

Python 3.6 compatible. No imports from detectors/ (tools and modules use it).
"""

import logging
import re
import time

from collections import namedtuple


# ASCII digits only: in a str pattern `\d` also matches other Unicode digits.
IPV4 = r'(?:[0-9]{1,3}\.){3}[0-9]{1,3}'

SyslogLine = namedtuple('SyslogLine', ['tag', 'pid', 'msg'])

# `Nov  8 10:00:00 host tag[123]: message`        (rsyslog traditional)
# `2026-11-08T10:00:00.123456+02:00 host tag[123]: message`   (RFC 3339)
#
# The position of the tag is fixed by the two fields before it, so text later
# in the line that looks like ` sshd[1]: ...` cannot be taken for the header.
_HEADER_RE = re.compile(
    r'^(?:[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2}'
    r'|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+(?:Z|[+-][0-9]{2}:?[0-9]{2})?)'
    r' \S+'
    r' (?P<tag>[^\s\[\]:]+)(?:\[(?P<pid>[0-9]+)\])?:'
    r' ?(?P<msg>.*)$'
)


def parse_syslog(line):
    """Split a syslog record into SyslogLine(tag, pid, msg), or None."""
    if not line:
        return None
    match = _HEADER_RE.match(line)
    if not match:
        return None
    return SyslogLine(match.group('tag'), match.group('pid') or '',
                      match.group('msg'))


# ---------------------------------------------------------------------------
# Program tags
# ---------------------------------------------------------------------------

# OpenSSH 9.8 split the per-connection work out of sshd; its messages now come
# from sshd-session (and sshd-auth from 10.0).
SSHD_TAGS = frozenset(['sshd', 'sshd-session', 'sshd-auth'])


def is_sshd(tag):
    return tag in SSHD_TAGS


def is_postfix(tag, daemon):
    """postfix/smtpd, postfix/submission/smtpd, postfix-out/smtpd, ...

    Postfix tags its lines `<syslog_name>/[<service>/]<daemon>`. syslog_name
    is `postfix` unless the operator renamed the instance, so only the shape
    and the daemon are checked. No other mail program logs under a `x/smtpd`
    tag, and a remote client cannot choose the tag at all.
    """
    parts = tag.split('/')
    return len(parts) >= 2 and bool(parts[0]) and parts[-1] == daemon


def is_dovecot(tag):
    return tag == 'dovecot' or tag.startswith('dovecot-')


# ---------------------------------------------------------------------------
# sshd messages
# ---------------------------------------------------------------------------
# sshd writes `<fixed text> <user> from <addr> port <n>`. The user name is the
# client's and may hold spaces and its own " from 203.0.113.7", so it is
# matched greedily and the address is the one sshd appended at the end.

_SSH_INVALID_RE = re.compile(
    r'^Invalid user (?P<user>.*) from (?P<ip>' + IPV4 + r')(?: port [0-9]+)?'
    r'(?: \[preauth\])?$'
)
_SSH_FAILED_RE = re.compile(
    r'^Failed password for (?P<invalid>invalid user )?(?P<user>.*)'
    r' from (?P<ip>' + IPV4 + r') port [0-9]+(?: ssh[0-9]?)?(?: \[preauth\])?$'
)
# The user here is an existing account, so no greedy match is needed. A
# publickey line ends `ssh2: ED25519 SHA256:...`.
_SSH_ACCEPTED_RE = re.compile(
    r'^Accepted (?:password|publickey) for (?P<user>\S+)'
    r' from (?P<ip>' + IPV4 + r') port [0-9]+(?: ssh[0-9]?)?(?:: .*)?$'
)

SshEvent = namedtuple('SshEvent', ['kind', 'ip', 'username'])

SSH_INVALID_USER = 'invalid_user'
SSH_FAILED_PASSWORD = 'failed_password'
SSH_ACCEPTED = 'accepted'


def parse_sshd(msg):
    """Classify one sshd message. Returns SshEvent or None.

    `Failed password for invalid user ...` is reported as SSH_INVALID_USER:
    the detector has always treated both spellings of an unknown account the
    same way.
    """
    match = _SSH_INVALID_RE.match(msg)
    if match:
        return SshEvent(SSH_INVALID_USER, match.group('ip'), match.group('user'))

    match = _SSH_FAILED_RE.match(msg)
    if match:
        kind = SSH_INVALID_USER if match.group('invalid') else SSH_FAILED_PASSWORD
        return SshEvent(kind, match.group('ip'), match.group('user'))

    match = _SSH_ACCEPTED_RE.match(msg)
    if match:
        return SshEvent(SSH_ACCEPTED, match.group('ip'), match.group('user'))

    return None


# ---------------------------------------------------------------------------
# Postfix messages
# ---------------------------------------------------------------------------

_QUEUE_ID = r'[0-9A-Za-z]{4,24}'

# Postfix's placeholder when no queue file was ever created (rejects, most
# NOQUEUE lines). It is alphanumeric and sits in the queue-ID position.
NOT_A_QUEUE_ID = frozenset(['NOQUEUE'])

# `warning: unknown[198.51.100.9]: SASL LOGIN authentication failed: UGFz...`
# Postfix 3.8+ appends `, sasl_username=<what the client tried>`.
_SMTPD_FAIL_RE = re.compile(
    r'^warning: [^\s\[\]]+\[(?P<ip>' + IPV4 + r')\](?::[0-9]+)?:'
    r' SASL \S+ authentication failed(?P<rest>.*)$'
)
_SASL_USERNAME_MARK = ', sasl_username='

# `0F5B86C403F7: client=host[198.51.100.20], sasl_method=PLAIN,
#  sasl_username=erin@example.com[, sasl_sender=...]`
#
# Postfix writes sasl_method= only after SASL has succeeded. A reject line
# that carries the same words inside helo=<...> starts with `NOQUEUE: reject:`
# and cannot match from the first character.
_SMTPD_AUTH_RE = re.compile(
    r'^(?P<qid>' + _QUEUE_ID + r'): client=[^\s\[\],]+\[(?P<ip>' + IPV4 + r')\]'
    r'(?::[0-9]+)?, sasl_method=[^,\s]+, sasl_username=(?P<user>[^,\s]+)'
    r'(?:,.*)?$'
)

# `4BAFB6C403F3: from=<sender>, size=80933, nrcpt=1 (queue active)`
# The sender is the client's; size and nrcpt are read from the END of the
# line so an address like <"a>, size=1, nrcpt=1 (queue active)"@x> cannot
# stand in for them.
_QMGR_RE = re.compile(
    r'^(?P<qid>' + _QUEUE_ID + r'): from=<.*>, size=(?P<size>[0-9]+),'
    r' nrcpt=(?P<nrcpt>[0-9]+) \(queue [a-z]+\)$'
)


def parse_smtpd_auth_failure(msg):
    """(ip, username) for a failed SASL login, or None. username may be ''."""
    match = _SMTPD_FAIL_RE.match(msg)
    if not match:
        return None
    username = ''
    rest = match.group('rest')
    pos = rest.rfind(_SASL_USERNAME_MARK)
    if pos >= 0:
        tail = rest[pos + len(_SASL_USERNAME_MARK):].split()
        if tail:
            username = tail[0]
    return (match.group('ip'), username)


def parse_smtpd_auth_success(msg):
    """(queue_id, ip, username) for an authenticated submission, or None.

    queue_id is '' when Postfix logged NOQUEUE.
    """
    match = _SMTPD_AUTH_RE.match(msg)
    if not match:
        return None
    qid = match.group('qid')
    if qid in NOT_A_QUEUE_ID:
        qid = ''
    return (qid, match.group('ip'), match.group('user'))


def parse_qmgr_active(msg):
    """(queue_id, size_bytes, nrcpt) from a qmgr queue line, or None."""
    match = _QMGR_RE.match(msg)
    if not match:
        return None
    qid = match.group('qid')
    if qid in NOT_A_QUEUE_ID:
        return None
    try:
        return (qid, int(match.group('size')), int(match.group('nrcpt')))
    except (TypeError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Dovecot login messages
# ---------------------------------------------------------------------------
# `imap-login: Login: user=<alice@example.com>, method=PLAIN, rip=..., lip=...`
# `imap-login: Disconnected (auth failed, 1 attempts in 2 secs): user=<...>,
#  method=PLAIN, rip=..., lip=..., TLS, session=<...>`
#
# Everything up to the first `: user=<` is Dovecot's own text. user=<...> is
# the client's when the login failed (and when auth_username_chars is
# relaxed it can hold anything), so it is matched greedily: the rip= taken is
# the last one that follows a closing `>`, which is the one Dovecot wrote.
# Assumes the default login_log_format_elements order (user, then rip).

_DOVECOT_PROC_RE = re.compile(r'^(?P<proc>[a-z0-9]+-login): (?:Info: )?(?P<rest>.*)$')
_DOVECOT_USER_MARK = ': user=<'
_DOVECOT_FIELDS_RE = re.compile(
    r'^(?P<user>.*)>(?:, [a-z_]+=[^,\s<>]*)*?, rip=(?P<ip>' + IPV4 + r')(?:,|$)'
)
# A customised format can put another bracketed field between the two
# (`user=<a>, orig_user=<b>, rip=...`). The greedy match above then returns
# `a>, orig_user=<b` as the name. Cutting the NAME at the first `>, key=` is
# safe: it never changes which rip= was taken, and no real account name
# contains that sequence.
_DOVECOT_USER_END_RE = re.compile(r'>, [a-z_]+=')

DovecotEvent = namedtuple('DovecotEvent', ['kind', 'proc', 'ip', 'username'])

DOVECOT_LOGIN = 'login'
DOVECOT_AUTH_FAILED = 'auth_failed'


def parse_dovecot_login(msg):
    """Classify a Dovecot *-login message. Returns DovecotEvent or None."""
    match = _DOVECOT_PROC_RE.match(msg)
    if not match:
        return None
    head, mark, tail = match.group('rest').partition(_DOVECOT_USER_MARK)
    if not mark:
        return None

    if head == 'Login':
        kind = DOVECOT_LOGIN
    elif 'auth failed' in head:
        kind = DOVECOT_AUTH_FAILED
    else:
        return None

    fields = _DOVECOT_FIELDS_RE.match(tail)
    if not fields:
        return None
    username = _DOVECOT_USER_END_RE.split(fields.group('user'), 1)[0]
    return DovecotEvent(kind, match.group('proc'), fields.group('ip'), username)


# ---------------------------------------------------------------------------
# "Is this log still in a shape we can read?"
# ---------------------------------------------------------------------------

class FramingWatch(object):
    """Notices when a log stops looking like syslog.

    The parsers above ignore a line whose header they do not recognise. On a
    host with an unusual rsyslog template that would mean a detector that
    runs, reports healthy and sees nothing. After `limit` unreadable lines in
    a row this logs an error and calls `notify` (once, then again only after
    the log has become readable and gone bad a second time).
    """

    def __init__(self, what, logger_name, notify=None, limit=200):
        self.what = what
        self.limit = limit
        self.notify = notify
        self._logger = logging.getLogger(logger_name)
        self._misses = 0
        self._reported = False

    def hit(self):
        self._misses = 0
        self._reported = False

    def miss(self, line):
        self._misses += 1
        if self._reported or self._misses < self.limit:
            return
        self._reported = True
        self._logger.error(
            "%d consecutive lines of the %s do not look like syslog "
            "('Mon DD HH:MM:SS host tag[pid]: message' or an RFC 3339 "
            "timestamp). Detection on this log is NOT running. Line starts: %r",
            self._misses, self.what, line[:60]
        )
        if self.notify:
            try:
                self.notify(
                    "⚠️ <b>WP-Guardian — unreadable log format</b>\n"
                    "{n} consecutive lines of the {w} do not look like "
                    "syslog, so detection on that log is NOT running.\n"
                    "Check the rsyslog template on this host; see "
                    "guardian.log for a sample ({t}).".format(
                        n=self._misses, w=self.what,
                        t=time.strftime('%Y-%m-%d %H:%M')),
                    priority='HIGH'
                )
            except Exception as e:
                self._logger.debug("framing alert failed: %s", e)
