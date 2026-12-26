"""Alert notifications: generic webhooks, Slack, Discord, Telegram, ntfy and email.

Channels are configured with environment variables (or ``notify:`` in netmon.yaml) and alerts are
dispatched asynchronously from a bounded queue so capture never blocks on the network.
"""
import logging
import queue
import smtplib
import threading
import time
from email.message import EmailMessage

import requests

from netmon import config

log = logging.getLogger('netmon.notify')

SEVERITY_EMOJI = {'critical': '🚨', 'high': '🔴', 'medium': '🟠', 'low': '🟡', 'info': 'ℹ️'}
SEVERITY_RANK = {'info': 0, 'low': 1, 'medium': 2, 'high': 3, 'critical': 4}


def format_alert_text(alert):
    """Plain-text / Markdown-friendly alert summary used by every channel."""
    sev = str(alert.get('severity', 'medium')).lower()
    emoji = SEVERITY_EMOJI.get(sev, '⚠️')
    mitre = alert.get('mitre') or []
    tech = ', '.join(f"{t.get('id', '')} {t.get('technique', '')}".strip() for t in mitre if isinstance(t, dict))
    lines = [
        f"{emoji} [{sev.upper()}] {alert.get('title') or alert.get('type', 'Alert')}",
        alert.get('message', ''),
    ]
    flow = ' -> '.join(x for x in (alert.get('src'), alert.get('dst')) if x)
    if flow:
        lines.append(f"Flow: {flow}")
    if alert.get('rule_id'):
        lines.append(f"Rule: {alert['rule_id']}" + (f" | MITRE: {tech}" if tech else ''))
    if alert.get('timestamp'):
        lines.append(f"Time: {alert['timestamp']}")
    if alert.get('remediation'):
        lines.append(f"Remediation: {alert['remediation']}")
    return '\n'.join(line for line in lines if line)


class Channel:
    kind = 'generic'

    def __init__(self, name=None):
        self.name = name or self.kind

    def info(self):
        return {'name': self.name, 'kind': self.kind}

    def send(self, alert, text):
        raise NotImplementedError


class WebhookChannel(Channel):
    kind = 'webhook'

    def __init__(self, url, name=None):
        super().__init__(name or 'webhook')
        self.url = url

    def send(self, alert, text):
        r = requests.post(self.url, json={'text': text, 'alert': alert}, timeout=5)
        r.raise_for_status()
        return True


class SlackChannel(Channel):
    kind = 'slack'

    def __init__(self, url, name=None):
        super().__init__(name or 'slack')
        self.url = url

    def send(self, alert, text):
        r = requests.post(self.url, json={'text': text}, timeout=5)
        r.raise_for_status()
        return True


class DiscordChannel(Channel):
    kind = 'discord'

    def __init__(self, url, name=None):
        super().__init__(name or 'discord')
        self.url = url

    def send(self, alert, text):
        r = requests.post(self.url, json={'content': text[:1900]}, timeout=5)
        r.raise_for_status()
        return True


class TelegramChannel(Channel):
    kind = 'telegram'

    def __init__(self, token, chat_id, name=None):
        super().__init__(name or 'telegram')
        self.token = token
        self.chat_id = chat_id

    def send(self, alert, text):
        url = f'https://api.telegram.org/bot{self.token}/sendMessage'
        r = requests.post(url, data={'chat_id': self.chat_id, 'text': text[:4000],
                                     'disable_web_page_preview': 'true'}, timeout=5)
        r.raise_for_status()
        return True


class NtfyChannel(Channel):
    kind = 'ntfy'

    def __init__(self, url, name=None):
        super().__init__(name or 'ntfy')
        self.url = url

    def send(self, alert, text):
        sev = str(alert.get('severity', 'medium')).lower()
        priority = {'critical': '5', 'high': '4', 'medium': '3', 'low': '2', 'info': '1'}.get(sev, '3')
        title = (alert.get('title') or alert.get('type') or 'NetMon alert').replace('\n', ' ')[:120]
        try:
            title.encode('ascii')
        except UnicodeEncodeError:
            title = f"[{sev.upper()}] NetMon alert"
        r = requests.post(self.url, data=text.encode('utf-8'), timeout=5,
                          headers={'Title': title, 'Priority': priority, 'Tags': 'warning'})
        r.raise_for_status()
        return True


class EmailChannel(Channel):
    kind = 'email'

    def __init__(self, host, port, sender, recipients, user='', password='', use_ssl=True,
                 starttls=True, name=None):
        super().__init__(name or 'email')
        self.host = host
        self.port = int(port)
        self.sender = sender
        self.recipients = list(recipients)
        self.user = user
        self.password = password
        self.use_ssl = use_ssl
        self.starttls = starttls

    def send(self, alert, text):
        msg = EmailMessage()
        msg['Subject'] = f"[NetMon] [{str(alert.get('severity', '')).upper()}] {alert.get('title') or alert.get('type', 'Alert')}"
        msg['From'] = self.sender
        msg['To'] = ', '.join(self.recipients)
        msg.set_content(text)
        if self.use_ssl:
            with smtplib.SMTP_SSL(self.host, self.port, timeout=10) as smtp:
                if self.user:
                    smtp.login(self.user, self.password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(self.host, self.port, timeout=10) as smtp:
                if self.starttls:
                    smtp.starttls()
                if self.user:
                    smtp.login(self.user, self.password)
                smtp.send_message(msg)
        return True


def channels_from_config():
    """Build notification channels from the current config/env."""
    channels = []
    urls = []
    if config.NOTIFY_WEBHOOK:
        urls.append(config.NOTIFY_WEBHOOK)
    urls.extend(config.NOTIFY_WEBHOOKS)
    for i, url in enumerate(dict.fromkeys(u for u in urls if u)):
        channels.append(WebhookChannel(url, name=f'webhook{i + 1}' if len(urls) > 1 else 'webhook'))
    if config.NOTIFY_SLACK:
        channels.append(SlackChannel(config.NOTIFY_SLACK))
    if config.NOTIFY_DISCORD:
        channels.append(DiscordChannel(config.NOTIFY_DISCORD))
    if config.NOTIFY_TELEGRAM_TOKEN and config.NOTIFY_TELEGRAM_CHAT:
        channels.append(TelegramChannel(config.NOTIFY_TELEGRAM_TOKEN, config.NOTIFY_TELEGRAM_CHAT))
    if config.NOTIFY_NTFY_URL:
        channels.append(NtfyChannel(config.NOTIFY_NTFY_URL))
    if config.SMTP_HOST and config.EMAIL_TO:
        use_ssl = config.SMTP_TLS and int(config.SMTP_PORT) == 465
        channels.append(EmailChannel(
            config.SMTP_HOST, config.SMTP_PORT, config.EMAIL_FROM or config.SMTP_USER or 'netmon@localhost',
            config.EMAIL_TO, user=config.SMTP_USER, password=config.SMTP_PASSWORD, use_ssl=use_ssl,
            starttls=config.SMTP_STARTTLS))
    return channels


class Notifier:
    """Bounded async notification dispatcher with per-alert cooldown."""

    def __init__(self, channels=None, min_severity=None, cooldown=None):
        self.channels = list(channels_from_config() if channels is None else channels)
        self.min_severity = (min_severity or config.NOTIFY_MIN_SEVERITY or 'high').lower()
        self.cooldown = config.NOTIFY_COOLDOWN if cooldown is None else cooldown
        self.q = queue.Queue(maxsize=1000)
        self._last_sent = {}
        self._lock = threading.Lock()
        self._worker = None
        self.stats = {'queued': 0, 'sent': 0, 'failed': 0, 'filtered': 0, 'dropped': 0, 'last_error': ''}

    def info(self):
        return {
            'enabled': bool(self.channels),
            'min_severity': self.min_severity,
            'cooldown_seconds': self.cooldown,
            'channels': [c.info() for c in self.channels],
            'stats': dict(self.stats),
        }

    def should_send(self, alert, now=None):
        if not self.channels:
            return False
        sev = str(alert.get('severity', 'medium')).lower()
        if SEVERITY_RANK.get(sev, 2) < SEVERITY_RANK.get(self.min_severity, 3):
            return False
        now = time.time() if now is None else now
        key = (alert.get('rule_id') or alert.get('type'), alert.get('src'), alert.get('dst'))
        with self._lock:
            last = self._last_sent.get(key)
            if last is not None and now - last < self.cooldown:
                return False
            self._last_sent[key] = now
            if len(self._last_sent) > 20000:
                self._last_sent.clear()
        return True

    def submit(self, alert):
        """Queue an alert for asynchronous delivery. Never blocks the caller."""
        if not self.should_send(alert):
            self.stats['filtered'] += 1
            return False
        self._ensure_worker()
        try:
            self.q.put_nowait(alert)
            self.stats['queued'] += 1
            return True
        except queue.Full:
            self.stats['dropped'] += 1
            return False

    def _ensure_worker(self):
        with self._lock:
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(target=self._run, daemon=True, name='notifier')
                self._worker.start()

    def _run(self):
        while True:
            alert = self.q.get()
            try:
                self.send_now(alert)
            except Exception as exc:  # pragma: no cover - defensive
                log.warning('notification worker error: %s', exc)
            finally:
                self.q.task_done()

    def send_now(self, alert):
        """Deliver synchronously to every channel. Returns per-channel results."""
        text = format_alert_text(alert)
        results = []
        for channel in self.channels:
            try:
                channel.send(alert, text)
                self.stats['sent'] += 1
                results.append({'channel': channel.name, 'kind': channel.kind, 'ok': True})
            except Exception as exc:
                self.stats['failed'] += 1
                self.stats['last_error'] = f'{channel.name}: {exc}'
                log.warning('notification to %s failed: %s', channel.name, exc)
                results.append({'channel': channel.name, 'kind': channel.kind, 'ok': False, 'error': str(exc)})
        return results


_notifier = None
_notifier_lock = threading.Lock()


def get_notifier():
    global _notifier
    if _notifier is None:
        with _notifier_lock:
            if _notifier is None:
                _notifier = Notifier()
    return _notifier


def reset_notifier():
    """Drop the cached notifier (used after config changes and in tests)."""
    global _notifier
    with _notifier_lock:
        _notifier = None
