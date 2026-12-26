from netmon import config, notify


class FakeResp:
    def __init__(self, status=200):
        self.status_code = status

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f'HTTP {self.status_code}')


ALERT = {
    'title': 'SYN Scan', 'type': 'SYN Scan', 'severity': 'high', 'message': '10.0.0.5 scanned 20 ports',
    'src': '10.0.0.5', 'dst': '10.0.0.9', 'rule_id': 'NETMON-001', 'timestamp': '2026-01-01T00:00:00',
    'mitre': [{'id': 'T1046', 'technique': 'Network Service Discovery', 'tactic': 'Discovery'}],
    'remediation': 'Block the scanner',
}


def test_format_alert_text():
    text = notify.format_alert_text(ALERT)
    assert 'HIGH' in text and 'SYN Scan' in text
    assert '10.0.0.5 -> 10.0.0.9' in text
    assert 'NETMON-001' in text and 'T1046' in text
    assert 'Remediation: Block the scanner' in text


def test_webhook_channels_post(monkeypatch):
    calls = []

    def fake_post(url, **kwargs):
        calls.append((url, kwargs))
        return FakeResp()

    monkeypatch.setattr(notify.requests, 'post', fake_post)
    text = notify.format_alert_text(ALERT)
    assert notify.WebhookChannel('http://hook').send(ALERT, text)
    assert notify.SlackChannel('http://slack').send(ALERT, text)
    assert notify.DiscordChannel('http://discord').send(ALERT, text)
    assert notify.TelegramChannel('TOK', '123').send(ALERT, text)
    assert notify.NtfyChannel('http://ntfy/topic').send(ALERT, text)
    urls = [c[0] for c in calls]
    assert urls == ['http://hook', 'http://slack', 'http://discord',
                    'https://api.telegram.org/botTOK/sendMessage', 'http://ntfy/topic']
    assert calls[0][1]['json']['alert'] == ALERT
    assert calls[1][1]['json'] == {'text': text}
    assert calls[2][1]['json']['content'] == text
    assert calls[3][1]['data']['chat_id'] == '123'
    assert calls[4][1]['headers']['Priority'] == '4'


def test_channel_failure_raises(monkeypatch):
    monkeypatch.setattr(notify.requests, 'post', lambda *a, **k: FakeResp(500))
    try:
        notify.SlackChannel('http://slack').send(ALERT, 'x')
        raise AssertionError('expected failure')
    except RuntimeError:
        pass


def test_email_channel(monkeypatch):
    sent = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout=10):
            sent['host'] = host
            sent['port'] = port

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def login(self, user, password):
            sent['login'] = (user, password)

        def send_message(self, msg):
            sent['subject'] = msg['Subject']
            sent['body'] = msg.get_content()

    monkeypatch.setattr(notify.smtplib, 'SMTP_SSL', FakeSMTP)
    ch = notify.EmailChannel('smtp.example', 465, 'a@example.com', ['b@example.com'], user='u', password='p')
    assert ch.send(ALERT, 'body text')
    assert sent['host'] == 'smtp.example' and sent['port'] == 465
    assert sent['login'] == ('u', 'p')
    assert 'SYN Scan' in sent['subject'] and 'body text' in sent['body']


def test_channels_from_config(monkeypatch):
    monkeypatch.setattr(config, 'NOTIFY_WEBHOOK', 'http://hook1')
    monkeypatch.setattr(config, 'NOTIFY_WEBHOOKS', ['http://hook2', 'http://hook1'])
    monkeypatch.setattr(config, 'NOTIFY_SLACK', 'http://slack')
    monkeypatch.setattr(config, 'NOTIFY_DISCORD', 'http://discord')
    monkeypatch.setattr(config, 'NOTIFY_TELEGRAM_TOKEN', 'T')
    monkeypatch.setattr(config, 'NOTIFY_TELEGRAM_CHAT', 'C')
    monkeypatch.setattr(config, 'NOTIFY_NTFY_URL', 'http://ntfy')
    monkeypatch.setattr(config, 'SMTP_HOST', 'smtp.example')
    monkeypatch.setattr(config, 'EMAIL_TO', ['ops@example.com'])
    kinds = [c.kind for c in notify.channels_from_config()]
    assert kinds == ['webhook', 'webhook', 'slack', 'discord', 'telegram', 'ntfy', 'email']


def test_notifier_severity_cooldown_and_send_now(monkeypatch):
    sent = []

    class Capture(notify.Channel):
        kind = 'capture'

        def send(self, alert, text):
            sent.append((alert['rule_id'], text))
            return True

    n = notify.Notifier(channels=[Capture('c')], min_severity='high', cooldown=60)
    low = {**ALERT, 'severity': 'low', 'rule_id': 'LOW'}
    assert n.should_send(low) is False
    assert n.should_send(ALERT, now=1000) is True
    assert n.should_send(ALERT, now=1001) is False
    assert n.should_send(ALERT, now=2000) is True
    results = n.send_now(ALERT)
    assert results == [{'channel': 'c', 'kind': 'capture', 'ok': True}]
    assert n.stats['sent'] == 1
    info = n.info()
    assert info['enabled'] and info['channels'][0]['name'] == 'c'


def test_notifier_submit_queue():
    got = []

    class Capture(notify.Channel):
        def send(self, alert, text):
            got.append(alert['rule_id'])

    n = notify.Notifier(channels=[Capture()], min_severity='high', cooldown=0)
    assert n.submit(ALERT) is True
    n.q.join()
    assert got == ['NETMON-001']
    assert n.stats['queued'] == 1
