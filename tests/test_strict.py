import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from main import SecureChatClient  # noqa: E402
from protocol import Envelope, now_ts  # noqa: E402


class RecordingConsole:
    def __init__(self):
        self.lines = []

    def __getattr__(self, name):
        return lambda *a, **k: self.lines.append((name, a, k))


def client():
    a, b = socket.socketpair()
    c = SecureChatClient(a, ("127.0.0.1", 1), "alice", RecordingConsole())
    return c, b


def plain(text):
    return Envelope(version=1, msg_type="PLAIN_CHAT", payload={"sender": "bob", "ts": now_ts(), "text": text})


def chats(c):
    return [k for name, _, k in c.console.lines if name == "chat"]


def warnings(c):
    return [a[0] for name, a, _ in c.console.lines if name == "warn"]


def test_strict_refuses_to_send_plaintext_without_a_session():
    c, peer = client()
    c.strict = True
    c._send_message("hello")
    peer.setblocking(False)
    try:
        assert peer.recv(4096) == b""
    except BlockingIOError:
        pass  # nothing was written to the wire
    assert any("NOT sent" in w for w in warnings(c))


def test_plaintext_after_a_secure_session_is_flagged_as_a_downgrade():
    c, _ = client()
    c.session_established = True
    c._on_plain_chat(plain("hi"))
    assert any("possible downgrade" in w for w in warnings(c))
    assert chats(c)  # shown, because strict is off


def test_strict_drops_plaintext_after_a_secure_session():
    c, _ = client()
    c.session_established = True
    c.strict = True
    c._on_plain_chat(plain("hi"))
    assert not chats(c)
    assert any("dropped" in w for w in warnings(c))


def test_plaintext_before_any_session_is_normal():
    c, _ = client()
    c._on_plain_chat(plain("hi"))
    assert chats(c)
    assert not warnings(c)
