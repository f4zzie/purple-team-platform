"""Outbound HTTP: the allow-list, and the Wazuh client against a real TLS server on the loopback."""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import ssl
import threading
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from integrations import atomic, wazuh
from integrations.http import OutboundError, SafeClient, is_public
from integrations.wazuh import WazuhClient, WazuhSettings

FIXTURES = Path(__file__).parents[1] / "fixtures"
START = dt.datetime(2026, 3, 1, 12, tzinfo=dt.UTC)
END = START + dt.timedelta(minutes=10)


def fake(handler: Callable[[httpx.Request], httpx.Response], **options: Any) -> SafeClient:
    return SafeClient(["api.example", "cdn.example"], transport=httpx.MockTransport(handler), **options)


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("http://api.example/", "Only https"),
        ("https://other.example/", "allow-list"),
        ("https://api.example:8443/", "allow-list"),
        ("https://api.example.other.example/", "allow-list"),
        ("https://api.example@other.example/", "Credentials"),
        ("https://user:pw@api.example/", "Credentials"),
        ("file:///etc/passwd", "Only https"),
        ("https://127.0.0.1/", "allow-list"),
    ],
)
def test_only_listed_https_hosts(url: str, reason: str) -> None:
    def never(_: httpx.Request) -> httpx.Response:
        raise AssertionError("a refused request was sent")

    with pytest.raises(OutboundError, match=reason):
        fake(never).request("GET", url)


@pytest.mark.parametrize(
    "address", ["127.0.0.1", "10.0.0.8", "192.168.1.1", "169.254.169.254", "::1", "fe80::1%eth0", "::ffff:10.0.0.1"]
)
def test_a_listed_name_must_not_lead_to_a_private_address(address: str) -> None:
    assert not is_public(address)
    client = SafeClient(["api.example"], resolver=lambda host, port: [address], timeout=2)
    with pytest.raises(OutboundError, match="private or reserved"):
        client.request("GET", "https://api.example/")


def test_redirects_are_checked_and_lose_the_credentials() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        if request.url.host == "api.example":
            return httpx.Response(302, headers={"location": "https://cdn.example/file"})
        return httpx.Response(200, content=b"ok")

    headers = {"Authorization": "Bearer secret"}
    assert fake(handler).request("GET", "https://api.example/x", headers=headers) == b"ok"
    assert seen[0].headers["authorization"] == "Bearer secret"
    assert "authorization" not in seen[1].headers
    with pytest.raises(OutboundError, match="Redirect refused"):
        fake(handler).request("POST", "https://api.example/x", json={})


@pytest.mark.parametrize("location", ["http://api.example/", "https://169.254.169.254/latest", "https://evil.example/"])
def test_a_redirect_cannot_leave_the_list(location: str) -> None:
    with pytest.raises(OutboundError, match=r"https|allow-list"):
        fake(lambda _: httpx.Response(302, headers={"location": location})).request("GET", "https://api.example/")


def test_redirect_loops_large_answers_and_errors() -> None:
    with pytest.raises(OutboundError, match="Too many redirects"):
        fake(lambda _: httpx.Response(302, headers={"location": "/"})).request("GET", "https://api.example/")
    with pytest.raises(OutboundError, match="larger than 10"):
        fake(lambda _: httpx.Response(200, content=b"x" * 11), max_bytes=10).request("GET", "https://api.example/")
    with pytest.raises(OutboundError, match="HTTP 503"):
        fake(lambda _: httpx.Response(503)).request("GET", "https://api.example/")


def test_atomics_are_fetched_from_the_pinned_commit_without_commands() -> None:
    text = (FIXTURES / "atomics" / "T1033.yaml").read_text(encoding="utf-8")
    urls = []

    def handler(request: httpx.Request) -> httpx.Response:
        urls.append(str(request.url))
        return httpx.Response(200, text=text)

    tests = atomic.fetch_atomics("T1033", SafeClient([atomic.HOST], transport=httpx.MockTransport(handler)))
    assert urls == [f"https://{atomic.HOST}/redcanaryco/atomic-red-team/{atomic.COMMIT}/atomics/T1033/T1033.yaml"]
    assert tests
    assert all("command" not in t.to_dict() and len(t.command_sha256) == 64 for t in tests)
    for bad in ("T1033/../../x", "t1033", ""):
        with pytest.raises(atomic.AtomicError):
            atomic.fetch_atomics(bad)
    with pytest.raises(atomic.AtomicError):
        atomic.fetch_atomics("T1033", commit="master")


# --- Wazuh over real TLS ------------------------------------------------------------------------


class Indexer(BaseHTTPRequestHandler):
    """Answers like an OpenSearch node and the Wazuh API. The documents are authored."""

    documents: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    requests: list[tuple[str, str, Any, str | None]] = []

    def _answer(self, body: Any, status: int = 200) -> None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _record(self) -> Any:
        length = int(self.headers.get("content-length") or 0)
        body = json.loads(self.rfile.read(length)) if length else None
        self.requests.append((self.command, self.path, body, self.headers.get("authorization")))
        return body

    def do_GET(self) -> None:
        self._record()
        if not self.headers.get("authorization"):
            self._answer({}, 401)
        elif self.path.startswith("/agents"):
            item = {"id": "001", "name": "WIN-LAB-07", "ip": "10.0.0.7", "status": "active", "extra": "x"}
            self._answer({"data": {"affected_items": [item]}})
        else:
            self._answer({"cluster_name": "lab", "version": {"number": "2.19.1"}})

    def do_POST(self) -> None:
        body = self._record()
        if self.path.startswith("/security/user/authenticate"):
            self._answer(b"jwt-value\n")
            return
        found = self.documents if "alerts" in self.path else self.findings if "findings" in self.path else []
        start = body.get("search_after", [0])[0]
        chunk = found[start : start + body["size"]]
        self._answer({"hits": {"hits": [{"_source": d, "sort": [start + i + 1]} for i, d in enumerate(chunk)]}})

    def log_message(self, format: str, *args: Any) -> None:
        return


@pytest.fixture(scope="module")
def certificate(tmp_path_factory: pytest.TempPathFactory) -> Path:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fake indexer")])
    moment = dt.datetime.now(dt.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(moment - dt.timedelta(hours=1))
        .not_valid_after(moment + dt.timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    path = tmp_path_factory.mktemp("tls") / "server.pem"
    path.write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        + cert.public_bytes(serialization.Encoding.PEM)
    )
    return path


@pytest.fixture
def server(certificate: Path) -> Iterator[str]:
    Indexer.documents, Indexer.findings, Indexer.requests = [], [], []
    http = HTTPServer(("127.0.0.1", 0), Indexer)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certificate)
    http.socket = context.wrap_socket(http.socket, server_side=True)
    thread = threading.Thread(target=http.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    yield f"https://127.0.0.1:{http.server_port}"
    http.shutdown()
    http.server_close()


def client(url: str, ca: Path | None) -> WazuhClient:
    return WazuhClient(
        WazuhSettings(url, "reader", "pw", url, "api", "pw2", ca_file=str(ca) if ca else None),
    )


def test_wazuh_search_pages_through_everything(server: str, certificate: Path) -> None:
    Indexer.documents = [{"id": str(i)} for i in range(wazuh.PAGE + 7)]
    with client(server, certificate) as c:
        assert c.ping() == {"cluster": "lab", "version": "2.19.1"}
        found = c.alerts("WIN-LAB-07", START, END)
        assert c.archives("WIN-LAB-07", START, END) == []
    assert [d["id"] for d in found] == [str(i) for i in range(wazuh.PAGE + 7)]
    method, path, query, auth = Indexer.requests[1]
    assert (method, path) == ("POST", "/wazuh-alerts-*/_search?ignore_unavailable=true")
    assert auth is not None
    assert auth.startswith("Basic ")
    window, host = query["query"]["bool"]["filter"]
    assert window["range"]["timestamp"] == {"gte": START.isoformat(), "lte": END.isoformat()}
    assert {"term": {"agent.name": "WIN-LAB-07"}} in host["bool"]["should"]


def test_wazuh_5_findings_follow_the_4x_alerts(server: str, certificate: Path) -> None:
    Indexer.documents = [{"id": "legacy"}]
    Indexer.findings = [{"wazuh": {"rule": {"id": "r"}}}]
    with client(server, certificate) as c:
        found = c.alerts("ptp-lab-host", START, END)
    assert found == [{"id": "legacy"}, {"wazuh": {"rule": {"id": "r"}}}]
    method, path, query, _ = Indexer.requests[-1]
    assert (method, path) == ("POST", "/wazuh-findings-v5-*/_search?ignore_unavailable=true")
    window, host = query["query"]["bool"]["filter"]
    assert window["range"]["@timestamp"] == {"gte": START.isoformat(), "lte": END.isoformat()}
    assert {"term": {"wazuh.agent.name": "ptp-lab-host"}} in host["bool"]["should"]


def test_one_limit_covers_both_generations(server: str, certificate: Path) -> None:
    Indexer.documents = [{"id": str(i)} for i in range(5)]
    Indexer.findings = [{"id": f"f{i}"} for i in range(wazuh.PAGE)]
    with client(server, certificate) as c, pytest.raises(OutboundError, match="shorten the run"):
        c.alerts("ptp-lab-host", START, END, limit=wazuh.PAGE)


def test_a_cut_off_search_is_an_error_and_not_a_false_gap(server: str, certificate: Path) -> None:
    Indexer.documents = [{"id": str(i)} for i in range(wazuh.PAGE * 2)]
    with client(server, certificate) as c, pytest.raises(OutboundError, match="shorten the run"):
        c.alerts("WIN-LAB-07", START, END, limit=wazuh.PAGE)


def test_wazuh_agents_use_the_managers_token(server: str, certificate: Path) -> None:
    with client(server, certificate) as c:
        agents = c.agents()
    assert agents == [{"id": "001", "name": "WIN-LAB-07", "ip": "10.0.0.7", "status": "active", "lastKeepAlive": ""}]
    assert Indexer.requests[-1][3] == "Bearer jwt-value"


def test_an_unknown_certificate_is_refused(server: str) -> None:
    with client(server, None) as c, pytest.raises(OutboundError, match="ConnectError") as caught:
        c.ping()
    assert "pw" not in str(caught.value)
    assert Indexer.requests == []


def test_settings_do_not_print_passwords() -> None:
    assert "pw" not in repr(WazuhSettings("https://x", "reader", "pw"))
