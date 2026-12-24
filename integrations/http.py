"""The only way out: https to allow-listed hosts, with the address checked at connect time."""

from __future__ import annotations

import ipaddress
import socket
import ssl
from collections.abc import Callable, Iterable, Iterator, Mapping
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx

Resolver = Callable[[str, int], list[str]]


class OutboundError(Exception):
    """The request was refused or failed. The message never contains credentials."""


def resolve(host: str, port: int) -> list[str]:
    try:
        return [str(info[4][0]) for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)]
    except socket.gaierror as exc:
        raise OutboundError(f"Cannot resolve {host}") from exc


def is_public(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


class _CheckedBackend(httpcore.NetworkBackend):
    """Connects to the very address that was checked, so DNS cannot change its mind in between."""

    def __init__(self, allow_private: bool, resolver: Resolver):
        self._inner = httpcore.SyncBackend()
        self._allow_private, self._resolver = allow_private, resolver

    def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.NetworkStream:
        addresses = self._resolver(host, port)
        usable = [a for a in addresses if self._allow_private or is_public(a)]
        if not usable:
            raise OutboundError(f"{host} resolves to a private or reserved address")
        return self._inner.connect_tcp(usable[0], port, timeout, local_address, socket_options)


class _Transport(httpx.BaseTransport):
    def __init__(self, pool: httpcore.ConnectionPool):
        self._pool = pool

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        answer = self._pool.handle_request(
            httpcore.Request(
                method=request.method,
                url=httpcore.URL(
                    scheme=request.url.raw_scheme,
                    host=request.url.raw_host,
                    port=request.url.port,
                    target=request.url.raw_path,
                ),
                headers=request.headers.raw,
                content=request.stream,
                extensions=request.extensions,
            )
        )
        return httpx.Response(
            answer.status, headers=answer.headers, stream=_Stream(answer), extensions=answer.extensions
        )

    def close(self) -> None:
        self._pool.close()


class _Stream(httpx.SyncByteStream):
    def __init__(self, response: httpcore.Response):
        self._response = response

    def __iter__(self) -> Iterator[bytes]:
        yield from self._response.iter_stream()

    def close(self) -> None:
        self._response.close()


class SafeClient:
    """A small client with a fixed host list, a size limit and checked redirects."""

    def __init__(
        self,
        allowed_hosts: Iterable[str],
        *,
        allow_private: bool = False,
        ca_file: str | None = None,
        timeout: float = 20.0,
        max_bytes: int = 32 * 1024 * 1024,
        resolver: Resolver = resolve,
        transport: httpx.BaseTransport | None = None,
    ):
        self._hosts = frozenset(h.lower() for h in allowed_hosts)
        self._max_bytes = max_bytes
        if transport is None:
            context = ssl.create_default_context(cafile=ca_file)
            backend = _CheckedBackend(allow_private, resolver)
            transport = _Transport(httpcore.ConnectionPool(ssl_context=context, network_backend=backend))
        self._client = httpx.Client(transport=transport, timeout=timeout, follow_redirects=False, trust_env=False)

    def __enter__(self) -> SafeClient:
        return self

    def __exit__(self, *_: object) -> None:
        self._client.close()

    def check(self, url: str) -> None:
        parts = urlsplit(url)
        if parts.scheme != "https":
            raise OutboundError("Only https is allowed")
        if parts.username or parts.password:
            raise OutboundError("Credentials in the URL are not allowed")
        host = parts.netloc.lower()
        if host not in self._hosts:
            raise OutboundError(f"Host {host or '(none)'} is not on the allow-list")

    def request(
        self,
        method: str,
        url: str,
        *,
        json: Any = None,
        headers: Mapping[str, str] | None = None,
        auth: tuple[str, str] | None = None,
        params: Mapping[str, str] | None = None,
    ) -> bytes:
        origin = urlsplit(url).netloc
        for _ in range(4):
            self.check(url)
            same_origin = urlsplit(url).netloc == origin
            try:
                with self._client.stream(
                    method,
                    url,
                    json=json,
                    params=params,
                    # Credentials stay with the host they were meant for.
                    headers=dict(headers or {}) if same_origin else {},
                    auth=auth if same_origin else None,
                ) as response:
                    if response.is_redirect:
                        if method != "GET":
                            raise OutboundError("Redirect refused")
                        url, params = urljoin(url, response.headers["location"]), None
                        continue
                    if response.status_code >= 400:
                        raise OutboundError(f"{urlsplit(url).netloc} answered HTTP {response.status_code}")
                    body = bytearray()
                    for chunk in response.iter_bytes():
                        body += chunk
                        if len(body) > self._max_bytes:
                            raise OutboundError(f"The answer is larger than {self._max_bytes} bytes")
                    return bytes(body)
            except (httpx.HTTPError, httpcore.NetworkError, httpcore.TimeoutException, httpcore.ProtocolError) as exc:
                raise OutboundError(f"{urlsplit(url).netloc}: {type(exc).__name__}") from exc
        raise OutboundError("Too many redirects")
