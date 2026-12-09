"""HTTP transport for a session relay, without exposing the parent's network."""

from __future__ import annotations

import socket
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from http.client import HTTPConnection, HTTPResponse
from urllib import error, request
from urllib.parse import urlsplit


class UnixHTTPConnection(HTTPConnection):
    def __init__(self, socket_path: str, *, timeout: float) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            connection.settimeout(self.timeout)
            connection.connect(self._socket_path)
        except BaseException:
            connection.close()
            raise
        self.sock = connection


@contextmanager
def open_relay_request(
    relay: Mapping[str, object], req: request.Request, *, timeout: float
) -> Iterator[HTTPResponse]:
    socket_path = relay.get("socket")
    if not isinstance(socket_path, str) or not socket_path:
        with request.urlopen(req, timeout=timeout) as response:
            yield response
        return
    if urlsplit(req.full_url).netloc != urlsplit(str(relay.get("url", ""))).netloc:
        raise ValueError("relay socket requests must target the session relay")
    connection = UnixHTTPConnection(socket_path, timeout=timeout)
    try:
        connection.request(
            req.get_method(), req.selector, body=req.data, headers=dict(req.header_items())
        )
        response = connection.getresponse()
        if response.status >= 400:
            raise error.HTTPError(
                req.full_url, response.status, response.reason, response.headers, response
            )
        yield response
    finally:
        connection.close()
