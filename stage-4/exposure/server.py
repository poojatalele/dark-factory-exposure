"""The HTTP front: reads requests and writes the application's answers."""
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from .app import App, Request
from .errors import ApiError
from .jsonutil import canonical


class _Server(ThreadingHTTPServer):
    request_queue_size = 256  # the default of 5 drops bursts of connections
    daemon_threads = True


def create_server(app: App, port: int, host: str = "0.0.0.0") -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True
        timeout = 120

        def _serve(self):
            headers = {name.lower(): _text(value) for name, value in self.headers.items()}
            length = headers.get("content-length", "0")
            if "transfer-encoding" in headers or not (length.isascii() and length.isdigit()):
                self.close_connection = True
                error = ApiError(422, "validation_failed", "send the body with Content-Length")
                self._send_error(error)
                return
            body = self.rfile.read(int(length))
            try:
                request = Request(self.command, self.path, headers, body)
                status, content_type, answer = app.handle(request)
            except Exception:
                logging.exception("request failed")
                self._send_error(ApiError(500, "internal_error"))
                return
            self._send(status, answer, content_type)

        def _send_error(self, error: ApiError):
            self._send(error.status, canonical(error.body()).encode("ascii"))

        def _send(self, status: int, answer: bytes, content_type: str = "application/json"):
            self.send_response(status)
            if status != 204:
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(answer)))
            self.end_headers()
            self.wfile.write(answer)

        do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _serve

        def log_message(self, format, *args):
            pass

    return _Server((host, port), Handler)


def _text(value: str) -> str:
    """Header bytes arrive as latin-1; clients send UTF-8."""
    return value.encode("latin-1").decode("utf-8", "replace")

