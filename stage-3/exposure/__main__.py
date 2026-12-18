"""Start the service: ``python -m exposure``. Reads PORT and DATA_DIR."""
import gc
import os
import signal
import sys

from .app import App
from .server import create_server
from .storage import Storage


def main() -> None:
    directory = os.environ.get("DATA_DIR", "data")
    os.makedirs(directory, exist_ok=True)
    app = App(Storage(os.path.join(directory, "exposure.sqlite3")))
    server = create_server(app, int(os.environ.get("PORT", "8080")))
    # Every acknowledged change is already on disk, so stopping at once is safe.
    # A large fleet is hundreds of thousands of long-lived objects, which the default
    # thresholds make Python scan several times during one plan.
    gc.set_threshold(100_000, 50, 100)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    server.serve_forever()


if __name__ == "__main__":
    main()
