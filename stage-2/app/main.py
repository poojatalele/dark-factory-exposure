import os

from .server import Handler, Server
from .service import Service
from .store import Store


def main():
    Handler.service = Service(Store(os.environ.get("DATA_DIR", "/data")))
    Server(("0.0.0.0", int(os.environ.get("PORT", "8080"))), Handler).serve_forever()


if __name__ == "__main__":
    main()
