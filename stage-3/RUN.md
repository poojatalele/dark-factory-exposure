# Run

From this folder:

    docker build -t exposure . && docker run --rm -e PORT=8080 -p 8080:8080 exposure

The service is ready when `GET http://localhost:8080/health` returns `200`.

State is kept in `/app/data` inside the container and survives
`docker restart`. It needs no network at run time.

Without Docker (Python 3.12, standard library only): `PORT=8080 python -m exposure`.
