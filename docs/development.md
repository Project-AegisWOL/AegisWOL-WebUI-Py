# Development

```sh
make setup   # create .venv and install the package with dev extras
make check   # ruff check, ruff format --check, mypy --strict, pytest
```

Individual targets: `make lint`, `make typecheck`, `make test`. Checks run over `src` and `tests`.
