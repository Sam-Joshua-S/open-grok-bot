.PHONY: install lint format typecheck test check run-mock docker-build

PYTHON ?= .venv/bin/python

install:
	uv venv .venv
	uv pip install --python $(PYTHON) -e ".[dev]"

lint:
	.venv/bin/ruff check .
	.venv/bin/ruff format --check .

format:
	.venv/bin/ruff format .
	.venv/bin/ruff check --fix .

typecheck:
	.venv/bin/mypy src

test:
	.venv/bin/pytest

check: lint typecheck test

run-mock:
	.venv/bin/grok-bot serve --mock --port 8080

docker-build:
	docker build -t open-grok-bot:local .
