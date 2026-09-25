.PHONY: setup infra dev test stop

setup:
	@test -x .venv/bin/python || UV_CACHE_DIR=.uv-cache uv venv --python 3.12
	UV_CACHE_DIR=.uv-cache uv pip install --python .venv/bin/python -r requirements.txt
	@test -f .env || cp .env.example .env

infra:
	docker compose up -d db redis

dev: infra
	./scripts/dev.sh

test:
	.venv/bin/pytest -q

stop:
	docker compose down
