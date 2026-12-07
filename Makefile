.PHONY: setup infra infra-demo dev test spike stop web

setup:
	@test -x .venv/bin/python || UV_CACHE_DIR=.uv-cache uv venv --python 3.12
	UV_CACHE_DIR=.uv-cache uv pip install --python .venv/bin/python -r requirements.txt
	@test -f .env || cp .env.example .env

infra:
	docker compose up -d db redis

infra-demo:
	docker compose up -d db redis dvwa dvwa-db

dev: infra
	./scripts/dev.sh

web:
	npm --prefix apps/web run dev

test:
	.venv/bin/pytest -q

spike:
	. .venv/bin/activate && \
	  set -a && . .env && set +a && \
	  python scripts/spike.py http://localhost:8080

stop:
	docker compose down
