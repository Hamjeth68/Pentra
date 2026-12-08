.PHONY: setup install infra infra-demo dev dev-all test spike stop web pentra bootstrap genkey

setup:
	@test -x .venv/bin/python || UV_CACHE_DIR=.uv-cache uv venv --python 3.12
	UV_CACHE_DIR=.uv-cache uv pip install --python .venv/bin/python -r requirements.txt
	@test -f .env || cp .env.example .env

install:
	pnpm install

infra:
	docker compose up -d db redis

infra-demo:
	docker compose up -d db redis dvwa dvwa-db

dev: infra
	./scripts/dev.sh

# Everything: infra + API + worker + both web apps.
dev-all:
	pnpm dev

web:
	pnpm dev:web

pentra:
	pnpm dev:pentra

test:
	.venv/bin/python -m pytest -q

# Run one scan against a URL (or any target) you own, straight through the
# engine — no API/queue/DB. Override the target with URL=...:
#   make spike URL=https://your-app.example.com
# Needs Docker running and STRIX_LLM + LLM_API_KEY set in .env.
spike:
	. .venv/bin/activate && \
	  set -a && . .env && set +a && \
	  python scripts/spike.py $(or $(URL),http://localhost:8080)

# Mint the first org + API key (needed once PENTRA_DEV_AUTH is off).
#   make bootstrap ORG="Acme Security" EMAIL=you@acme.com
bootstrap:
	. .venv/bin/activate && set -a && . .env && set +a && \
	  python -m scripts.bootstrap --org "$(or $(ORG),My Org)" $(if $(EMAIL),--email $(EMAIL),)

# Generate a SECRET_ENC_KEY value for sealing stored secrets.
genkey:
	@.venv/bin/python -c "from control_plane.crypto import generate_key; print(generate_key())"

stop:
	docker compose down
