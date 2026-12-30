.PHONY: help setup migrate api worker web test-engine test-api test-worker test-web build-web docker-up docker-down

help:
	@echo "CodeShield commands:"
	@echo "  make migrate      - Run Alembic migrations to head"
	@echo "  make api          - Start FastAPI dev server on :8000"
	@echo "  make worker       - Start Celery worker on queue 'codeshield'"
	@echo "  make web          - Start Next.js dev server on :3000"
	@echo "  make test-engine  - Run pure engine unit tests"
	@echo "  make test-worker  - Run worker tests"
	@echo "  make test-api     - Run API integration tests"
	@echo "  make test-web     - Run Vitest frontend tests"
	@echo "  make build-web    - Build Next.js production bundle"
	@echo "  make docker-up    - Start stack with Docker Compose"
	@echo "  make docker-down  - Stop Docker Compose stack"

migrate:
	alembic -c apps/api/alembic.ini upgrade head

api:
	uvicorn codeshield_api.main:app --host 127.0.0.1 --port 8000 --reload

worker:
	celery -A codeshield_worker.celery_app:celery_app worker -Q codeshield -l info

web:
	npm --prefix apps/web run dev

test-engine:
	pytest packages/engine/tests -q

test-worker:
	pytest apps/worker/tests -q

test-api:
	pytest apps/api/tests -q

test-web:
	npm --prefix apps/web test

build-web:
	npm --prefix apps/web run build

docker-up:
	docker compose up --build -d

docker-down:
	docker compose down
