.PHONY: setup run dev lint test test-postgres test-agent test-ui e2e audit agent lab

GITLEAKS = ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f

setup:            ## install everything, build the interface, create .env and the database
	uv sync
	cd frontend && npm ci && npm run build
	uv run ptp init
	uv run ptp migrate

run:              ## serve on http://127.0.0.1:8101
	uv run ptp serve

dev:              ## interface with live reload on http://127.0.0.1:5101 (needs 'make run' beside it)
	cd frontend && npm run dev

lint:
	uv run ruff check .
	uv run ruff format --check .
	uv run mypy
	cd frontend && npm run typecheck

test:
	uv run pytest --cov

# Uses a throwaway container on port 5441 and removes it afterwards.
test-postgres:
	docker run -d --rm --name purple-team-platform-test-db -e POSTGRES_PASSWORD=test -p 127.0.0.1:5441:5432 --tmpfs /var/lib/postgresql postgres:18
	until docker exec purple-team-platform-test-db pg_isready -h 127.0.0.1 -U postgres -q; do sleep 1; done
	PTP_TEST_POSTGRES_URL=postgresql://postgres:test@127.0.0.1:5441/postgres uv run pytest tests/db tests/api; status=$$?; docker stop purple-team-platform-test-db; exit $$status

test-agent:
	cd integrations/agent && go vet ./... && go test -race -cover ./...

test-ui:
	cd frontend && npm test

e2e:              ## needs 'npx playwright install chromium' once, or PTP_CHROMIUM=/path/to/chromium
	cd frontend && npm run build && npm run e2e

audit:
	uv run bandit -q -ll -r engine backend/app integrations scripts lab
	uv run pip-audit --skip-editable
	cd frontend && npm audit
	cd integrations/agent && go run golang.org/x/vuln/cmd/govulncheck@v1.11.0 ./...
	docker run --rm --network none -v "$(CURDIR):/repo:ro" $(GITLEAKS) git /repo --redact --no-banner

lab:              ## the whole path with a real sensor and a real Wazuh; see docs/LAB.md
	uv run python lab/run.py up
	uv run python lab/run.py run

agent:            ## build the lab agent for this machine
	cd integrations/agent && CGO_ENABLED=0 go build -trimpath -o ptp-agent .
