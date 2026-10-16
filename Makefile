SHELL := bash
COMPOSE := docker compose -f deploy/compose/docker-compose.dev.yml

.PHONY: help tools fmt vet test lint sec check secrets up down logs semgrep

help: ## List targets
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | sed 's/:.*##/ -/'

tools: ## Install pinned dev/security tools into .tools/bin
	bash scripts/install-tools.sh

fmt: ## Check gofmt
	bash scripts/check.sh fmt

vet: ## go vet on all modules
	bash scripts/check.sh vet

test: ## Unit tests on all modules
	bash scripts/check.sh test

lint: ## staticcheck + golangci-lint
	bash scripts/check.sh lint

sec: ## gosec + govulncheck + gitleaks
	bash scripts/check.sh sec

semgrep: ## Semgrep with Vel rules (needs: pip install semgrep==1.181.0)
	semgrep scan --config semgrep/vel.yml --error --metrics=off .

check: ## Everything except semgrep
	bash scripts/check.sh all

secrets: ## Generate local dev secrets (gitignored)
	bash scripts/gen-dev-secrets.sh

up: secrets ## Start dev dependencies (Postgres, Mailpit)
	$(COMPOSE) up -d

down: ## Stop dev dependencies
	$(COMPOSE) down

logs: ## Tail dev logs
	$(COMPOSE) logs -f
