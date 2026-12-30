.PHONY: bootstrap preflight help install dev-install format lint format-check lint-check type-check security check-all clean pre-commit setup-dev dev viewer wheel tui-build tui-test tui-lint bench bench-dry tune tune-dry tune-mock juice-shop dspy-image

TUI_BINARY := build/sidecar/strix-tui$(if $(filter Windows_NT,$(OS)),.exe)

help:
	@echo "Available commands:"
	@echo "  setup-dev     - Install all development dependencies and setup pre-commit"
	@echo "  install       - Install production dependencies"
	@echo "  dev-install   - Install development dependencies"
	@echo ""
	@echo "Code Quality:"
	@echo "  format        - Format code with ruff"
	@echo "  lint          - Lint code with ruff and apply fixes"
	@echo "  format-check  - Check formatting without modifying files"
	@echo "  lint-check    - Check lint without modifying files"
	@echo "  type-check    - Run type checking with mypy and pyright"
	@echo "  security      - Run security checks with bandit"
	@echo "  check-all     - Run all code quality checks"
	@echo ""
	@echo "Benchmark:"
	@echo "  bootstrap     - pinned deps, images by digest, agent image, then pre-flight"
	@echo "  preflight     - check everything a reproducible run needs (spends nothing)"
	@echo ""
	@echo "Development:"
	@echo "  pre-commit    - Run pre-commit hooks on all files"
	@echo "  viewer        - Rebuild the local-viewer SPA (commit the output)"
	@echo "  wheel         - Build a platform wheel with the bundled Go sidecar"
	@echo "  clean         - Clean up cache files and artifacts"
	@echo "  tui-build     - Build the Bubble Tea TUI"
	@echo "  tui-test      - Test the Bubble Tea TUI"
	@echo "  tui-lint      - Vet and format-check the Bubble Tea TUI"

BENCH_CONFIG ?= bench.json

bootstrap:
	bash scripts/bootstrap.sh $(BENCH_CONFIG)

preflight:
	bash scripts/preflight.sh $(BENCH_CONFIG)

juice-shop:
	bash scripts/juice-shop.sh

dspy-image:
	docker build -t strix-dspy-agent \
	  --build-arg RUNNER_SHA256=$$(cat containers/dspy-agent/runner.py containers/dspy-agent/browse.py | sha256sum | cut -d" " -f1) \
	  -f containers/dspy-agent.Dockerfile containers/

bench-dry:
	uv run --no-sync python -m harness.bench --config $(BENCH_CONFIG) --dry-run

bench:
	uv run --no-sync python -m harness.bench --config $(BENCH_CONFIG)

TUNE_SCOPE ?= scope-bench-active.json

tune-dry:
	uv run --no-sync python -m harness.tune --scope $(TUNE_SCOPE) --dry-run

tune-mock:
	uv run --no-sync python -m harness.tune --scope $(TUNE_SCOPE) --mock

tune:
	uv run --no-sync python -m harness.tune --scope $(TUNE_SCOPE)

install:
	uv sync --no-dev

dev-install:
	uv sync

setup-dev: dev-install
	uv run pre-commit install
	@echo "OK: Development environment setup complete!"
	@echo "Run 'make check-all' to verify everything works correctly."

format:
	@echo "-> Formatting code with ruff..."
	uv run ruff format .
	@echo "OK: Code formatting complete!"

lint:
	@echo "-> Linting code with ruff..."
	uv run ruff check . --fix
	@echo "OK: Linting complete!"

format-check:
	uv run ruff format --check .

lint-check:
	uv run ruff check .

type-check:
	@echo "-> Type checking with mypy..."
	uv run mypy strix/
	@echo "-> Type checking with pyright..."
	uv run pyright strix/
	@echo "OK: Type checking complete!"

security:
	@echo "-> Running security checks with bandit..."
	uv run bandit -r strix/ -c pyproject.toml
	@echo "OK: Security checks complete!"

check-all: format-check lint-check type-check security
	@echo "OK: All code quality checks passed!"

pre-commit:
	@echo "-> Running pre-commit hooks..."
	uv run pre-commit run --all-files
	@echo "OK: Pre-commit hooks complete!"

clean:
	@echo "-> Cleaning up cache files..."
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".mypy_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".ruff_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete 2>/dev/null || true
	@echo "OK: Cleanup complete!"

viewer:
	@echo "-> Building the local-viewer SPA..."
	cd strix/interface/viewer/frontend && npm ci && npm run build
	@echo "OK: Viewer built to strix/interface/viewer/static/ (commit the changes)."

wheel:
	uv build --wheel

dev: format lint type-check
	@echo "OK: Development cycle complete!"

tui-build:
	mkdir -p build/sidecar
	cd strix/interface/tui && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o ../../../$(TUI_BINARY) ./cmd/strix-tui

tui-test:
	cd strix/interface/tui && go test -race ./...

tui-lint:
	cd strix/interface/tui && test -z "$$(gofmt -l .)" && go vet ./...
