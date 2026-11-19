.DEFAULT_GOAL := help

CARGO ?= cargo
ROOT ?= .
BENCH_JOBS ?= 1

.PHONY: help check lint lint-fix fmt fmt-check fmt-fix verify test test-verbose \
	bench bench-parse bench-scan bench-tree bench-quick bench-real \
	run-scan run-scan-release run-scan-cache run-scan-cache-release \
	run-tui run-tui-release run-tui-no-cache \
	profile-scan profile-tui doc package clean

help: ## Show available Makefile targets
	@printf "%-22s %s\n" "Target" "Description"
	@printf "%-22s %s\n" "------" "-----------"
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*## "}; {printf "%-22s %s\n", $$1, $$2}'

check: ## Check compilation of all targets
	$(CARGO) check --all-targets

lint: ## Run Clippy with warnings denied
	$(CARGO) clippy --all-targets --all-features -- -D warnings

lint-fix: ## Apply Clippy suggestions where possible
	$(CARGO) clippy --all-targets --all-features --fix --allow-dirty --allow-staged

fmt: ## Format all files in place
	$(CARGO) fmt --all

fmt-check: ## Check formatting without modifying files
	$(CARGO) fmt --all --check

fmt-fix: fmt ## Alias for fmt

verify: fmt-check lint test ## Run the full verification gate

test: ## Run unit and integration tests
	$(CARGO) test

test-verbose: ## Run tests with captured output shown
	$(CARGO) test -- --nocapture

bench: ## Run all Criterion benchmarks (one build job at a time)
	$(CARGO) bench --jobs $(BENCH_JOBS)

bench-parse: ## Run parser microbenchmarks
	$(CARGO) bench --bench parse

bench-scan: ## Run synthetic scan benchmarks
	$(CARGO) bench --bench scan

bench-tree: ## Run tree, path, and report benchmarks
	$(CARGO) bench --bench tree

bench-quick: ## Run all benchmarks with fewer samples
	$(CARGO) bench -- --quick

bench-real: ## Benchmark DISKSCAN_BENCH_ROOT (set it to a real directory)
	@test -n "$(DISKSCAN_BENCH_ROOT)" || { \
		echo "set DISKSCAN_BENCH_ROOT, e.g. DISKSCAN_BENCH_ROOT=/System/Volumes/Data make bench-real"; \
		exit 1; \
	}
	DISKSCAN_BENCH_ROOT="$(DISKSCAN_BENCH_ROOT)" $(CARGO) bench --bench scan -- scan_real

run-scan: ## Scan ROOT in dev mode (ROOT=. by default)
	$(CARGO) run -- scan "$(ROOT)"

run-scan-release: ## Scan ROOT in release mode
	$(CARGO) run --release -- scan "$(ROOT)"

run-scan-cache: ## Scan ROOT using the persistent cache
	$(CARGO) run -- scan "$(ROOT)" --cache

run-scan-cache-release: ## Scan ROOT using the persistent cache in release mode
	$(CARGO) run --release -- scan "$(ROOT)" --cache

run-tui: ## Open the TUI on ROOT in dev mode
	$(CARGO) run -- tui "$(ROOT)"

run-tui-release: ## Open the TUI on ROOT in release mode
	$(CARGO) run --release -- tui "$(ROOT)"

run-tui-no-cache: ## Open the TUI on ROOT without the persistent cache
	$(CARGO) run -- tui "$(ROOT)" --no-cache

profile-scan: ## Scan ROOT with the profiling profile
	$(CARGO) run --profile profiling -- scan "$(ROOT)"

profile-tui: ## Open the TUI with the profiling profile
	$(CARGO) run --profile profiling -- tui "$(ROOT)"

doc: ## Build API documentation
	$(CARGO) doc --no-deps

package: ## Build a universal archive and Homebrew formula
	./scripts/package.sh

clean: ## Remove target artifacts
	$(CARGO) clean
