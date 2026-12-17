.PHONY: test lint selftest demo wifi-demo wifi-selftest install clean help

PYTHON ?= python3

install: ## Create .venv/ and install the router-config-xray command there
	$(PYTHON) -m venv .venv
	.venv/bin/pip install -e .
	@echo "Run with: .venv/bin/router-config-xray --demo"

help: ## Show available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN{FS=":.*?## "}{printf "  \033[36m%-10s\033[0m %s\n", $$1, $$2}'

test: ## Run the unit test suite
	$(PYTHON) -m unittest discover -s tests -v

lint: ## Byte-compile both commands to catch syntax errors
	$(PYTHON) -m py_compile router_config_xray.py wifi_probe.py

selftest: ## Run built-in checks for both commands
	$(PYTHON) router_config_xray.py --self-test
	$(PYTHON) wifi_probe.py --self-test

demo: ## Run the safe bundled demo (exit 2 = findings, which is expected)
	@code=0; $(PYTHON) router_config_xray.py --demo || code=$$?; \
	 if [ "$$code" -eq 0 ] || [ "$$code" -eq 2 ]; then exit 0; else exit "$$code"; fi

wifi-demo: ## Run the WiFi app offline demo (no hardware needed)
	@code=0; $(PYTHON) wifi_probe.py --demo --no-color || code=$$?; \
	 if [ "$$code" -eq 0 ] || [ "$$code" -eq 2 ]; then exit 0; else exit "$$code"; fi

wifi-selftest: ## Run the WiFi app internal checks
	$(PYTHON) wifi_probe.py --self-test

clean: ## Remove Python bytecode caches
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name '*.pyc' -delete
