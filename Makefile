PYTHON ?= .venv/bin/python

.PHONY: typecheck test check install-hooks

typecheck:
	$(PYTHON) -m mypy --strict plecost_db tools

test:
	$(PYTHON) -m pytest -q

check: typecheck test

# Blocks `git commit` unless `make check` passes.
install-hooks:
	git config core.hooksPath .githooks
