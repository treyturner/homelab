SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
export PATH := $(CURDIR)/.venv/bin:$(CURDIR)/.tools:$(PATH)
export ANSIBLE_MODULE_UTILS := $(CURDIR)/ansible/roles/forgejo_runner/module_utils
export ANSIBLE_HOME := $(CURDIR)/.cache/ansible
export ANSIBLE_LOCAL_TEMP := $(ANSIBLE_HOME)/tmp
export ANSIBLE_NOCOLOR := 1
PLAY := tests/playbooks/fixture.yml
INVENTORY := examples/inventory/synthetic.yml

.PHONY: prepublish check setup lint test secrets audit

check: lint test secrets audit

setup:
	uv lock --check
	uv sync --locked
	python tools/bootstrap.py

lint: setup
	ruff check tools tests ansible
	ruff format --check tools tests ansible
	yamllint .github ansible examples tests/playbooks .yamllint.yml
	actionlint .github/workflows/verify.yml
	shellcheck examples/webhost/direct-deploy.sh tools/development-smoke.sh
	ansible-lint --offline $(PLAY) ansible/runner.yml ansible/webhost.yml ansible/development.yml
	ansible-playbook --syntax-check -i $(INVENTORY) $(PLAY)

test: setup
	python -m pytest -q
	ansible-playbook --check -i $(INVENTORY) $(PLAY)

secrets: setup
	python tools/scan.py

audit: setup
	pip-audit --strict --local

prepublish:
	head=$$(git rev-parse --verify HEAD); \
		status=$$(git status --porcelain --untracked-files=all); \
		test -z "$$status" || \
		{ echo "Publication requires a clean checkout"; exit 1; }; \
		echo "Checking $$head"; \
		$(MAKE) check; \
		python tools/scan.py --history; \
		test "$$head" = "$$(git rev-parse HEAD)"; \
		status=$$(git status --porcelain --untracked-files=all); \
		test -z "$$status"

.PHONY: rehearse
rehearse: setup
	test -n "$${QUALIFY_RUNNER:-}"
	scratch=$$(mktemp -d); trap 'rm -r -- "$$scratch"' EXIT; \
		python -m pytest -q --basetemp="$$scratch/tests" tests/test_runner_*.py
