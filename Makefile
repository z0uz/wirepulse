PYTHON ?= python3
RUFF_TARGETS := netmon tests scripts advanced_packet_monitor.py pcap_analyzer.py

.PHONY: install install-dev test coverage lint lint-fix smoke docker-build clean

install:
	$(PYTHON) -m pip install -r requirements.txt

install-dev:
	$(PYTHON) -m pip install -r requirements-dev.txt

test:
	$(PYTHON) -m pytest -q

coverage:
	$(PYTHON) -m pytest -q --cov=netmon --cov-report=term-missing --cov-report=xml

lint:
	ruff check $(RUFF_TARGETS)

lint-fix:
	ruff check --fix $(RUFF_TARGETS)

smoke:
	$(PYTHON) scripts/smoke_test.py

docker-build:
	docker build -t netmon:3.0.0 .

clean:
	rm -rf build dist *.egg-info .pytest_cache .ruff_cache .coverage coverage.xml htmlcov
