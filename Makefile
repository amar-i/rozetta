.PHONY: install dev test run eval train clean docker

install:
	pip install -e .

dev:
	pip install -e ".[dev,all]"

test:
	pytest tests/ -v

run:
	rozetta --help

eval:
	rozetta eval run --challenges-dir ./challenges

train:
	rozetta train ingest ./training_data/

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null; \
	find . -name "*.pyc" -delete 2>/dev/null; \
	find . -name "*.egg-info" -exec rm -rf {} + 2>/dev/null; \
	true

docker:
	docker-compose up --build

docker-eval:
	docker-compose run rozetta rozetta eval run --challenges-dir ./challenges

challenges:
	python challenges/build_challenges.py
