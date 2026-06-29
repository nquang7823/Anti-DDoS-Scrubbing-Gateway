.PHONY: build test ui-test ui-build alerting-postgres-test

build:
	go build ./...

test:
	go test ./...

ui-test:
	@echo "UI tests not implemented yet"

ui-build:
	@echo "UI build not implemented yet"

alerting-postgres-test:
	@echo "Database integration tests not implemented yet"
