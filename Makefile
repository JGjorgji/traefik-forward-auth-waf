GEOIP_DB ?= $(CURDIR)/GeoLite2-Country.mmdb
TEST_ASN_DB ?= $(CURDIR)/GeoLite2-ASN-Test.mmdb
export GEOIP_DB TEST_ASN_DB

.PHONY: build build\:dockerfile check lint test integration security hooks

check: lint test integration security

build:
	CGO_ENABLED=0 go build -o traefik-forward-auth-waf ./cmd/traefik-forward-auth-waf

build\:dockerfile:
	@tag=$$(git rev-parse --short HEAD) && \
	docker build -t "localhost/traefik-forward-auth-waf:$$tag" .

lint:
	@files=$$(gofmt -l cmd) || exit 1; \
	if [ -n "$$files" ]; then echo "Run gofmt -w on:"; echo "$$files"; exit 1; fi
	go vet ./...
	go vet -tags securitylab ./...

test:
	@for db in "$(GEOIP_DB)" "$(TEST_ASN_DB)"; do \
		test -f "$$db" && test -r "$$db" || { echo "Missing readable test database: $$db"; exit 1; }; \
	done
	go test -count=1 ./...
	go test -count=1 -race -tags securitylab ./...

integration:
	COMPOSE_PROJECT_NAME=waf-integration-check-$$$$ ./tests/integration/run.sh

security:
	COMPOSE_PROJECT_NAME=waf-security-check-$$$$ ./tests/security/run.sh

hooks:
	git config --local core.hooksPath .githooks
