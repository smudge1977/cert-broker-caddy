GO ?= go

.PHONY: test vet format build-caddy clean

test:
	$(GO) test ./...

vet:
	$(GO) vet ./...

format:
	$(GO) fmt ./...

build-caddy:
	xcaddy build --with github.com/smudge1977/cert-broker-caddy=.

clean:
	rm -f caddy
