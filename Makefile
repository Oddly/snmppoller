.PHONY: build run test clean

build:
	go build -o snmppoller ./cmd/snmppoller

run: build
	./snmppoller -config config.example.yaml

test:
	go test ./internal/...

clean:
	rm -f snmppoller
