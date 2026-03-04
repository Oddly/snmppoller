.PHONY: build run test clean install deploy

build:
	go build -o snmppoller ./cmd/snmppoller

run: build
	./snmppoller -config config.example.yaml

test:
	go test ./... -count=1

clean:
	rm -f snmppoller

install: build
	install -m 755 snmppoller /usr/local/bin/snmppoller
	install -d /etc/snmppoller
	test -f /etc/snmppoller/config.yaml || install -m 644 config.example.yaml /etc/snmppoller/config.yaml

deploy: install
	install -m 644 deploy/snmppoller.service /etc/systemd/system/snmppoller.service
	systemctl daemon-reload
	systemctl enable snmppoller
