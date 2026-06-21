SOURCE_FILES := $(wildcard src/bin/*/*.rs)

all: audit_firewall audit_client

audit_client: src/bin/audit_client.rs $(SOURCE_FILES)
	cargo build --release --bin $@

audit_firewall: src/bin/audit_firewall.rs $(SOURCE_FILES)
	cargo build --release --bin $@

install:
	install -Dm 755 -o root -g root target/release/audit_firewall /usr/local/bin/
	install -Dm 755 -o root -g root target/release/audit_client /usr/local/bin/
	install -Dm 644 -o root -g root sample/audit-firewall.desktop /etc/xdg/autostart
	install -Dm 644 -o root -g root sample/bind.conf /etc/audit/plugins.d
	install -Dm 644 -o root -g root sample/bind.rules /etc/audit/rules.d

uninstall:
	-rm /usr/local/bin/audit_firewall
	-rm /usr/local/bin/audit_client
	-rm /etc/xdg/autostart/audit-firewall.desktop
	-rm /etc/audit/plugins.d/bind.conf
	-rm /etc/audit/rules.d/bind.rules
