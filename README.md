# Pompier

Display notifications on your Linux desktop whenever an application opens a port, and control if it should be allowed through FirewallD.

In this readme, commands that need to be run as root will show a `#` symbol before whereas commands that any user can run are prefixed with `$`.

## Building

### Automated

Prerequisites :
- cargo
- make

To build this software:
```
$ make
```

To install it:
```
# make install
```

### Manual

Prerequisites: 
- cargo

```
$ cargo build
```

You will get two executable files in target/debug/: `audit_firewall` and `audit_client`.

Copy the `audit_firewall` and `audit_client` binaries to /usr/local/bin, and make m owned by root :
```
# chown root:root /usr/local/bin/audit_firewall
# chmod 755 /usr/local/bin/audit_firewall
# chown root:root /usr/local/bin/audit_client
# chmod 755 /usr/local/bin/audit_client
```

Copy the following from the sample folder, also making them owned by root
- audit-firewall.desktop to /etc/xdg/autostart
- bind.conf to /etc/audit/plugins.d
- bind.rules to /etc/audit/rules.d

## Final steps

Enable the audit service (and firewalld if it was not already enabled) on your system
```
# systemctl enable auditd.service
# systemctl enable firewalld.service
```

Reboot your computer. You should now have a notification everytime an app you open binds to a port.
