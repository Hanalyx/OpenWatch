package ssh

import (
	"strings"
	"testing"
)

// @spec system-ssh-connectivity
// @ac AC-67
func TestInventoryCatalogCommands(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-67", func(t *testing.T) {
		plain, err := productionPlainCatalog()
		if err != nil {
			t.Fatal(err)
		}
		sudo, err := productionCatalog()
		if err != nil {
			t.Fatal(err)
		}
		sets := map[string][]string{
			"discovery": {"effective-uid", "os-release", "uname", "memory", "disk", "hostname", "fqdn", "selinux", "apparmor", "firewalld-service", "firewalld-state", "ufw-status", "nft-rules", "iptables-list"},
			"collector": {"effective-uid", "passwd", "shadow", "groups", "ports", "interfaces", "interface-stats", "routes", "firewall-engine", "ufw-rules", "nft-rules", "iptables-rules", "packages", "services", "kernel", "uptime", "mounts", "hash-sudoers", "hash-sshd", "hash-passwd", "hash-shadow", "reboot"},
		}
		for consumer, ids := range sets {
			for _, id := range ids {
				t.Run(consumer+"/"+id, func(t *testing.T) {
					s, l, privileged, e := SelectInventoryCommand(consumer, id)
					if e != nil {
						t.Fatal(e)
					}
					if s.Consumer != consumer || s.Operation != "read" || !validExecutionLimits(l) {
						t.Fatal("missing identity or bound")
					}
					if strings.Contains(string(s.InputCommand), "sudo ") {
						t.Fatal("nested sudo remains")
					}
					bad := s
					bad.InputCommand = append(append([]byte(nil), s.InputCommand...), ';', 'i', 'd')
					if privileged {
						entry, e := sudo.lookup(s)
						if e != nil {
							t.Fatal(e)
						}
						if entry.form != "direct" || entry.exit != "zero_or_error" || !strings.HasPrefix(entry.executable, "/") {
							t.Fatal("privileged read has uncertain exit contract")
						}
						if _, e = sudo.lookup(bad); e == nil {
							t.Fatal("arbitrary command admitted")
						}
						root, rl, rpriv, e := SelectInventoryCommand(consumer, id+"-root")
						if e != nil || rpriv {
							t.Fatal("fixed root form missing", e)
						}
						if _, e = plain.lookup(root, rl); e != nil {
							t.Fatal(e)
						}
					} else {
						if _, e = plain.lookup(s, l); e != nil {
							t.Fatal(e)
						}
						if _, e = plain.lookup(bad, l); e == nil {
							t.Fatal("arbitrary plain command admitted")
						}
					}
				})
			}
		}
	})
}
