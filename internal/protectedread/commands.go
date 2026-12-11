package protectedread

// CommandID selects an exact reviewed command, never caller-supplied bytes.
type CommandID uint16

const (
	PrivilegeTrue CommandID = iota + 1
	EffectiveUID
	OSRelease
	Uname
	Memory
	Disk
	Hostname
	FQDN
	SELinux
	AppArmor
	FirewalldService
	FirewalldState
	UFWStatus
	NFTRules
	IPTablesList
	Passwd
	Shadow
	Groups
	Ports
	Interfaces
	InterfaceStats
	Routes
	FirewallEngine
	UFWRules
	IPTablesRules
	Packages
	Services
	Kernel
	Uptime
	Mounts
	HashSudoers
	HashSSHD
	HashPasswd
	HashShadow
	Reboot
)

func commandEntry(c Consumer, id CommandID) string {
	if c == Liveness {
		if id == PrivilegeTrue {
			return "liveness-true"
		}
		return ""
	}
	common := map[CommandID]string{EffectiveUID: "effective-uid", NFTRules: "nft-rules"}
	if c != Discovery && c != Collector {
		return ""
	}
	if entry := common[id]; entry != "" {
		return entry
	}
	if c == Discovery {
		return map[CommandID]string{OSRelease: "os-release", Uname: "uname", Memory: "memory", Disk: "disk", Hostname: "hostname", FQDN: "fqdn", SELinux: "selinux", AppArmor: "apparmor", FirewalldService: "firewalld-service", FirewalldState: "firewalld-state", UFWStatus: "ufw-status", IPTablesList: "iptables-list"}[id]
	}
	return map[CommandID]string{Passwd: "passwd", Shadow: "shadow", Groups: "groups", Ports: "ports", Interfaces: "interfaces", InterfaceStats: "interface-stats", Routes: "routes", FirewallEngine: "firewall-engine", UFWRules: "ufw-rules", IPTablesRules: "iptables-rules", Packages: "packages", Services: "services", Kernel: "kernel", Uptime: "uptime", Mounts: "mounts", HashSudoers: "hash-sudoers", HashSSHD: "hash-sshd", HashPasswd: "hash-passwd", HashShadow: "hash-shadow", Reboot: "reboot"}[id]
}
