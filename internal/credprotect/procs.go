package credprotect

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// LocalProcesses checks processes on this Linux machine through /proc. A
// process is the same process only if its PID and its start time (field 22
// of /proc/PID/stat, in clock ticks since boot) both match, so a reused PID
// is not mistaken for the owner.
type LocalProcesses struct{}

// Self reads this process in the /proc view used by Alive.
func (LocalProcesses) Self() (Owner, error) { return SelfOwner() }

// Alive reports whether a process with this PID and start time exists. An
// identity it cannot determine (no PID or no start time, or a stat it
// cannot read) is an error, never "not alive": only a definite answer may
// release a slot.
func (LocalProcesses) Alive(pid int, start string) (bool, error) {
	if _, err := strconv.ParseUint(start, 10, 64); pid <= 0 || err != nil {
		return false, errors.New("credprotect: process identity is incomplete")
	}
	// The syscall and procfs must name PIDs in the same namespace.
	if err := checkOwnPIDView(); err != nil {
		return false, err
	}
	got, err := processStart(pid)
	if errors.Is(err, os.ErrNotExist) {
		// hidepid can make a live process return ENOENT. Signal zero sends
		// nothing and checks existence without depending on procfs visibility.
		// Only ESRCH confirms absence. Success, EPERM and every other result
		// leave the recorded instance uncertain and must refuse proof.
		if probeErr := syscall.Kill(pid, 0); errors.Is(probeErr, syscall.ESRCH) {
			return false, nil
		} else if probeErr != nil {
			return false, fmt.Errorf("credprotect: confirm process absence: %w", probeErr)
		}
		return false, fmt.Errorf("credprotect: process exists but its identity is unreadable: %w", err)
	}
	if err != nil {
		return false, err
	}
	return got == start, nil
}

// processStart reads a process's start time from /proc/PID/stat.
func processStart(pid int) (string, error) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return "", err
	}
	return parseStart(string(b))
}

// parseStart returns field 22 of a /proc/PID/stat line. The command name,
// field 2, is in parentheses and may contain spaces and parentheses, so
// fields are counted from the last ')'.
func parseStart(s string) (string, error) {
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return "", errors.New("credprotect: unreadable process stat")
	}
	fields := strings.Fields(s[i+1:])
	// fields[0] is field 3 (state); field 22 is fields[19].
	if len(fields) < 20 {
		return "", errors.New("credprotect: short process stat")
	}
	if _, err := strconv.ParseUint(fields[19], 10, 64); err != nil {
		return "", errors.New("credprotect: invalid process start time")
	}
	return fields[19], nil
}

// SelfOwner reads the native process identity without registering it. Native
// proof requires a visible /proc mounted for this PID namespace. Missing
// machine or boot identity is an error; a hostname is never a substitute.
func SelfOwner() (Owner, error) {
	pid := os.Getpid()
	if err := checkOwnPIDView(); err != nil {
		return Owner{}, err
	}
	machine, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return Owner{}, err
	}
	machineID := strings.TrimSpace(string(machine))
	if machineID == "" {
		return Owner{}, errors.New("credprotect: missing machine ID")
	}
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return Owner{}, err
	}
	bootID := strings.TrimSpace(string(boot))
	if bootID == "" {
		return Owner{}, errors.New("credprotect: missing boot ID")
	}
	namespace, err := os.Readlink("/proc/self/ns/pid")
	if err != nil {
		return Owner{}, err
	}
	if !strings.HasPrefix(namespace, "pid:[") || !strings.HasSuffix(namespace, "]") {
		return Owner{}, errors.New("credprotect: unreadable PID namespace")
	}
	start, err := processStart(pid)
	if err != nil {
		return Owner{}, fmt.Errorf("credprotect: own start time: %w", err)
	}
	return Owner{Machine: machineID, BootID: bootID, PIDNamespace: namespace, PID: pid, Start: start}, nil
}

func checkOwnPIDView() error {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	return ownPIDView(string(status), os.Getpid())
}

// NSpid lists PIDs relative to the procfs mount's namespace and descendants.
// Exactly our PID must be visible. An ancestor's /proc view is not usable
// with the PIDs recorded in this process's namespace.
func ownPIDView(status string, pid int) error {
	for _, line := range strings.Split(status, "\n") {
		if strings.HasPrefix(line, "NSpid:") {
			fields := strings.Fields(strings.TrimPrefix(line, "NSpid:"))
			if len(fields) == 1 && fields[0] == strconv.Itoa(pid) {
				return nil
			}
			return errors.New("credprotect: /proc is mounted for another PID namespace")
		}
	}
	return errors.New("credprotect: cannot determine the /proc PID namespace")
}
