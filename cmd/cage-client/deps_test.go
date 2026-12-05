package main

import (
	"os/exec"
	"strings"
	"testing"
)

// TestCageClientDirectImportsHaveNoVMOrProxyCore ensures cmd/cage-client never
// directly imports VM, Lima, VZ, container runtime, or Mihomo proxy packages.
func TestCageClientDirectImportsHaveNoVMOrProxyCore(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", `{{join .Imports "\n"}}`, ".").CombinedOutput()
	if err != nil {
		t.Fatalf("go list imports failed: %v\n%s", err, string(out))
	}
	forbidden := []string{
		"github.com/Lee-xeo/Claude-Cage/internal/vm",
		"github.com/Lee-xeo/Claude-Cage/internal/limaembed",
		"github.com/Lee-xeo/Claude-Cage/internal/managedproxy",
		"github.com/Lee-xeo/Claude-Cage/internal/containerenv",
		"github.com/lima-vm/lima/v2",
		"github.com/Code-Hex/vz",
	}
	for _, line := range strings.Split(string(out), "\n") {
		imp := strings.TrimSpace(line)
		for _, bad := range forbidden {
			if imp == bad || strings.HasPrefix(imp, bad+"/") {
				t.Fatalf("cmd/cage-client must not directly import %q (found %q)", bad, imp)
			}
		}
	}
}

// TestWireLinkHasZeroCoreTransitiveDeps ensures internal/wirelink stays
// decoupled from VM, proxy, guest isolation, and workbench packages.
func TestWireLinkHasZeroCoreTransitiveDeps(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", `{{join .Deps "\n"}}`, "github.com/Lee-xeo/Claude-Cage/internal/wirelink").CombinedOutput()
	if err != nil {
		t.Fatalf("go list wirelink deps failed: %v\n%s", err, string(out))
	}
	forbidden := []string{
		"github.com/Lee-xeo/Claude-Cage/internal/vm",
		"github.com/Lee-xeo/Claude-Cage/internal/limaembed",
		"github.com/Lee-xeo/Claude-Cage/internal/managedproxy",
		"github.com/Lee-xeo/Claude-Cage/internal/containerenv",
		"github.com/Lee-xeo/Claude-Cage/internal/cage",
		"github.com/Lee-xeo/Claude-Cage/internal/guestprofile",
		"github.com/Lee-xeo/Claude-Cage/internal/exitpolicy",
		"github.com/Lee-xeo/Claude-Cage/internal/netguard",
		"github.com/Lee-xeo/Claude-Cage/internal/workbench",
	}
	for _, line := range strings.Split(string(out), "\n") {
		dep := strings.TrimSpace(line)
		for _, bad := range forbidden {
			if dep == bad || strings.HasPrefix(dep, bad+"/") {
				t.Fatalf("internal/wirelink must not transitively depend on Sacred Core %q (found %q)", bad, dep)
			}
		}
	}
}
