// Package archtest enforces the dependency rule: features depend only on
// shared; shared depends on neither features nor app; only main imports features/app wiring.
package archtest

import (
	"os/exec"
	"strings"
	"testing"
)

const root = "github.com/constantyn/portier/internal/"

func TestDependencyRule(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", `{{.ImportPath}} {{join .Imports " "}}`, root+"...").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		fields := strings.Fields(line)
		pkg, imports := fields[0], fields[1:]
		if !strings.HasPrefix(pkg, root) {
			continue
		}
		layer, feature := split(strings.TrimPrefix(pkg, root))
		for _, imp := range imports {
			if !strings.HasPrefix(imp, root) {
				continue
			}
			il, ifeat := split(strings.TrimPrefix(imp, root))
			switch {
			case il == "app":
				t.Errorf("%s imports app", pkg)
			case layer == "shared" && il == "features":
				t.Errorf("shared package %s imports feature %s", pkg, imp)
			case layer == "features" && il == "features" && feature != ifeat:
				t.Errorf("feature %s imports feature %s (go through shared/ports)", pkg, imp)
			}
		}
	}
}

// split returns the layer (app, features, shared) and, for features, the feature name.
func split(rel string) (layer, feature string) {
	parts := strings.Split(rel, "/")
	layer = parts[0]
	if layer == "features" && len(parts) > 1 {
		feature = parts[1]
	}
	return
}
