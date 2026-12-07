package retire

import (
	"strings"
	"testing"
)

// TestScanPrefix: the start of a bundle too large to read names the
// library; a version cut off at the end of what was read doesn't count.
func TestScanPrefix(t *testing.T) {
	repo, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	bundle := "/*! jQuery v3.4.1 | (c) JS Foundation and other contributors | jquery.org/license */\n" + strings.Repeat("x", 4096)
	found := false
	for _, d := range repo.ScanPrefix([]byte(bundle)) {
		found = found || (d.Component == "jquery" && d.Version == "3.4.1")
	}
	if !found {
		t.Errorf("jQuery not found in the prefix: %v", repo.ScanPrefix([]byte(bundle)))
	}
	if d := repo.ScanPrefix([]byte(strings.Repeat("x", 4096) + "/*! jQuery v3.4")); len(d) != 0 {
		t.Errorf("a version at the cut counted: %v", d)
	}
}
