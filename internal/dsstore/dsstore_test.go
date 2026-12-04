package dsstore_test

import (
	"encoding/binary"
	"reflect"
	"testing"
	"time"

	"github.com/adcaudill/yawast2/internal/dsstore"
	"github.com/adcaudill/yawast2/internal/dsstore/dsstoretest"
)

func TestParseLeaf(t *testing.T) {
	data := dsstoretest.Build([][][]byte{{dsstoretest.Record(".", true), dsstoretest.Record("admin", true), dsstoretest.Record("backup.zip", false),
		dsstoretest.Record("backup.zip", false), dsstoretest.Record("résumé.pdf", false)}}, nil)
	got, err := dsstore.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []dsstore.Entry{{"admin", true}, {"backup.zip", false}, {"résumé.pdf", false}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestParseInternalNode(t *testing.T) {
	data := dsstoretest.Build([][][]byte{{dsstoretest.Record("a.php", false)}, {dsstoretest.Record("c.php", false), dsstoretest.Record("d", true)}},
		[][]byte{dsstoretest.Record("b.php", false)})
	got, err := dsstore.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	want := []dsstore.Entry{{"a.php", false}, {"b.php", false}, {"c.php", false}, {"d", true}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestParseRejectsBadInput(t *testing.T) {
	good := dsstoretest.Build([][][]byte{{dsstoretest.Record("x", false)}}, nil)
	cases := map[string][]byte{
		"empty":     nil,
		"html":      []byte("<html>Not Found</html>"),
		"magic":     append(append([]byte{}, dsstore.Magic...), make([]byte, 40)...),
		"truncated": good[:len(good)/2],
	}
	for name, b := range cases {
		if _, err := dsstore.Parse(b); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
	// A node that points to itself is a cycle, not an infinite loop.
	loop := append([]byte{}, good...)
	be := binary.BigEndian
	nodeOff := 4 + 0x1000*3 // block 2, the root node
	be.PutUint32(loop[nodeOff:], 2)
	done := make(chan error, 1)
	go func() { _, err := dsstore.Parse(loop); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("cycle parsed without error")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cycle: parse did not finish")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(dsstoretest.Build([][][]byte{{dsstoretest.Record("admin", true), dsstoretest.Record("index.php", false)}}, nil))
	f.Add(dsstoretest.Build([][][]byte{{dsstoretest.Record("a", false)}, {dsstoretest.Record("c", false)}}, [][]byte{dsstoretest.Record("b", false)}))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = dsstore.Parse(data) // must not panic
	})
}
