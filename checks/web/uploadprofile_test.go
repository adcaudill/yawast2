package web

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/adcaudill/yawast2/checks/discovery"
	"github.com/adcaudill/yawast2/checks/recon"
	"github.com/adcaudill/yawast2/internal/engine"
	"github.com/adcaudill/yawast2/internal/engine/enginetest"
)

// pngChunk is a PNG chunk of type typ holding data.
func pngChunk(typ string, data []byte) []byte {
	c := binary.BigEndian.AppendUint32(nil, uint32(len(data))) //nolint:gosec // a test chunk
	typed := append([]byte(typ), data...)
	c = append(c, typed...)
	return binary.BigEndian.AppendUint32(c, crc32.ChecksumIEEE(typed))
}

// resizedPNG is what ImageMagick writes for an image whose profile it read:
// a PNG with a zTXt "Raw profile type" holding the file's bytes as hex.
func resizedPNG(profile []byte) []byte {
	b := pngWithProfile("") // a valid PNG to start from
	iend := len(b) - 12
	out := append([]byte{}, b[:iend]...)
	if profile != nil {
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		fmt.Fprintf(zw, "\ntxt\n%8d\n%s\n", len(profile), hex.EncodeToString(profile))
		_ = zw.Close()
		out = append(out, pngChunk("zTXt", append([]byte("Raw profile type\x00\x00"), z.Bytes()...))...)
	}
	return append(out, b[iend:]...)
}

// TestUploadImageFileRead: an upload page that resizes images and reads the
// file a PNG's profile chunk names (ImageMagick's CVE-2022-44268) is
// reported from the copy it makes; one that doesn't read it isn't.
func TestUploadImageFileRead(t *testing.T) {
	t.Parallel()
	passwd := []byte("root:x:0:0:root:/root:/bin/bash\n")
	for _, vulnerable := range []bool{true, false} {
		var mu sync.Mutex
		outputs := map[string][]byte{}
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case r.Method == http.MethodPost:
				f, _, err := r.FormFile("image")
				if err != nil {
					http.Error(w, "no file", http.StatusBadRequest)
					return
				}
				b, _ := io.ReadAll(f)
				var profile []byte
				if vulnerable && bytes.Contains(b, []byte("profile\x00/etc/passwd")) {
					profile = passwd
				}
				mu.Lock()
				n++
				name := fmt.Sprintf("/out/%d.png", n)
				outputs[name] = resizedPNG(profile)
				mu.Unlock()
				fmt.Fprintf(w, `<html><a href="%s">your image</a></html>`, name)
			case strings.HasPrefix(r.URL.Path, "/out/"):
				mu.Lock()
				b, ok := outputs[r.URL.Path]
				mu.Unlock()
				if !ok {
					http.NotFound(w, r)
					return
				}
				w.Header().Set("Content-Type", "image/png")
				_, _ = w.Write(b)
			default:
				fmt.Fprint(w, `<html><form method="post" enctype="multipart/form-data"><input type="file" name="image"><input type="submit"></form></html>`)
			}
		}))
		rep := enginetest.Run(t, srv.URL+"/", engine.Intrusive, recon.Root{}, discovery.Crawl{MaxPages: 5, MaxDepth: 1}, Upload{})
		srv.Close()
		if got := len(enginetest.Find(rep, ruleUploadFileRead)) == 1; got != vulnerable {
			t.Errorf("vulnerable %v: reported %v", vulnerable, got)
		}
	}
}

// TestPNGText: zTXt chunks are inflated, tEXt read as they are.
func TestPNGText(t *testing.T) {
	t.Parallel()
	if got := pngText(resizedPNG([]byte("root:x:0:0:"))); !bytes.Contains(got, rootHex) {
		t.Errorf("zTXt not read: %q", got)
	}
	if got := pngText(pngWithProfile("/etc/passwd")); !bytes.Contains(got, []byte("profile\x00/etc/passwd")) {
		t.Errorf("tEXt not read: %q", got)
	}
	if pngText([]byte("GIF89a")) != nil {
		t.Error("not a PNG, read anyway")
	}
}
