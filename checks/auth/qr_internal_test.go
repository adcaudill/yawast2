package auth

import (
	"bytes"
	"image"
	"image/color"
	"image/png"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
)

// TestDecodeQR reads codes as the browser pictures them (200 pixels wide,
// at twice the size, within a margin): the first three the decoder can't
// read at its first try, clean as they are.
func TestDecodeQR(t *testing.T) {
	t.Parallel()
	for _, secret := range []string{"VSCVFRAFPQZUDG6JMGVQ7IZD2JOEVN3J", "XHJSWUK66NL76HZ3X3L3KY2XQFWNKRRJ",
		"S4ATDMTEIVXCD7RKQ5GF7Q4TSCUVS6XZ", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"} {
		uri := "otpauth://totp/Vault:scan%2Bywd08b4lwg@example.com?secret=" + secret + "&issuer=Vault&algorithm=SHA256&digits=8"
		m, err := qrcode.NewQRCodeWriter().Encode(uri, gozxing.BarcodeFormat_QR_CODE, 200, 200, nil)
		if err != nil {
			t.Fatal(err)
		}
		const pad = 12
		img := image.NewGray(image.Rect(0, 0, 2*(200+2*pad), 2*(200+2*pad)))
		for y := range img.Rect.Dy() {
			for x := range img.Rect.Dx() {
				qx, qy := x/2-pad, y/2-pad
				if qx < 0 || qy < 0 || qx >= 200 || qy >= 200 || !m.Get(qx, qy) {
					img.SetGray(x, y, color.Gray{Y: 255})
				}
			}
		}
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			t.Fatal(err)
		}
		if got := decodeQR(buf.Bytes()); got != uri {
			t.Errorf("%s: read %q", secret, got)
		}
	}
}
