package totp

import (
	"context"
	"testing"
	"time"
)

func TestSpeedUp(t *testing.T) {
	restore := SpeedUp(10)
	defer restore()
	start, real := Now(), time.Now()
	if err := Sleep(context.Background(), time.Second); err != nil {
		t.Fatal(err)
	}
	if got := Now().Sub(start); got < 900*time.Millisecond {
		t.Errorf("the clock moved %s in a second of its own", got)
	}
	if elapsed := time.Since(real); elapsed > 500*time.Millisecond {
		t.Errorf("a second of the clock took %s", elapsed)
	}
	restore()
	if d := time.Since(Now()); d > time.Second || d < -time.Second {
		t.Errorf("restored clock is %s off", d)
	}
}
