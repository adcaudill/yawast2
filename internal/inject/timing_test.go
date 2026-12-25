package inject

import (
	"context"
	"testing"
	"time"
)

// TestConfirmWork: a payload that keeps the server busy for a time that isn't
// proportional to what was asked for is confirmed; a page slow at random, or
// by the same whatever is asked for, isn't.
func TestConfirmWork(t *testing.T) {
	ms := func(v ...int) []time.Duration {
		var out []time.Duration
		for _, x := range v {
			out = append(out, time.Duration(x)*time.Millisecond)
		}
		return out
	}
	for name, c := range map[string]struct {
		answers []time.Duration
		want    bool
	}{
		"in proportion":             {ms(1300, 20, 2600, 20, 1300, 20, 2600, 20), true},
		"grows faster, and drifts":  {ms(1700, 30, 6800, 60, 1400, 30, 7700, 40), true},
		"slow by its own work":      {ms(4300, 3020, 5700, 3100, 4400, 3050, 5600, 3010), true},
		"a cap":                     {ms(2000, 20, 2000, 20, 2000, 20, 2000, 20), false},
		"slow once":                 {ms(2000, 20, 20, 20, 20, 20, 20, 20), false},
		"slow at random, one round": {ms(1300, 20, 2600, 20, 2500, 20, 2600, 20), false},
		"a slow control":            {ms(1300, 20, 2600, 900, 1300, 20, 2600, 20), false},
		"too quick to tell":         {ms(300, 20, 600, 20, 300, 20, 600, 20), false},
	} {
		i := 0
		_, ok, err := ConfirmWork(context.Background(), func(context.Context, int) (time.Duration, error) {
			i++
			return c.answers[i-1], nil
		})
		if err != nil || ok != c.want {
			t.Errorf("%s: %v %v, want %v", name, ok, err, c.want)
		}
	}
}
