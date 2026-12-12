package inject

import "testing"

// TestConditionNumbers: five digits ending in 60 to 99 (never a time of day
// or a year to a date parser), and different.
func TestConditionNumbers(t *testing.T) {
	for range 1000 {
		a, b := ConditionNumbers()
		for _, n := range []int{a, b} {
			if n < 10000 || n > 99999 || n%100 < 60 {
				t.Fatalf("%d", n)
			}
		}
		if a == b {
			t.Fatalf("%d = %d", a, b)
		}
	}
}
