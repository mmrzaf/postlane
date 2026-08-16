package identifier

import "testing"

func TestValidUUID(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		value string
		want  bool
	}{
		{"lowercase", "550e8400-e29b-41d4-a716-446655440000", true},
		{"uppercase", "550E8400-E29B-41D4-A716-446655440000", true},
		{"empty", "", false},
		{"short", "550e8400-e29b-41d4-a716", false},
		{"wrong separators", "550e8400_e29b_41d4_a716_446655440000", false},
		{"non hex", "550e8400-e29b-41d4-a716-44665544000z", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := ValidUUID(tc.value); got != tc.want {
				t.Fatalf("ValidUUID(%q) = %v, want %v", tc.value, got, tc.want)
			}
		})
	}
}
