package adblock

import "testing"

func TestPackageBypassPolicy(t *testing.T) {
	engine := NewEngine()

	engine.SetBypassPackages([]string{
		"com.example.exempt",
		"com.example.shared",
		"",
	})

	tests := []struct {
		name     string
		packages []string
		want     bool
	}{
		{"exempt", []string{"com.example.exempt"}, true},
		{"normal", []string{"com.example.normal"}, false},
		{"unknown", nil, false},
		{"empty", []string{}, false},
		{"blank", []string{""}, false},
		{"shared-all-exempt", []string{
			"com.example.exempt",
			"com.example.shared",
		}, true},
		{"shared-partial-exempt", []string{
			"com.example.exempt",
			"com.example.normal",
		}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := engine.IsPackageBypassed(tt.packages); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPackageBypassReplacement(t *testing.T) {
	engine := NewEngine()

	engine.SetBypassPackages([]string{"com.example.first"})
	engine.SetBypassPackages([]string{"com.example.second"})

	if engine.IsPackageBypassed([]string{"com.example.first"}) {
		t.Fatal("old exemption was retained")
	}

	if !engine.IsPackageBypassed([]string{"com.example.second"}) {
		t.Fatal("new exemption was not applied")
	}

	engine.SetBypassPackages(nil)

	if engine.IsPackageBypassed([]string{"com.example.second"}) {
		t.Fatal("exemptions were not cleared")
	}
}
