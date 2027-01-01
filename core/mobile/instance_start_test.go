package mobile

import "testing"

func TestInstanceStartStopCycles(t *testing.T) {
	before := runningInstances.Load()
	for range 3 {
		i, err := NewInstance(new(protectorTestPlatform), &StartOptions{CoreConfig: "{}"})
		if err != nil {
			t.Fatal(err)
		}
		if err := i.Start(); err != nil {
			t.Fatal(err)
		}
		if !i.running() || activeInstance.Load() != i || runningInstances.Load() != before+1 {
			i.Close()
			t.Fatal("successful start did not publish the box")
		}
		if err := i.Close(); err != nil {
			t.Fatal(err)
		}
		if i.running() || activeInstance.Load() == i || runningInstances.Load() != before || i.Start() == nil {
			t.Fatal("closed box is still active or accepted restart")
		}
	}
}

func TestInstanceCloseDuringStartup(t *testing.T) {
	before, active := runningInstances.Load(), activeInstance.Load()
	i, err := NewInstance(new(protectorTestPlatform), &StartOptions{CoreConfig: "{}"})
	if err != nil {
		t.Fatal(err)
	}
	defer i.Close()
	err = i.startBox(func() error {
		if i.running() {
			t.Fatal("partially started box exposed as running")
		}
		if err := i.Start(); err == nil {
			t.Fatal("second start accepted while start pending")
		}
		if err := i.handle.Start(); err != nil {
			t.Fatal(err)
		}
		// Stop wins just before Start publishes the box.
		if err := i.Close(); err != nil {
			t.Fatal(err)
		}
		return nil
	})
	if err == nil || i.running() || runningInstances.Load() != before || activeInstance.Load() != active {
		t.Fatalf("closed instance reported successful start or leaked into active state: %v", err)
	}
}
