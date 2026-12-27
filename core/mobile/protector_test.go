package mobile

import "testing"

type protectorTestPlatform struct{ PlatformInterface }

func (*protectorTestPlatform) UsePlatformAutoRedirect() bool { return false }
func (*protectorTestPlatform) StartDefaultInterfaceMonitor(InterfaceUpdateListener) error {
	return nil
}
func (*protectorTestPlatform) CloseDefaultInterfaceMonitor(InterfaceUpdateListener) error {
	return nil
}
func (*protectorTestPlatform) GetInterfaces() (NetworkInterfaceIterator, error) { return nil, nil }

func (*protectorTestPlatform) UsePlatformAutoDetectInterfaceControl() bool { return true }
func (*protectorTestPlatform) UseProcFS() bool                             { return false }
func (*protectorTestPlatform) LocalDNSTransport() LocalDNSTransport        { return nil }

func TestFailedInstanceReleasesSocketProtector(t *testing.T) {
	platform := new(protectorTestPlatform)
	before := protector.Load()
	_, err := NewInstance(platform, &StartOptions{CoreConfig: "{"})
	if err == nil {
		t.Fatal("invalid instance config accepted")
	}
	if after := protector.Load(); after != before {
		t.Fatal("failed instance left its platform socket protector installed")
	}
}

func TestFailedProbeReleasesSocketProtector(t *testing.T) {
	platform := new(protectorTestPlatform)
	before := protector.Load()
	_, err := prepareTestEnv(nil, false, platform, &TestRequest{CoreConfig: "{"})
	if err == nil {
		t.Fatal("invalid probe config accepted")
	}
	if after := protector.Load(); after != before {
		t.Fatal("failed probe left its platform socket protector installed")
	}
}

func TestProbeEnvironmentReleasesSocketProtectorOnClose(t *testing.T) {
	before := protector.Load()
	platform := new(protectorTestPlatform)
	env, err := prepareTestEnv(nil, false, platform, &TestRequest{
		CoreConfig: `{"outbounds":[{"type":"direct","tag":"direct"}]}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	active := protector.Load()
	env.Close()
	if active == nil || active.platform != platform {
		t.Fatal("probe started without its platform protector")
	}
	if protector.Load() != before {
		t.Fatal("closing the probe did not restore the previous platform protector")
	}
}

func TestSocketProtectorPrefersLiveOwnerAndRestoresAfterClose(t *testing.T) {
	before := protector.Load()
	platform := new(protectorTestPlatform)
	probe := acquireProtector(platform, true)
	t.Cleanup(func() { releaseProtector(probe) })
	live := acquireProtector(platform, false)
	t.Cleanup(func() { releaseProtector(live) })
	otherProbe := acquireProtector(new(protectorTestPlatform), true)
	t.Cleanup(func() { releaseProtector(otherProbe) })
	if protector.Load() != live {
		t.Fatal("probe replaced the live platform")
	}
	_, err := NewInstance(platform, &StartOptions{CoreConfig: "{"})
	if err == nil || protector.Load() != live {
		t.Fatal("failed restart did not restore the earlier owner for the same platform")
	}
	releaseProtector(live)
	if protector.Load() != otherProbe {
		t.Fatal("closing live owner did not restore the latest probe")
	}
	releaseProtector(probe)
	if protector.Load() != otherProbe {
		t.Fatal("closing an older probe removed the current probe")
	}
	releaseProtector(otherProbe)
	if protector.Load() != before {
		t.Fatal("closing all owners left a stale platform installed")
	}
}
