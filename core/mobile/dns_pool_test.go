package mobile

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/stretchr/testify/require"
)

type dnsPoolTestNetwork struct {
	adapter.NetworkManager
	snapshots [][]string
}

func (n *dnsPoolTestNetwork) DefaultNetworkInterface() *adapter.NetworkInterface {
	servers := n.snapshots[0]
	if len(n.snapshots) > 1 {
		n.snapshots = n.snapshots[1:]
	}
	return &adapter.NetworkInterface{DNSServers: servers}
}

func TestLocalDNSPoolUsesCurrentSnapshotAndRetiresOnEmptyList(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	n := &dnsPoolTestNetwork{snapshots: [][]string{{"192.0.2.53"}, {"192.0.2.54"}}}
	p := &platformTransport{ctx: t.Context(), logger: logger, networkManager: n}
	t.Cleanup(func() {
		if pool := p.serverSet.Load(); pool != nil {
			_ = pool.close()
		}
	})
	pool, err := p.networkServers()
	require.NoError(t, err)
	require.NotNil(t, pool)
	require.Equal(t, []string{"192.0.2.54"}, pool.servers)

	n.snapshots = [][]string{nil}
	current, err := p.networkServers()
	require.NoError(t, err)
	require.Nil(t, current)
	require.Nil(t, p.serverSet.Load())
	require.Error(t, pool.serverScope.Context().Err())
}
