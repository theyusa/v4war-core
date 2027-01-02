package mobile

import (
	"context"
	"errors"
	"io"
	stdlog "log"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"V4WarLiteCore/adblock"
	"V4WarLiteCore/internal/probe"
	"V4WarLiteCore/internal/xray"

	"github.com/gofrs/uuid/v5"
	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	sbdns "github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/experimental/clashmode"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/x/list"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

const boxCloseTimeout = 2 * time.Second

// Main boxes past Start and not yet closed; probe boxes are not Instances.
var runningInstances atomic.Int32

// The last Instance started and not yet closed.
var activeInstance atomic.Pointer[Instance]

type StartOptions struct {
	CoreConfig              string
	AdblockRoutingPolicy    string
	NeedXray                bool
	XrayConfig              string
	XrayOutboundDNSStrategy string
	XrayLazyStart           bool
	XrayIdleSeconds         int32
	XrayFullIdleSeconds     int32
	// Unexported so gomobile skips the slice; filled through AddXrayFullConfig.
	xrayFullConfigs []string
}

func (o *StartOptions) AddXrayFullConfig(config string) {
	o.xrayFullConfigs = append(o.xrayFullConfigs, config)
}

var _ probe.Box = (*boxHandle)(nil)

// The ctx handed to box.New is the box's service context (box.Context registers into the caller's
// registry and New reuses it), so no Box.Context() accessor is needed.
type boxHandle struct {
	ctx context.Context
	*box.Box
}

func (h *boxHandle) Context() context.Context {
	return h.ctx
}

type Instance struct {
	protectorOwner *protectorState
	wrapper        *platformInterfaceWrapper
	handle         *boxHandle
	cancel         context.CancelFunc
	xray           *xray.Stack

	pauseManager   pause.Manager
	outbounds      adapter.OutboundManager
	connections    adapter.ConnectionManager
	traffic        *trafficcontrol.Manager
	clashMode      *clashmode.Manager
	cacheFile      adapter.CacheFile
	urlTestHistory *urltest.HistoryStorage
	logFactory     log.Factory
	// The route rules the router was built from, in its order, for TestRoute.
	routeRules           []option.Rule
	ruleSetTags          []string
	adblockRoutingPolicy *adblock.RoutingPolicy

	interfaceMonitor    tun.DefaultInterfaceMonitor
	interfaceCallback   *list.Element[tun.DefaultInterfaceUpdateCallback]
	interfaceAccess     sync.Mutex
	interfaceKey        string
	interfaceLost       bool
	interfaceGeneration uint64

	wokeAt          atomic.Int64
	resetAccess     sync.Mutex
	resetAt         int64
	resetNetworkKey string

	stateAccess     sync.Mutex
	startRequested  bool
	started         bool
	closed          bool
	localDNSFailure *LocalDNSFailure

	statusAccess      sync.Mutex
	statusSampled     bool
	lastUplinkTotal   int64
	lastDownlinkTotal int64

	historyAccounting     bool
	outboundTrafficAccess sync.Mutex
	outboundTraffic       map[string]pendingTraffic
	seenConnTraffic       map[uuid.UUID]pendingTraffic
}

// Mirrors rpc.Start + boxmain.Create: Xray first, then the box, whose ctx is published to the Xray
// resolvers before Start.
func NewInstance(platform PlatformInterface, options *StartOptions) (*Instance, error) {
	if platform == nil {
		return nil, E.New("nil platform interface")
	}
	if options == nil {
		return nil, E.New("nil start options")
	}
	if sDebug {
		stdlog.Println("Start:", options.CoreConfig)
		if options.NeedXray {
			stdlog.Println("Start Xray:", options.XrayConfig)
		}
	}
	owner := acquireProtector(platform, false)
	var instance *Instance
	defer func() {
		if instance == nil {
			releaseProtector(owner)
		}
	}()

	// No Egress: BindToDevice needs CAP_NET_RAW, which an app never has; the protect controller covers the plain dial path.
	xrayStack := new(xray.Stack)
	err := xrayStack.Start(xray.StackOptions{
		NeedXray:    options.NeedXray,
		Config:      options.XrayConfig,
		Lazy:        options.XrayLazyStart,
		Idle:        time.Duration(options.XrayIdleSeconds) * time.Second,
		FullConfigs: options.xrayFullConfigs,
		FullIdle:    time.Duration(options.XrayFullIdleSeconds) * time.Second,
		DNSStrategy: options.XrayOutboundDNSStrategy,
	})
	if err != nil {
		return nil, err
	}

	wrapper := newPlatformInterfaceWrapper(platform)
	ctx := newBoxContext(platform, wrapper)
	var routingPolicy *adblock.RoutingPolicy
	if options.AdblockRoutingPolicy != "" && !adblockRoutingSupported {
		xrayStack.Close()
		return nil, E.New("this core does not support routing adblock")
	}
	if adblockRoutingSupported {
		routingPolicy, err = adblock.NewRoutingPolicy(adblock.Default(), options.AdblockRoutingPolicy)
		if err != nil {
			xrayStack.Close()
			return nil, err
		}
		ctx = sbdns.ContextWithAdblockHook(ctx, routingPolicy)
	} else {
		ctx = sbdns.ContextWithAdblockHook(ctx, adblock.Default())
	}
	boxOptions, err := parseConfig(ctx, options.CoreConfig)
	if err != nil {
		xrayStack.Close()
		return nil, err
	}
	probe.CollectXrayProbeRoutes(&boxOptions, options.XrayConfig, options.xrayFullConfigs).Register(ctx)
	ctx, cancel := context.WithCancel(ctx)
	urlTestHistory := urltest.NewHistoryStorage()
	ctx = service.ContextWithPtr(ctx, urlTestHistory)
	boxInstance, err := box.New(box.Options{
		Context:           ctx,
		Options:           boxOptions,
		PlatformLogWriter: newPlatformLogWriter(boxOptions.Log),
	})
	if err != nil {
		cancel()
		urlTestHistory.Close()
		xrayStack.Close()
		return nil, E.Cause(err, "create service")
	}
	tracker := adblock.NewConnectionTracker(adblock.Default())
	if routingPolicy != nil {
		tracker = adblock.NewConnectionTrackerWithPolicy(routingPolicy)
	}
	boxInstance.Router().AppendTracker(tracker)
	xrayStack.PublishBoxContext(ctx)
	var (
		routeRules  []option.Rule
		ruleSetTags []string
	)
	if boxOptions.Route != nil {
		routeRules = boxOptions.Route.Rules
		for _, rs := range boxOptions.Route.RuleSet {
			for _, tag := range rs.Tag {
				if tag != "" {
					ruleSetTags = append(ruleSetTags, tag)
				}
			}
		}
	}
	instance = &Instance{
		protectorOwner:       owner,
		wrapper:              wrapper,
		handle:               &boxHandle{ctx: ctx, Box: boxInstance},
		cancel:               cancel,
		xray:                 xrayStack,
		pauseManager:         service.FromContext[pause.Manager](ctx),
		outbounds:            service.FromContext[adapter.OutboundManager](ctx),
		connections:          service.FromContext[adapter.ConnectionManager](ctx),
		traffic:              service.PtrFromContext[trafficcontrol.Manager](ctx),
		clashMode:            service.PtrFromContext[clashmode.Manager](ctx),
		cacheFile:            service.FromContext[adapter.CacheFile](ctx),
		urlTestHistory:       urlTestHistory,
		logFactory:           boxInstance.LogFactory(),
		routeRules:           routeRules,
		adblockRoutingPolicy: routingPolicy,
		ruleSetTags:          ruleSetTags,
	}
	instance.setupHistory()
	instance.watchDefaultInterface(boxInstance.Network().InterfaceMonitor())
	return instance, nil
}

// Registered before Start, so the interface the box starts on is recorded rather than taken for a switch.
func (i *Instance) watchDefaultInterface(monitor tun.DefaultInterfaceMonitor) {
	if monitor == nil {
		return
	}
	if current := monitor.DefaultInterface(); current != nil {
		i.interfaceKey = interfaceNetworkKey(current)
	}
	i.interfaceMonitor = monitor
	i.interfaceCallback = monitor.RegisterCallback(i.defaultInterfaceUpdated)
}

// Recycle Xray when the effective interface or its addresses change.
// A transient loss alone does not recycle it; recovery does, even on the same interface.
func (i *Instance) defaultInterfaceUpdated(defaultInterface *control.Interface, _ int) {
	switched, generation := i.updateInterfaceIdentityGeneration(defaultInterface)
	if switched && i.wrapper.ResetConnectionsOnNetworkChange() {
		go i.xray.RecycleIf(xrayRecycleCooldown, func() bool { return i.automaticXrayRecycleAllowedForGeneration(generation) })
	}
}

func (i *Instance) currentInterfaceGeneration() uint64 {
	i.interfaceAccess.Lock()
	defer i.interfaceAccess.Unlock()
	return i.interfaceGeneration
}

func (i *Instance) automaticXrayRecycleAllowedForGeneration(generation uint64) bool {
	if !i.wrapper.ResetConnectionsOnNetworkChange() {
		return false
	}
	i.interfaceAccess.Lock()
	defer i.interfaceAccess.Unlock()
	return !i.interfaceLost && i.interfaceGeneration == generation
}

func (i *Instance) updateInterfaceIdentityGeneration(defaultInterface *control.Interface) (bool, uint64) {
	i.interfaceAccess.Lock()
	defer i.interfaceAccess.Unlock()
	if defaultInterface == nil {
		if !i.interfaceLost {
			i.interfaceGeneration++
		}
		i.interfaceLost = true
		return false, i.interfaceGeneration
	}
	key := interfaceNetworkKey(defaultInterface)
	changed := i.interfaceLost || i.interfaceKey != key
	switched := i.interfaceKey != "" && changed
	if changed {
		i.interfaceGeneration++
	}
	i.interfaceLost = false
	i.interfaceKey = key
	return switched, i.interfaceGeneration
}

func (i *Instance) Start() error {
	return i.startBox(func() error { return i.handle.Start() })
}

func (i *Instance) startBox(start func() error) error {
	i.stateAccess.Lock()
	if i.closed {
		i.stateAccess.Unlock()
		return E.New("instance closed")
	}
	if i.startRequested {
		i.stateAccess.Unlock()
		return E.New("instance already started")
	}
	i.startRequested = true
	i.stateAccess.Unlock()
	if err := start(); err != nil {
		var dnsErr *localDNSError
		if errors.As(err, &dnsErr) {
			i.stateAccess.Lock()
			i.localDNSFailure = &LocalDNSFailure{Servers: dnsErr.servers}
			i.stateAccess.Unlock()
		}
		_ = i.Close()
		return E.Cause(err, "start service")
	}
	i.stateAccess.Lock()
	defer i.stateAccess.Unlock()
	if i.closed {
		return E.New("instance closed during startup")
	}
	// Publish only after the initial network snapshot is ready. Otherwise a
	// reset can race startup and mistake a same-network wake for a switch.
	i.resetNetworkKey = defaultNetworkKey(i.handle.Network())
	i.started = true
	runningInstances.Add(1)
	activeInstance.Store(i)
	return nil
}

// LocalDNSFailure describes a start that failed because the local DNS server got no answer.
type LocalDNSFailure struct {
	// Servers lists the default network's DNS servers that were asked, empty when Android's resolver was.
	Servers string
}

// LocalDNSFailure is non-nil once Start has failed on the local DNS server.
func (i *Instance) LocalDNSFailure() *LocalDNSFailure {
	i.stateAccess.Lock()
	defer i.stateAccess.Unlock()
	return i.localDNSFailure
}

func (i *Instance) Close() error {
	i.stateAccess.Lock()
	if i.closed {
		i.stateAccess.Unlock()
		return nil
	}
	i.closed = true
	if i.started {
		i.started = false
		runningInstances.Add(-1)
	}
	activeInstance.CompareAndSwap(i, nil)
	i.stateAccess.Unlock()
	if i.interfaceCallback != nil {
		i.interfaceMonitor.UnregisterCallback(i.interfaceCallback)
	}
	err := closeBoxWithTimeout(i.cancel, i.handle.Box, boxCloseTimeout, true)
	if i.traffic != nil {
		i.traffic.Clear()
	}
	i.urlTestHistory.Close()
	i.xray.Close()
	releaseProtector(i.protectorOwner)
	debug.FreeOSMemory()
	return err
}

func (i *Instance) running() bool {
	i.stateAccess.Lock()
	defer i.stateAccess.Unlock()
	return i.started && !i.closed
}

func (i *Instance) Pause() {
	if i.running() && i.pauseManager != nil {
		i.pauseManager.DevicePause()
	}
}

func (i *Instance) Wake() {
	if !i.running() {
		return
	}
	i.wokeAt.Store(time.Now().UnixNano())
	if i.pauseManager != nil {
		i.pauseManager.DeviceWake()
	}
}

func (i *Instance) NeedWIFIState() bool {
	if !i.running() {
		return false
	}
	return i.handle.Network().NeedWIFIState()
}

func (i *Instance) UpdateWIFIState() {
	if i.running() {
		i.handle.Network().UpdateWIFIState(i.handle.ctx)
	}
}

// The app resets right after a wake and after a default-network report; a reset this soon after one is that one.
const automaticResetWindow = 10 * time.Second

// An automatic reset on the default network the last reset found still closes every connection, but leaves WireGuard
// its flow and Xray its transports: rebinding and recycling them would make a WireGuard peer behind a slow detour
// start its handshake over after every wake. Any other reset, the user's included, is a full one.
func (i *Instance) ResetNetwork() {
	i.resetNetwork(resetAutomatic)
}

// ResetNetworkManually always runs full recovery, including immediately after a wake.
func (i *Instance) ResetNetworkManually() {
	i.resetNetwork(resetManual)
}

// ResetNetworkIfAddressesChanged handles Android link-address updates on the same network.
func (i *Instance) ResetNetworkIfAddressesChanged() {
	i.resetNetwork(resetAddresses)
}

type resetReason int

const (
	resetAutomatic resetReason = iota
	resetManual
	resetAddresses
)

type resetAction int

const (
	skipReset resetAction = iota
	resetFlows
	resetFull
)

func (i *Instance) recordNetworkReset(reason resetReason, key string, trigger, now int64) resetAction {
	i.resetAccess.Lock()
	defer i.resetAccess.Unlock()
	if reason == resetAddresses && (key == "" || key == i.resetNetworkKey) {
		return skipReset
	}
	previous := i.resetNetworkKey
	i.resetNetworkKey = key
	automatic := trigger > i.resetAt && time.Duration(now-trigger) < automaticResetWindow
	i.resetAt = now
	if reason == resetAutomatic && automatic && key != "" && key == previous {
		return resetFlows
	}
	return resetFull
}

func (i *Instance) resetNetwork(reason resetReason) {
	if !i.running() {
		return
	}
	generation := i.currentInterfaceGeneration()
	network := i.handle.Network()
	key := defaultNetworkKey(network)
	trigger := max(i.wokeAt.Load(), i.wrapper.reportedAt.Load())
	switch i.recordNetworkReset(reason, key, trigger, time.Now().UnixNano()) {
	case skipReset:
		return
	case resetFlows:
		i.resetConnections()
		return
	}
	network.ResetNetwork(i.handle.ctx)
	// A full network reset invalidates DNS answers as well as transport connections.
	// Keep the lightweight same-network wake path unchanged.
	if dnsRouter := service.FromContext[adapter.DNSRouter](i.handle.ctx); dnsRouter != nil {
		dnsRouter.ClearCache()
	}
	if reason == resetManual {
		i.xray.Recycle(xrayRecycleCooldown)
	} else {
		i.xray.RecycleIf(xrayRecycleCooldown, func() bool { return i.automaticXrayRecycleAllowedForGeneration(generation) })
	}
}

// NetworkManager.ResetNetwork without the WireGuard rebind.
func (i *Instance) resetConnections() {
	ctx := i.handle.ctx
	if i.connections != nil {
		i.connections.CloseAll()
	}
	var listeners []adapter.InterfaceUpdateListener
	for _, endpoint := range i.handle.Endpoint().Endpoints() {
		if listener, isListener := endpoint.(adapter.InterfaceUpdateListener); isListener && endpoint.Type() != C.TypeWireGuard {
			listeners = append(listeners, listener)
		}
	}
	for _, inbound := range i.handle.Inbound().Inbounds() {
		if listener, isListener := inbound.(adapter.InterfaceUpdateListener); isListener {
			listeners = append(listeners, listener)
		}
	}
	for _, outbound := range i.handle.Outbound().Outbounds() {
		if listener, isListener := outbound.(adapter.InterfaceUpdateListener); isListener {
			listeners = append(listeners, listener)
		}
	}
	for _, listener := range listeners {
		listener.InterfaceUpdated(ctx)
	}
	i.handle.Router().ResetNetwork()
}

// The default interface's name, index and addresses as the app last reported them; empty when there is none.
func defaultNetworkKey(network adapter.NetworkManager) string {
	if network.InterfaceMonitor() == nil {
		return ""
	}
	current := network.DefaultNetworkInterface()
	if current == nil {
		return ""
	}
	return interfaceNetworkKey(&current.Interface)
}

func interfaceNetworkKey(defaultInterface *control.Interface) string {
	if defaultInterface == nil {
		return ""
	}
	addresses := make([]string, 0, len(defaultInterface.Addresses))
	for _, address := range defaultInterface.Addresses {
		if addr := address.Addr(); addr.Is6() && addr.As16()[0]&0xe0 == 0x20 {
			// Privacy addresses within the same global IPv6 subnet do not imply a new network.
			address = netip.PrefixFrom(addr, min(address.Bits(), 64)).Masked()
		}
		addresses = append(addresses, address.String())
	}
	slices.Sort(addresses)
	addresses = slices.Compact(addresses)
	return F.ToString(defaultInterface.Name, "/", defaultInterface.Index, "/", strings.Join(addresses, ","))
}

// boxmain.Box.CloseWithTimeout's semantics: cancel and Close on a goroutine, warn once the timer fires,
// and only a blocking caller learns the close error.
func closeBoxWithTimeout(cancel context.CancelFunc, closer io.Closer, timeout time.Duration, block bool) error {
	start := time.Now()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	done := make(chan struct{})
	var closeErr error
	go func() {
		cancel()
		closeErr = closer.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-timer.C:
		stdlog.Println("[Warning] sing-box close takes longer than expected")
		if !block {
			return nil
		}
		<-done
	}
	stdlog.Printf("[Info] sing-box closed in %d ms", time.Since(start).Milliseconds())
	return closeErr
}
