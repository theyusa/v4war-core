package warpprobe

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	singjson "github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

var optionsContext = sync.OnceValue(func() context.Context {
	return include.Context(context.Background())
})

const (
	wgConstruction  = "Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"
	wgIdentifier    = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	wgLabelMAC1     = "mac1----"
	wgTypeInit      = 1
	wgTypeResponse  = 2
	wgInitSize      = 148
	wgResponseSize  = 92
	tai64nBaseEpoch = 0x400000000000000a
)

// Prober handshakes with WARP WireGuard endpoints; it is safe for concurrent use.
type Prober struct {
	privateKey [32]byte
	publicKey  [32]byte
	peerPubKey [32]byte
	reserved   [3]byte
}

type Result struct {
	Sent     int
	Answered int
	// Of the answered handshakes.
	Median time.Duration
	// The first error other than a timeout, else the last timeout.
	Err error
}

// New decodes a wireguard endpoint object; ctx carries the services the probes will read (see WithServices).
func New(ctx context.Context, configJSON string) (*Prober, error) {
	endpoint, err := singjson.UnmarshalExtendedContext[option.Endpoint](optionsContext(), []byte(configJSON))
	if err != nil {
		return nil, fmt.Errorf("decode warp endpoint: %w", err)
	}
	wgOpts, ok := endpoint.Options.(*option.WireGuardEndpointOptions)
	if !ok {
		return nil, fmt.Errorf("expected a wireguard endpoint, got %q", endpoint.Type)
	}
	prober, err := newWireGuardProber(wgOpts)
	if err != nil {
		return nil, fmt.Errorf("warp endpoint: %w", err)
	}
	if err = prober.dryRun(ctx); err != nil {
		return nil, fmt.Errorf("warp endpoint: %w", err)
	}
	return prober, nil
}

func newWireGuardProber(opts *option.WireGuardEndpointOptions) (*Prober, error) {
	if opts == nil {
		return nil, errors.New("missing wireguard options")
	}
	privBytes, err := base64.StdEncoding.DecodeString(opts.PrivateKey)
	if err != nil || len(privBytes) != 32 {
		return nil, errors.New("invalid wireguard private_key")
	}
	if len(opts.Peers) == 0 {
		return nil, errors.New("wireguard endpoint has no peers")
	}
	peer := opts.Peers[0]
	peerPubBytes, err := base64.StdEncoding.DecodeString(peer.PublicKey)
	if err != nil || len(peerPubBytes) != 32 {
		return nil, errors.New("invalid wireguard peer public_key")
	}
	p := &Prober{}
	copy(p.privateKey[:], privBytes)
	pubBytes, err := curve25519.X25519(p.privateKey[:], curve25519.Basepoint)
	if err != nil {
		return nil, fmt.Errorf("derive wireguard public key: %w", err)
	}
	copy(p.publicKey[:], pubBytes)
	copy(p.peerPubKey[:], peerPubBytes)
	if len(peer.Reserved) >= 3 {
		p.reserved[0] = peer.Reserved[0]
		p.reserved[1] = peer.Reserved[1]
		p.reserved[2] = peer.Reserved[2]
	}
	return p, nil
}

var errDryRun = errors.New("dry run")

// Every probe socket is created through the listener control, so failing it checks the options without sending anything.
func (p *Prober) dryRun(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	_, err := p.Handshake(ctx, netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), 9), func(string, string, syscall.RawConn) error {
		return errDryRun
	})
	if err == nil || ctx.Err() != nil || errors.Is(err, errDryRun) {
		return nil
	}
	return err
}

// DefaultPort is the port a target without one is probed on.
func (p *Prober) DefaultPort() uint16 {
	return 2408
}

// Handshake runs one WireGuard Noise_IKpsk2 handshake from a fresh UDP socket created through listenerControl.
func (p *Prober) Handshake(ctx context.Context, target netip.AddrPort, listenerControl control.Func) (time.Duration, error) {
	network := "udp4"
	bindAddr := "0.0.0.0:0"
	if target.Addr().Is6() {
		network = "udp6"
		bindAddr = "[::]:0"
	}
	lc := net.ListenConfig{Control: listenerControl}
	conn, err := lc.ListenPacket(ctx, network, bindAddr)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	packet, senderIdx, err := p.buildHandshakeInitiation()
	if err != nil {
		return 0, err
	}
	udpTarget := net.UDPAddrFromAddrPort(target)
	start := time.Now()
	if _, err = conn.WriteTo(packet, udpTarget); err != nil {
		return 0, err
	}
	buf := make([]byte, 256)
	for {
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, err
		}
		if n == wgResponseSize && buf[0] == wgTypeResponse {
			receiverIdx := binary.LittleEndian.Uint32(buf[8:12])
			if receiverIdx == senderIdx {
				return time.Since(start), nil
			}
		}
	}
}

func (p *Prober) buildHandshakeInitiation() ([]byte, uint32, error) {
	var ephPriv [32]byte
	if _, err := rand.Read(ephPriv[:]); err != nil {
		return nil, 0, err
	}
	ephPubSlice, err := curve25519.X25519(ephPriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, 0, err
	}
	var ephPub [32]byte
	copy(ephPub[:], ephPubSlice)

	var idxBytes [4]byte
	if _, err := rand.Read(idxBytes[:]); err != nil {
		return nil, 0, err
	}
	senderIdx := binary.LittleEndian.Uint32(idxBytes[:])
	if senderIdx == 0 {
		senderIdx = 1
	}

	chainKey := blake2s.Sum256([]byte(wgConstruction))
	hash := mixHash(chainKey, []byte(wgIdentifier))
	hash = mixHash(hash, p.peerPubKey[:])

	// Ephemeral
	chainKey = kdf1(chainKey, ephPub[:])
	hash = mixHash(hash, ephPub[:])

	// es = DH(ephemeral_private, peer_public)
	es, err := curve25519.X25519(ephPriv[:], p.peerPubKey[:])
	if err != nil {
		return nil, 0, err
	}
	var key [32]byte
	chainKey, key = kdf2(chainKey, es)

	// Encrypted static
	aead, err := chacha20poly1305.New(key[:])
	if err != nil {
		return nil, 0, err
	}
	var zeroNonce [12]byte
	encStatic := aead.Seal(nil, zeroNonce[:], p.publicKey[:], hash[:])
	hash = mixHash(hash, encStatic)

	// ss = DH(static_private, peer_public)
	ss, err := curve25519.X25519(p.privateKey[:], p.peerPubKey[:])
	if err != nil {
		return nil, 0, err
	}
	chainKey, key = kdf2(chainKey, ss)

	// Encrypted TAI64N timestamp
	aead, err = chacha20poly1305.New(key[:])
	if err != nil {
		return nil, 0, err
	}
	now := time.Now()
	var tai64n [12]byte
	binary.BigEndian.PutUint64(tai64n[0:8], uint64(now.Unix())+tai64nBaseEpoch)
	binary.BigEndian.PutUint32(tai64n[8:12], uint32(now.Nanosecond()))
	encTimestamp := aead.Seal(nil, zeroNonce[:], tai64n[:], hash[:])

	msg := make([]byte, wgInitSize)
	msg[0] = wgTypeInit
	msg[1] = p.reserved[0]
	msg[2] = p.reserved[1]
	msg[3] = p.reserved[2]
	binary.LittleEndian.PutUint32(msg[4:8], senderIdx)
	copy(msg[8:40], ephPub[:])
	copy(msg[40:88], encStatic)
	copy(msg[88:116], encTimestamp)

	// mac1 = BLAKE2s-128(BLAKE2s-256(LABEL_MAC1 || peer_public), msg[0:116])
	mac1Key := mixHashKey([]byte(wgLabelMAC1), p.peerPubKey[:])
	mac1Hash, err := blake2s.New128(mac1Key[:])
	if err != nil {
		return nil, 0, err
	}
	mac1Hash.Write(msg[:116])
	copy(msg[116:132], mac1Hash.Sum(nil))
	// mac2 stays zero (no cookie)
	return msg, senderIdx, nil
}

func mixHash(h [32]byte, data []byte) [32]byte {
	hasher, _ := blake2s.New256(nil)
	hasher.Write(h[:])
	hasher.Write(data)
	var out [32]byte
	copy(out[:], hasher.Sum(nil))
	return out
}

func mixHashKey(prefix, key []byte) [32]byte {
	hasher, _ := blake2s.New256(nil)
	hasher.Write(prefix)
	hasher.Write(key)
	var out [32]byte
	copy(out[:], hasher.Sum(nil))
	return out
}

func hmacBlake2s(key, data []byte) [32]byte {
	var k [64]byte
	copy(k[:], key)
	var ipad, opad [64]byte
	for i := range 64 {
		ipad[i] = k[i] ^ 0x36
		opad[i] = k[i] ^ 0x5c
	}
	inner, _ := blake2s.New256(nil)
	inner.Write(ipad[:])
	inner.Write(data)
	innerSum := inner.Sum(nil)

	outer, _ := blake2s.New256(nil)
	outer.Write(opad[:])
	outer.Write(innerSum)
	var out [32]byte
	copy(out[:], outer.Sum(nil))
	return out
}

func kdf1(key [32]byte, input []byte) [32]byte {
	prk := hmacBlake2s(key[:], input)
	return hmacBlake2s(prk[:], []byte{1})
}

func kdf2(key [32]byte, input []byte) ([32]byte, [32]byte) {
	prk := hmacBlake2s(key[:], input)
	t1 := hmacBlake2s(prk[:], []byte{1})
	var buf [33]byte
	copy(buf[:32], t1[:])
	buf[32] = 2
	t2 := hmacBlake2s(prk[:], buf[:])
	return t1, t2
}

// Probe runs attempts handshakes in sequence, each waiting up to timeout.
func (p *Prober) Probe(ctx context.Context, target netip.AddrPort, listenerControl control.Func, attempts int, timeout time.Duration) Result {
	var (
		result Result
		rtts   []time.Duration
	)
	for range attempts {
		if ctx.Err() != nil {
			break
		}
		attemptCtx, cancel := context.WithTimeout(ctx, timeout)
		rtt, err := p.Handshake(attemptCtx, target, listenerControl)
		cancel()
		if err == nil {
			result.Sent++
			rtts = append(rtts, rtt)
			continue
		}
		// An attempt cut short by ctx itself measured nothing.
		if ctx.Err() != nil {
			break
		}
		result.Sent++
		if result.Err == nil || isTimeout(result.Err) {
			result.Err = err
		}
	}
	result.Answered = len(rtts)
	result.Median = median(rtts)
	return result
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func median(values []time.Duration) time.Duration {
	if len(values) == 0 {
		return 0
	}
	slices.Sort(values)
	middle := len(values) / 2
	if len(values)%2 == 1 {
		return values[middle]
	}
	return (values[middle-1] + values[middle]) / 2
}

// WithServices gives ctx a running box's services that a profile's TLS reads: the ECH fetch's DNS, NTP time and the
// certificate store.
func WithServices(ctx, box context.Context) context.Context {
	ctx = service.ContextWithRegistry(ctx, service.NewRegistry())
	copyService[adapter.DNSRouter](ctx, box)
	copyService[adapter.DNSTransportManager](ctx, box)
	copyService[adapter.NetworkManager](ctx, box)
	copyService[ntp.TimeService](ctx, box)
	copyService[adapter.CertificateStore](ctx, box)
	return ctx
}

func copyService[T any](ctx, from context.Context) {
	if value := service.FromContext[T](from); any(value) != nil {
		service.MustRegister(ctx, value)
	}
}
