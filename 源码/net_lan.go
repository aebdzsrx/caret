// Neighbor LAN multicast discovery and subnet broadcast helper.
package main

import (
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	lanDiscoveryPort = 19527
	lanMulticastAddr = "239.255.77.88:19527"
)

// LocalEndpoints 汇总当前主机可用于直连的物理局域网 IPv4、真实公网 IPv6 与子网广播地址。
type LocalEndpoints struct {
	LANIPv4    []string // 按优先级排序的真实局域网 IPv4（排除 singbox/clash/wsl/docker 等虚拟网卡）
	GlobalIPv6 []string // 2000::/3 真实公网单播 IPv6（排除 fe80:: 链路本地与 fc00::/7 ULA 虚拟地址）
	Broadcasts []string // 各物理子网定向广播地址（如 192.168.1.255），绕开虚拟网卡默认路由抢占
}

func classifyInterfaceName(name string) (proxyVirtual bool, overlayVPN bool) {
	lower := strings.ToLower(strings.TrimSpace(name))
	for _, tok := range []string{"tailscale", "zerotier", "wireguard"} {
		if strings.Contains(lower, tok) {
			return false, true
		}
	}
	proxyTokens := []string{
		"singbox", "sing-box", "clash", "mihomo", "utun", "wintun",
		"docker", "veth", "br-", "virbr", "vmnet", "vmware", "vbox",
		"virtualbox", "wsl", "hyper-v", "vethernet", "loopback",
	}
	for _, tok := range proxyTokens {
		if strings.Contains(lower, tok) {
			return true, false
		}
	}
	if hasBoundedAdapterToken(lower, "tun") || hasBoundedAdapterToken(lower, "tap") {
		return true, false
	}
	return false, false
}

func hasBoundedAdapterToken(lower, word string) bool {
	idx := strings.Index(lower, word)
	for idx >= 0 {
		beforeOK := idx == 0 || !isASCIIAlpha(lower[idx-1])
		afterPos := idx + len(word)
		afterOK := afterPos == len(lower) || !isASCIIAlpha(lower[afterPos])
		if beforeOK && afterOK {
			return true
		}
		next := strings.Index(lower[afterPos:], word)
		if next < 0 {
			break
		}
		idx = afterPos + next
	}
	return false
}

func isASCIIAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func isVirtualInterfaceName(name string) bool {
	proxyVirtual, overlayVPN := classifyInterfaceName(name)
	return proxyVirtual || overlayVPN
}

func isCGNATOverlayIPv4(ip4 net.IP) bool {
	// 100.64.0.0/10 常用于 Tailscale 等异地组网直连网段
	return ip4 != nil && ip4[0] == 100 && (ip4[1]&0xc0) == 64
}

func isFakeProxyIPv4(ip4 net.IP) bool {
	if ip4 == nil {
		return true
	}
	// 198.18.0.0/15 常用于 Clash/Sing-box FakeIP/TUN；169.254.0.0/16 为 APIPA 无效链路地址
	if ip4[0] == 198 && (ip4[1] == 18 || ip4[1] == 19) {
		return true
	}
	if ip4[0] == 169 && ip4[1] == 254 {
		return true
	}
	if ip4[0] == 127 {
		return true
	}
	return false
}

func isGlobalUnicastIPv6(ip net.IP) bool {
	if len(ip) != net.IPv6len || ip.To4() != nil {
		return false
	}
	// 严格限定 2000::/3 全球单播公网 IPv6，排除 fdfe:: 等 ULA 内网/TUN 地址与 fe80:: 链路地址
	return (ip[0] & 0xe0) == 0x20
}

const localEndpointsCacheTTL = 2 * time.Second

var (
	localEndpointsMu   sync.Mutex
	localEndpointsSnap LocalEndpoints
	localEndpointsAt   time.Time
)

func cloneLocalEndpoints(src LocalEndpoints) LocalEndpoints {
	return LocalEndpoints{
		LANIPv4:    append([]string(nil), src.LANIPv4...),
		GlobalIPv6: append([]string(nil), src.GlobalIPv6...),
		Broadcasts: append([]string(nil), src.Broadcasts...),
	}
}

func CollectLocalEndpoints() LocalEndpoints {
	localEndpointsMu.Lock()
	if !localEndpointsAt.IsZero() && time.Since(localEndpointsAt) < localEndpointsCacheTTL {
		cached := cloneLocalEndpoints(localEndpointsSnap)
		localEndpointsMu.Unlock()
		return cached
	}
	localEndpointsMu.Unlock()

	out, ok := collectLocalEndpointsUncached()
	if !ok {
		return out
	}

	localEndpointsMu.Lock()
	localEndpointsSnap = cloneLocalEndpoints(out)
	localEndpointsAt = time.Now()
	localEndpointsMu.Unlock()
	return out
}

func collectLocalEndpointsUncached() (LocalEndpoints, bool) {
	var out LocalEndpoints
	seenV4 := map[string]bool{}
	seenV6 := map[string]bool{}
	seenBcast := map[string]bool{"255.255.255.255": true}
	out.Broadcasts = append(out.Broadcasts, "255.255.255.255")

	var overlayV4 []string
	var fallbackV4 []string

	ifaces, err := net.Interfaces()
	if err != nil {
		return out, false
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		proxyVirtual, overlayVPN := classifyInterfaceName(iface.Name)
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet == nil {
				continue
			}
			if ip4 := ipNet.IP.To4(); ip4 != nil {
				if isFakeProxyIPv4(ip4) {
					continue
				}
				s := ip4.String()
				if seenV4[s] {
					continue
				}
				seenV4[s] = true
				if overlayVPN || isCGNATOverlayIPv4(ip4) {
					overlayV4 = append(overlayV4, s)
				} else if proxyVirtual {
					fallbackV4 = append(fallbackV4, s)
				} else {
					out.LANIPv4 = append(out.LANIPv4, s)
					if len(ipNet.Mask) == 4 {
						bcast := make(net.IP, 4)
						for i := 0; i < 4; i++ {
							bcast[i] = ip4[i] | ^ipNet.Mask[i]
						}
						bs := bcast.String()
						if !seenBcast[bs] {
							seenBcast[bs] = true
							out.Broadcasts = append(out.Broadcasts, bs)
						}
					}
				}
			} else if !proxyVirtual && isGlobalUnicastIPv6(ipNet.IP) {
				s := ipNet.IP.String()
				if !seenV6[s] {
					seenV6[s] = true
					out.GlobalIPv6 = append(out.GlobalIPv6, s)
				}
			}
		}
	}
	// 优先级：真实物理局域网 IPv4 -> 异地组网网卡（Tailscale/ZeroTier/WG）-> 其它非 FakeIP 网卡兜底
	out.LANIPv4 = append(out.LANIPv4, overlayV4...)
	out.LANIPv4 = append(out.LANIPv4, fallbackV4...)
	return out, true
}

func eligibleMulticastInterfaces() []net.Interface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var list []net.Interface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagMulticast == 0 {
			continue
		}
		proxyVirtual, _ := classifyInterfaceName(iface.Name)
		if proxyVirtual {
			continue
		}
		list = append(list, iface)
	}
	return list
}

// lanWirePacket 局域网 UDP 多播/广播发现帧。内容全部由临时密钥 AES-GCM 加密。
type lanWirePacket struct {
	RV     string `json:"rv"`     // RendezvousID 前缀快速过滤无关包
	Kind   string `json:"kind"`   // "query" 或 "beacon"
	Cipher []byte `json:"cipher"` // SealBeacon 密文
}

// StartLANResponder 在 B 端后台监听局域网 UDP 广播/多播探测，并在收到匹配的 A 端查询时立即加密回复本机直连地址，同时触发反向直连回调。
func StartLANResponder(ctx context.Context, key InviteKey, getBeacon func() PeerBeacon, onPeerQuery func(PeerBeacon)) {
	rv := key.RendezvousID()
	if pc, err := net.ListenPacket("udp4", "0.0.0.0:"+strconv.Itoa(lanDiscoveryPort)); err == nil {
		go func() {
			<-ctx.Done()
			_ = pc.Close()
		}()
		go serveLANLoop(ctx, pc, rv, key, getBeacon, onPeerQuery)
	}

	// 遍历真实物理网卡逐一加入多播组，防止代理 TUN 抢占默认路由或同机多实例固定端口占用导致局域网发现失效
	if maddr, err := net.ResolveUDPAddr("udp4", lanMulticastAddr); err == nil {
		joined := 0
		for _, iface := range eligibleMulticastInterfaces() {
			ifi := iface
			if mc, mErr := net.ListenMulticastUDP("udp4", &ifi, maddr); mErr == nil {
				joined++
				go func(c *net.UDPConn) {
					<-ctx.Done()
					_ = c.Close()
				}(mc)
				go serveLANLoop(ctx, mc, rv, key, getBeacon, onPeerQuery)
			}
		}
		if joined == 0 {
			if mc, mErr := net.ListenMulticastUDP("udp4", nil, maddr); mErr == nil {
				go func() {
					<-ctx.Done()
					_ = mc.Close()
				}()
				go serveLANLoop(ctx, mc, rv, key, getBeacon, onPeerQuery)
			}
		}
	}
}

func serveLANLoop(ctx context.Context, pc net.PacketConn, rv string, key InviteKey, getBeacon func() PeerBeacon, onPeerQuery func(PeerBeacon)) {
	buf := make([]byte, 8192)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		var pkt lanWirePacket
		if json.Unmarshal(buf[:n], &pkt) != nil || pkt.RV != rv || pkt.Kind != "query" {
			continue
		}
		plain, err := key.OpenBeacon("lan-query", pkt.Cipher)
		if err != nil {
			continue
		}
		var peer PeerBeacon
		if json.Unmarshal(plain, &peer) == nil && onPeerQuery != nil {
			go onPeerQuery(peer)
		}

		// 立即单播回复 B 端最新直连地址
		myBeacon := getBeacon()
		rawBeacon, _ := json.Marshal(myBeacon)
		sealed, err := key.SealBeacon("lan-beacon", rawBeacon)
		if err != nil {
			continue
		}
		replyWire, _ := json.Marshal(lanWirePacket{RV: rv, Kind: "beacon", Cipher: sealed})
		_, _ = pc.WriteTo(replyWire, addr)
	}
}

// DiscoverLAN 向所有物理子网定向广播与多播地址并发发送加密探测，毫秒级定位同一局域网对端。
func DiscoverLAN(ctx context.Context, key InviteKey, myBeacon PeerBeacon) (PeerBeacon, bool) {
	rv := key.RendezvousID()
	eps := CollectLocalEndpoints()

	var sockets []net.PacketConn
	if pc, err := net.ListenPacket("udp4", "0.0.0.0:0"); err == nil {
		sockets = append(sockets, pc)
	}
	for i := 0; i < len(eps.LANIPv4) && i < 4; i++ {
		if bound, bErr := net.ListenPacket("udp4", net.JoinHostPort(eps.LANIPv4[i], "0")); bErr == nil {
			sockets = append(sockets, bound)
		}
	}
	if len(sockets) == 0 {
		return PeerBeacon{}, false
	}
	closeAll := func() {
		for _, s := range sockets {
			_ = s.Close()
		}
	}
	defer closeAll()
	stopClose := context.AfterFunc(ctx, closeAll)
	defer stopClose()

	rawQuery, _ := json.Marshal(myBeacon)
	sealed, err := key.SealBeacon("lan-query", rawQuery)
	if err != nil {
		return PeerBeacon{}, false
	}
	wire, _ := json.Marshal(lanWirePacket{RV: rv, Kind: "query", Cipher: sealed})

	targetStrs := []string{lanMulticastAddr, "127.0.0.1:" + strconv.Itoa(lanDiscoveryPort)}
	for _, bcast := range eps.Broadcasts {
		targetStrs = append(targetStrs, net.JoinHostPort(bcast, strconv.Itoa(lanDiscoveryPort)))
	}
	var targetAddrs []*net.UDPAddr
	for _, t := range targetStrs {
		if uaddr, uErr := net.ResolveUDPAddr("udp4", t); uErr == nil {
			targetAddrs = append(targetAddrs, uaddr)
		}
	}

	sendBurst := func() {
		for _, s := range sockets {
			for _, uaddr := range targetAddrs {
				_, _ = s.WriteTo(wire, uaddr)
			}
		}
	}
	sendBurst()

	foundCh := make(chan PeerBeacon, 1)
	for _, s := range sockets {
		sock := s
		go func() {
			buf := make([]byte, 8192)
			for {
				n, _, rErr := sock.ReadFrom(buf)
				if rErr != nil {
					return
				}
				var pkt lanWirePacket
				if json.Unmarshal(buf[:n], &pkt) != nil || pkt.RV != rv || pkt.Kind != "beacon" {
					continue
				}
				plain, oErr := key.OpenBeacon("lan-beacon", pkt.Cipher)
				if oErr != nil {
					continue
				}
				var b PeerBeacon
				if json.Unmarshal(plain, &b) == nil {
					select {
					case foundCh <- b:
					default:
					}
					return
				}
			}
		}()
	}

	ticker := time.NewTicker(220 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case b := <-foundCh:
			return b, true
		case <-ticker.C:
			sendBurst()
		case <-ctx.Done():
			return PeerBeacon{}, false
		}
	}
}

// RaceDirectTCP 并发拨号所有候选 TCP 地址（显式绕过系统代理），最先连通的一条立即胜出，其余自动关闭。
func RaceDirectTCP(ctx context.Context, addrs []string, timeout time.Duration) (net.Conn, string, error) {
	if len(addrs) == 0 {
		return nil, "", context.DeadlineExceeded
	}
	raceCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	type win struct {
		conn net.Conn
		addr string
	}
	winCh := make(chan win, 1)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		go func() {
			wg.Wait()
			select {
			case winner := <-winCh:
				_ = winner.conn.Close()
			default:
			}
		}()
	}()

	for _, addr := range addrs {
		target := addr
		wg.Add(1)
		go func() {
			defer wg.Done()
			d := net.Dialer{Timeout: timeout}
			c, err := d.DialContext(raceCtx, "tcp", target)
			if err != nil {
				return
			}
			select {
			case winCh <- win{conn: c, addr: target}:
			default:
				_ = c.Close()
			}
		}()
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case w := <-winCh:
		return w.conn, w.addr, nil
	case <-done:
		select {
		case w := <-winCh:
			return w.conn, w.addr, nil
		default:
		}
		return nil, "", context.DeadlineExceeded
	case <-raceCtx.Done():
		select {
		case w := <-winCh:
			return w.conn, w.addr, nil
		default:
		}
		return nil, "", raceCtx.Err()
	}
}
