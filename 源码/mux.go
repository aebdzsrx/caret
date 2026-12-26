package main

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var muxWindowSeed = [2]byte{0x20, 0x33}

const (
	maxFramePlain       = 4 << 20 // 单帧最大明文 4 MiB
	frameHeaderSz       = 4       // uint32 大端密文长度
	maxConcurrentRPC    = 32
	maxConcurrentChunks = 16
	maxQueuedRPC        = 64 // 读循环快速摘帧后的有界等待队列，满则立即回忙
	maxQueuedChunks     = 32
	maxQueuedPullData   = 64 // 单句柄二进制下载块缓冲队列
	streamPumpQueue     = 16 // 单条流式输出的异步泵容量，防止慢消费者拖死整个多路复用

	ctrlQueueCap       = 128
	bulkQueueCap       = 64
	ctrlPayloadMax     = 16 * 1024 // <= 16 KiB 的控制 RPC 帧走高优队列
	ctrlStreamMax      = 4 * 1024  // 小交互实时回显走高优队列，大体积输出流走批量队列
	ctrlBurstMaxBytes  = 256 * 1024
	ctrlBurstMaxFrames = 8
)

// 参数在连接启动前确定，后台协程不读取可变的全局计时器配置。
type muxTiming struct {
	ping, idle, write, tick time.Duration
}

// TransportKind 标识当前会话承载的底层传输介质类型。
type TransportKind uint8

const (
	TransportDirect  TransportKind = iota // 局域网或公网 TCP 直连
	TransportTunnel                       // Cloudflare WSS 高速隧道
	TransportRelay                        // 自有/通用 WSS 字节流中继
	TransportMQTTBus                      // 多节点 MQTT-TLS 保底 ARQ 总线
)

// notSentError 标记该请求在向底层连接写出任何字节之前就已取消、超时或因连接已关被丢弃。
// 上层非幂等操作据此可 100% 确定对端绝未收到该帧，从而安全区分“未发出可重连”与“结果未决禁重放”。
type notSentError struct {
	err error
}

func (e *notSentError) Error() string {
	if e == nil || e.err == nil {
		return "请求尚未发送"
	}
	return e.err.Error()
}

func (e *notSentError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

// IsNotSentError 判断错误是否发生在帧真正开始写入底层网络之前。
func IsNotSentError(err error) bool {
	var target *notSentError
	return errors.As(err, &target)
}

type outboundReq struct {
	ctx       context.Context
	frameType byte
	reqID     uint64
	payload   []byte
	done      chan error
	claimed   atomic.Bool
}

// writeDeadliner 由底层真实网络连接（TCP/TLS/WebSocket）及 ARQ 虚拟流实现。
type writeDeadliner interface {
	SetWriteDeadline(time.Time) error
}

// SecureFrameConn 在流连接上提供带严格递增计数器 Nonce 的 AES-256-GCM 加密帧读写，
// 内置两级赤字轮转（DRR）单发送协程、连接级非重叠缓冲复用、底层写期限与半帧立即熔断。
type SecureFrameConn struct {
	timing         muxTiming
	raw            io.ReadWriteCloser
	recvMu         sync.Mutex
	sendAEAD       cipher.AEAD
	recvAEAD       cipher.AEAD
	sendSeq        uint64
	recvSeq        uint64
	plainBuf       []byte
	writeBuf       []byte
	ctrlQueue      chan *outboundReq
	bulkQueue      chan *outboundReq
	pongCh         chan struct{}
	pendingPongID  atomic.Uint64
	hasPendingPong atomic.Bool
	closedCh       chan struct{}
	initOnce       sync.Once
	closeOnce      sync.Once
	lastRxNano     atomic.Int64
	writeStartNano atomic.Int64
	activeWr       atomic.Int32
	closed         atomic.Bool
}

func (c *SecureFrameConn) ensureInit() {
	c.initOnce.Do(func() {
		if c.timing == (muxTiming{}) {
			c.timing = muxTiming{ping: 12 * time.Second, idle: 42 * time.Second, write: 45 * time.Second, tick: 5 * time.Second}
		}
		if c.plainBuf == nil {
			c.plainBuf = make([]byte, 0, 32*1024)
		}
		if c.writeBuf == nil {
			c.writeBuf = make([]byte, 0, 32*1024)
		}
		if c.ctrlQueue == nil {
			c.ctrlQueue = make(chan *outboundReq, ctrlQueueCap)
		}
		if c.bulkQueue == nil {
			c.bulkQueue = make(chan *outboundReq, bulkQueueCap)
		}
		if c.pongCh == nil {
			c.pongCh = make(chan struct{}, 1)
		}
		if c.closedCh == nil {
			c.closedCh = make(chan struct{})
		}
		if c.lastRxNano.Load() == 0 {
			c.lastRxNano.Store(time.Now().UnixNano())
		}
		go c.sendLoop()
	})
}

func NewSecureFrameConn(raw io.ReadWriteCloser, sendAEAD, recvAEAD cipher.AEAD) *SecureFrameConn {
	c := &SecureFrameConn{
		raw:      raw,
		sendAEAD: sendAEAD,
		recvAEAD: recvAEAD,
	}
	c.ensureInit()
	return c
}

func (c *SecureFrameConn) touchRx() {
	c.lastRxNano.Store(time.Now().UnixNano())
}

func (c *SecureFrameConn) LastActivity() time.Time {
	ns := c.lastRxNano.Load()
	if ns == 0 {
		return time.Now()
	}
	return time.Unix(0, ns)
}

func isHighPriorityFrame(frameType byte, payloadLen int) bool {
	switch frameType {
	case framePing, framePong, frameClose, frameChunkAck:
		return true
	case frameChunkPush, framePullData:
		return false
	case frameRPCReq, frameRPCReply:
		return payloadLen <= ctrlPayloadMax
	case frameStreamData:
		return payloadLen <= ctrlStreamMax
	default:
		return payloadLen <= ctrlPayloadMax
	}
}

func (c *SecureFrameConn) WriteFrame(frameType byte, reqID uint64, payload []byte) error {
	return c.WriteFrameContext(context.Background(), frameType, reqID, payload)
}

func (c *SecureFrameConn) WriteFrameContext(ctx context.Context, frameType byte, reqID uint64, payload []byte) error {
	if len(payload) > maxFramePlain {
		return &notSentError{err: errors.New("单帧数据超过上限")}
	}
	c.ensureInit()
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return &notSentError{err: err}
	}
	if c.closed.Load() {
		return &notSentError{err: io.ErrClosedPipe}
	}

	req := &outboundReq{
		ctx:       ctx,
		frameType: frameType,
		reqID:     reqID,
		payload:   payload,
		done:      make(chan error, 1),
	}
	queue := c.bulkQueue
	if isHighPriorityFrame(frameType, len(payload)) {
		queue = c.ctrlQueue
	}

	select {
	case queue <- req:
	case <-c.closedCh:
		return &notSentError{err: io.ErrClosedPipe}
	case <-ctx.Done():
		return &notSentError{err: ctx.Err()}
	}

	// 等待单发送协程实际完成底层写出；若在尚未被发送协程摘取前调用方已超时/取消或连接关闭，
	// 通过原子 CAS 立即撤回所有权并返回 notSentError，确保排队期超时 0ms 准时生效且边界严格确定。
	select {
	case err := <-req.done:
		return err
	case <-c.closedCh:
		if req.claimed.CompareAndSwap(false, true) {
			return &notSentError{err: io.ErrClosedPipe}
		}
		return <-req.done
	case <-ctx.Done():
		if req.claimed.CompareAndSwap(false, true) {
			return &notSentError{err: ctx.Err()}
		}
		return <-req.done
	}
}

// enqueuePong 供 readLoop 零阻塞投递心跳回复，绝不等待出站底层写出，避免慢链路死锁与看门狗误判。
func (c *SecureFrameConn) enqueuePong(reqID uint64) {
	if c.closed.Load() {
		return
	}
	c.ensureInit()
	c.pendingPongID.Store(reqID)
	c.hasPendingPong.Store(true)
	select {
	case c.pongCh <- struct{}{}:
	default:
	}
}

// enqueueControlAsync 供 readLoop 非阻塞投递回忙/错误控制帧，铁律保证读循环永不被发送队列反压卡住。
func (c *SecureFrameConn) enqueueControlAsync(frameType byte, reqID uint64, payload []byte) {
	if len(payload) > maxFramePlain || c.closed.Load() {
		return
	}
	c.ensureInit()
	req := &outboundReq{
		ctx:       context.Background(),
		frameType: frameType,
		reqID:     reqID,
		payload:   payload,
		done:      make(chan error, 1),
	}
	select {
	case c.ctrlQueue <- req:
	case <-c.closedCh:
	default:
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = c.WriteFrameContext(ctx, frameType, reqID, payload)
		}()
	}
}

func (c *SecureFrameConn) sendLoop() {
	var ctrlBytes int
	var ctrlFrames int

	for {
		if c.closed.Load() {
			c.drainQueuesNotSent()
			return
		}

		if c.hasPendingPong.Swap(false) {
			if err := c.sealAndWriteWire(framePong, c.pendingPongID.Load(), nil); err != nil {
				_ = c.Close()
				c.drainQueuesNotSent()
				return
			}
			ctrlFrames++
			ctrlBytes += 9
			continue
		}

		var req *outboundReq
		var fromCtrl bool

		// 赤字轮转（DRR）：高优队列连续发送达到 256 KiB 或 8 帧且批量队列非空时，强制穿插 1 帧批量数据防饿死。
		if ctrlBytes >= ctrlBurstMaxBytes || ctrlFrames >= ctrlBurstMaxFrames {
			select {
			case req = <-c.bulkQueue:
			default:
				ctrlBytes = 0
				ctrlFrames = 0
			}
		}

		if req == nil {
			select {
			case req = <-c.ctrlQueue:
				fromCtrl = true
			default:
			}
		}

		if req == nil {
			select {
			case <-c.closedCh:
				c.drainQueuesNotSent()
				return
			case <-c.pongCh:
				continue
			case req = <-c.ctrlQueue:
				fromCtrl = true
			case req = <-c.bulkQueue:
			}
		}

		if !req.claimed.CompareAndSwap(false, true) {
			continue
		}

		if c.closed.Load() {
			req.done <- &notSentError{err: io.ErrClosedPipe}
			c.drainQueuesNotSent()
			return
		}
		if req.ctx != nil {
			if err := req.ctx.Err(); err != nil {
				// 出队瞬间调用方已超时/取消：跳过 sendSeq 递增与底层写出，标记为未发送。
				req.done <- &notSentError{err: err}
				continue
			}
		}

		if fromCtrl {
			ctrlFrames++
			ctrlBytes += 9 + len(req.payload)
		} else {
			// 仅在确认从 bulkQueue 取出的帧真正交给底层发送时才清零高优突发配额，被取消撤回的帧不清零。
			ctrlBytes = 0
			ctrlFrames = 0
		}

		err := c.sealAndWriteWire(req.frameType, req.reqID, req.payload)
		req.done <- err
		if err != nil {
			// 一旦底层写出超时或半帧短写，立即封闭整条加密连接防止 AES-GCM 序号失步，并排空队列。
			_ = c.Close()
			c.drainQueuesNotSent()
			return
		}
	}
}

func (c *SecureFrameConn) drainQueuesNotSent() {
	for {
		select {
		case req := <-c.ctrlQueue:
			if req.claimed.CompareAndSwap(false, true) {
				req.done <- &notSentError{err: io.ErrClosedPipe}
			}
		case req := <-c.bulkQueue:
			if req.claimed.CompareAndSwap(false, true) {
				req.done <- &notSentError{err: io.ErrClosedPipe}
			}
		default:
			return
		}
	}
}

func (c *SecureFrameConn) sealAndWriteWire(frameType byte, reqID uint64, payload []byte) error {
	plainLen := 9 + len(payload)
	if cap(c.plainBuf) < plainLen {
		c.plainBuf = make([]byte, plainLen)
	}
	plain := c.plainBuf[:plainLen]
	plain[0] = frameType
	binary.BigEndian.PutUint64(plain[1:9], reqID)
	copy(plain[9:], payload)

	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:12], c.sendSeq)
	var aad [8]byte
	binary.BigEndian.PutUint64(aad[:], c.sendSeq)
	c.sendSeq++

	sealedLen := plainLen + c.sendAEAD.Overhead()
	wireLen := frameHeaderSz + sealedLen
	if cap(c.writeBuf) < wireLen {
		c.writeBuf = make([]byte, wireLen)
	}
	wire := c.writeBuf[:wireLen]
	binary.BigEndian.PutUint32(wire[:frameHeaderSz], uint32(sealedLen))
	// 复用非重叠连接级缓冲直接追加密文，写完下一帧继续复用。
	_ = c.sendAEAD.Seal(wire[:frameHeaderSz], nonce[:], plain, aad[:])

	deadline := time.Now().Add(c.timing.write)
	if dl, ok := c.raw.(writeDeadliner); ok {
		_ = dl.SetWriteDeadline(deadline)
	}
	c.writeStartNano.Store(time.Now().UnixNano())
	c.activeWr.Add(1)
	err := writeFullBytes(c.raw, wire)
	if c.activeWr.Add(-1) == 0 {
		c.writeStartNano.Store(0)
	}
	if dl, ok := c.raw.(writeDeadliner); ok {
		_ = dl.SetWriteDeadline(time.Time{})
	}
	return err
}

func (c *SecureFrameConn) ReadFrame() (byte, uint64, []byte, error) {
	c.recvMu.Lock()
	defer c.recvMu.Unlock()
	if c.closed.Load() {
		return 0, 0, nil, io.EOF
	}

	var hdr [frameHeaderSz]byte
	if _, err := io.ReadFull(c.raw, hdr[:]); err != nil {
		_ = c.Close()
		return 0, 0, nil, err
	}
	c.touchRx()

	length := binary.BigEndian.Uint32(hdr[:])
	if length < uint32(9+c.recvAEAD.Overhead()) || length > uint32(maxFramePlain+64) {
		_ = c.Close()
		return 0, 0, nil, errors.New("收到异常长度加密帧")
	}
	sealed := make([]byte, length)
	if _, err := io.ReadFull(c.raw, sealed); err != nil {
		_ = c.Close()
		return 0, 0, nil, err
	}
	c.touchRx()

	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:12], c.recvSeq)
	var aad [8]byte
	binary.BigEndian.PutUint64(aad[:], c.recvSeq)
	c.recvSeq++

	plain, err := c.recvAEAD.Open(nil, nonce[:], sealed, aad[:])
	if err != nil {
		_ = c.Close()
		return 0, 0, nil, errors.New("加密帧完整性校验失败")
	}
	if len(plain) < 9 {
		_ = c.Close()
		return 0, 0, nil, errors.New("加密帧结构无效")
	}
	return plain[0], binary.BigEndian.Uint64(plain[1:9]), plain[9:], nil
}

func (c *SecureFrameConn) Close() error {
	c.ensureInit()
	var err error
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		close(c.closedCh)
		if c.raw != nil {
			err = c.raw.Close()
		}
	})
	return err
}

// 帧类型常量
const (
	framePing       byte = 1
	framePong       byte = 2
	frameRPCReq     byte = 3
	frameRPCReply   byte = 4
	frameChunkPush  byte = 5
	frameChunkAck   byte = 6
	frameClose      byte = 7
	frameStreamData byte = 8
	framePullData   byte = 9
)

type RPCPacket struct {
	Method string          `json:"method"`
	Body   json.RawMessage `json:"body,omitempty"`
	Error  string          `json:"error,omitempty"`
}

var errRPCResponseTimeout = errors.New("等待对端响应超时")

type rpcRemoteError struct{ message string }

func (e *rpcRemoteError) Error() string { return e.message }

type rpcSendError struct{ err error }

func (e *rpcSendError) Error() string { return fmt.Sprintf("发送请求失败：%v", e.err) }
func (e *rpcSendError) Unwrap() error { return e.err }

// ChunkHeader / PullDataHeader: 16B ID + 4B Index + 8B Offset + 4B RawLen + 1B Flags + 32B SHA256 + Data
const chunkWireHeaderLen = 16 + 4 + 8 + 4 + 1 + 32

type ChunkFrame struct {
	TransferID [16]byte
	Index      uint32
	Offset     int64
	RawLen     uint32
	Compressed bool
	SHA256     [32]byte
	Data       []byte
}

func encodeBinaryBlockWire(id [16]byte, idx uint32, offset int64, rawLen uint32, compressed bool, sha [32]byte, data []byte) []byte {
	buf := make([]byte, chunkWireHeaderLen+len(data))
	copy(buf[0:16], id[:])
	binary.BigEndian.PutUint32(buf[16:20], idx)
	binary.BigEndian.PutUint64(buf[20:28], uint64(offset))
	binary.BigEndian.PutUint32(buf[28:32], rawLen)
	if compressed {
		buf[32] = 1
	}
	copy(buf[33:65], sha[:])
	copy(buf[65:], data)
	return buf
}

func decodeBinaryBlockWire(raw []byte, label string) ([16]byte, uint32, int64, uint32, bool, [32]byte, []byte, error) {
	var id [16]byte
	var sha [32]byte
	if len(raw) < chunkWireHeaderLen {
		return id, 0, 0, 0, false, sha, nil, errors.New(label + "帧头不完整")
	}
	copy(id[:], raw[0:16])
	idx := binary.BigEndian.Uint32(raw[16:20])
	offset := int64(binary.BigEndian.Uint64(raw[20:28]))
	rawLen := binary.BigEndian.Uint32(raw[28:32])
	if offset < 0 || rawLen > maxFramePlain {
		return id, 0, 0, 0, false, sha, nil, errors.New(label + "偏移或原始长度越界")
	}
	compressed := raw[32] == 1
	copy(sha[:], raw[33:65])
	return id, idx, offset, rawLen, compressed, sha, raw[65:], nil
}

func EncodeChunkFrame(cf ChunkFrame) []byte {
	return encodeBinaryBlockWire(cf.TransferID, cf.Index, cf.Offset, cf.RawLen, cf.Compressed, cf.SHA256, cf.Data)
}

func DecodeChunkFrame(raw []byte) (ChunkFrame, error) {
	id, idx, off, rawLen, comp, sha, data, err := decodeBinaryBlockWire(raw, "数据块")
	if err != nil {
		return ChunkFrame{}, err
	}
	return ChunkFrame{
		TransferID: id,
		Index:      idx,
		Offset:     off,
		RawLen:     rawLen,
		Compressed: comp,
		SHA256:     sha,
		Data:       data,
	}, nil
}

// PullDataFrame 承载单句柄二进制下载流（pull_v2）的数据块，避免 JSON Base64 膨胀。
type PullDataFrame struct {
	DownloadID [16]byte
	Index      uint32
	Offset     int64
	RawLen     uint32
	Compressed bool
	SHA256     [32]byte
	Data       []byte
}

func EncodePullDataFrame(pf PullDataFrame) []byte {
	return encodeBinaryBlockWire(pf.DownloadID, pf.Index, pf.Offset, pf.RawLen, pf.Compressed, pf.SHA256, pf.Data)
}

func DecodePullDataFrame(raw []byte) (PullDataFrame, error) {
	id, idx, off, rawLen, comp, sha, data, err := decodeBinaryBlockWire(raw, "下载数据块")
	if err != nil {
		return PullDataFrame{}, err
	}
	return PullDataFrame{
		DownloadID: id,
		Index:      idx,
		Offset:     off,
		RawLen:     rawLen,
		Compressed: comp,
		SHA256:     sha,
		Data:       data,
	}, nil
}

type ChunkAck struct {
	TransferID [16]byte `json:"tid"`
	Index      uint32   `json:"idx"`
	OK         bool     `json:"ok"`
	Error      string   `json:"err,omitempty"`
}

// streamPump 为单条流式输出提供有界异步泵：远端持续推送时，慢消费者只影响自己这条流，
// 并在 RPC 返回前按序排空尾部已入队输出、确保回调绝不在 CallContext 返回后并发悬空执行。
type streamPump struct {
	mu       sync.Mutex
	closed   bool
	ch       chan []byte
	finished chan struct{}
}

func newStreamPump(fn func([]byte)) *streamPump {
	p := &streamPump{
		ch:       make(chan []byte, streamPumpQueue),
		finished: make(chan struct{}),
	}
	go func() {
		defer close(p.finished)
		for b := range p.ch {
			fn(b)
		}
	}()
	return p
}

func (p *streamPump) push(b []byte) {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	select {
	case p.ch <- b:
	default:
		// 消费者严重滞后时丢弃本段而不是反压读循环；远端命令输出本身已有截断保护。
	}
	p.mu.Unlock()
}

func (p *streamPump) close() {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.ch)
	}
	p.mu.Unlock()
	<-p.finished
}

// MuxSession 多路复用会话：支持并发受控 RPC、流式事件、大文件异步滑窗收发、能力协商与独立看门狗断线检测。
type MuxSession struct {
	projectPeerID string // 操控端从配对密钥和本次授权范围派生，建立会话后只读
	conn          *SecureFrameConn
	kind          TransportKind
	transport     string
	nextID        atomic.Uint64
	mu            sync.Mutex
	started       bool
	pendingRPC    map[uint64]chan RPCPacket
	streamHooks   map[uint64]*streamPump
	rxWaiters     map[chan struct{}]struct{}
	peerCaps      map[string]struct{}
	pullHandler   func(PullDataFrame)
	rpcHandler    func(method string, body json.RawMessage, reqID uint64) (any, error)
	chunkRecv     func(ChunkFrame) ChunkAck
	ackRecv       func(ChunkAck)
	rpcJobs       chan rpcJob
	chunkJobs     chan chunkJob
	pullJobs      chan PullDataFrame
	pullOnce      sync.Once
	closedCh      chan struct{}
	closeOnce     sync.Once
	closeReason   atomic.Value
}

type rpcJob struct {
	id  uint64
	pkt RPCPacket
}

type chunkJob struct {
	id    uint64
	frame ChunkFrame
}

func NewMuxSession(conn *SecureFrameConn, transportDesc string) *MuxSession {
	return NewMuxSessionWithKind(conn, TransportDirect, transportDesc)
}

func NewMuxSessionWithKind(conn *SecureFrameConn, kind TransportKind, transportDesc string) *MuxSession {
	conn.ensureInit()
	conn.touchRx()
	return &MuxSession{
		conn:        conn,
		kind:        kind,
		transport:   transportDesc,
		pendingRPC:  make(map[uint64]chan RPCPacket),
		streamHooks: make(map[uint64]*streamPump),
		rxWaiters:   make(map[chan struct{}]struct{}),
		peerCaps:    make(map[string]struct{}),
		rpcJobs:     make(chan rpcJob, maxQueuedRPC),
		chunkJobs:   make(chan chunkJob, maxQueuedChunks),
		pullJobs:    make(chan PullDataFrame, maxQueuedPullData),
		closedCh:    make(chan struct{}),
	}
}

func (s *MuxSession) TransportDesc() string { return s.transport }

func (s *MuxSession) Kind() TransportKind { return s.kind }

func (s *MuxSession) Done() <-chan struct{} { return s.closedCh }

func (s *MuxSession) SetPeerCapabilities(caps []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.peerCaps)
	for _, c := range caps {
		trimmed := strings.TrimSpace(c)
		if trimmed != "" {
			s.peerCaps[trimmed] = struct{}{}
		}
	}
}

func (s *MuxSession) PeerHasCap(capName string) bool {
	trimmed := strings.TrimSpace(capName)
	if trimmed == "" {
		return false
	}
	s.mu.Lock()
	_, ok := s.peerCaps[trimmed]
	s.mu.Unlock()
	return ok
}

func (s *MuxSession) SetPullDataHandler(fn func(PullDataFrame)) {
	s.mu.Lock()
	s.pullHandler = fn
	shouldStart := s.started && fn != nil
	s.mu.Unlock()
	if shouldStart {
		s.pullOnce.Do(func() { go s.pullWorker() })
	}
}

func (s *MuxSession) Start(
	rpcHandler func(method string, body json.RawMessage, reqID uint64) (any, error),
	chunkHandler func(ChunkFrame) ChunkAck,
	ackHandler func(ChunkAck),
) {
	s.rpcHandler = rpcHandler
	s.chunkRecv = chunkHandler
	s.ackRecv = ackHandler

	s.mu.Lock()
	s.started = true
	hasPull := s.pullHandler != nil
	s.mu.Unlock()

	if rpcHandler != nil {
		go s.rpcDispatchLoop()
	}
	if chunkHandler != nil {
		go s.chunkDispatchLoop()
	}
	if hasPull {
		s.pullOnce.Do(func() { go s.pullWorker() })
	}
	go s.readLoop()
	go s.keepAliveLoop()
}

func (s *MuxSession) rpcDispatchLoop() {
	sem := make(chan struct{}, maxConcurrentRPC)
	for {
		select {
		case <-s.closedCh:
			return
		case job := <-s.rpcJobs:
			select {
			case sem <- struct{}{}:
				go func(j rpcJob) {
					defer func() { <-sem }()
					s.dispatchRPC(j.id, j.pkt)
				}(job)
			case <-s.closedCh:
				return
			}
		}
	}
}

func (s *MuxSession) chunkDispatchLoop() {
	sem := make(chan struct{}, maxConcurrentChunks)
	for {
		select {
		case <-s.closedCh:
			return
		case job := <-s.chunkJobs:
			select {
			case sem <- struct{}{}:
				go func(j chunkJob) {
					defer func() { <-sem }()
					ack := s.chunkRecv(j.frame)
					rawAck, _ := json.Marshal(ack)
					_ = s.conn.WriteFrame(frameChunkAck, j.id, rawAck)
				}(job)
			case <-s.closedCh:
				return
			}
		}
	}
}

func (s *MuxSession) pullWorker() {
	for {
		select {
		case <-s.closedCh:
			return
		case pf := <-s.pullJobs:
			s.mu.Lock()
			fn := s.pullHandler
			s.mu.Unlock()
			if fn != nil {
				fn(pf)
			}
		}
	}
}

func (s *MuxSession) notifyInboundRx() {
	s.mu.Lock()
	for ch := range s.rxWaiters {
		select {
		case ch <- struct{}{}:
		default:
		}
		delete(s.rxWaiters, ch)
	}
	s.mu.Unlock()
}

// ProbeAlive 发送一次高优 Ping 并等待 timeout 内收到 Pong 或任意合法入站帧推进，
// 用于 B 端接管状态机对旧会话执行短超时（如 2s）实时存活探测。
func (s *MuxSession) ProbeAlive(timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	select {
	case <-s.closedCh:
		return false
	default:
	}

	baseline := s.conn.lastRxNano.Load()
	waitCh := make(chan struct{}, 1)
	s.mu.Lock()
	s.rxWaiters[waitCh] = struct{}{}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.rxWaiters, waitCh)
		s.mu.Unlock()
	}()

	probeCtx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	if err := s.conn.WriteFrameContext(probeCtx, framePing, s.nextID.Add(1), nil); err != nil {
		return false
	}
	if s.conn.lastRxNano.Load() > baseline {
		return true
	}

	select {
	case <-waitCh:
		return true
	case <-s.closedCh:
		return false
	case <-probeCtx.Done():
		return s.conn.lastRxNano.Load() > baseline
	}
}

// keepAliveLoop 只负责按需发心跳；断线判定完全交给独立的 watchdogLoop。
func (s *MuxSession) keepAliveLoop() {
	go s.watchdogLoop()
	ticker := time.NewTicker(s.conn.timing.ping)
	defer ticker.Stop()
	for {
		select {
		case <-s.closedCh:
			return
		case <-ticker.C:
			if time.Since(s.conn.LastActivity()) < s.conn.timing.ping/2 {
				continue
			}
			pingCtx, cancel := context.WithTimeout(context.Background(), s.conn.timing.ping)
			err := s.conn.WriteFrameContext(pingCtx, framePing, s.nextID.Add(1), nil)
			cancel()
			if err != nil && !IsNotSentError(err) {
				s.shutdown(err)
				return
			}
		}
	}
}

// watchdogLoop 仅观察入站 LastActivity()（绝不混入出站时间避免自发 Ping 喂狗失聪）及底层在途写耗时，
// 不调用任何发送方法，永不被发送队列阻塞。
func (s *MuxSession) watchdogLoop() {
	ticker := time.NewTicker(s.conn.timing.tick)
	defer ticker.Stop()
	maxWriteStall := s.conn.timing.write + s.conn.timing.tick

	for {
		select {
		case <-s.closedCh:
			return
		case <-ticker.C:
			if s.conn.activeWr.Load() > 0 {
				if ws := s.conn.writeStartNano.Load(); ws > 0 && time.Since(time.Unix(0, ws)) > maxWriteStall {
					s.shutdown(errors.New("底层网络写入超时，连接已中断"))
					return
				}
			}
			if time.Since(s.conn.LastActivity()) > s.conn.timing.idle {
				s.shutdown(errors.New("心跳检测超时，底层网络连接已中断"))
				return
			}
		}
	}
}

func (s *MuxSession) readLoop() {
	for {
		ftype, reqID, payload, err := s.conn.ReadFrame()
		if err != nil {
			s.shutdown(err)
			return
		}
		s.notifyInboundRx()

		switch ftype {
		case framePing:
			s.conn.enqueuePong(reqID)
		case framePong:
			// 入站活跃时间与探活通知已在上方统一刷新
		case frameClose:
			msg := "对端主动结束了会话"
			if len(payload) > 0 {
				msg = sanitizeSingleLine(string(payload))
			}
			s.shutdown(errors.New(msg))
			return
		case frameRPCReq:
			var pkt RPCPacket
			if json.Unmarshal(payload, &pkt) != nil {
				continue
			}
			if s.rpcHandler == nil {
				wire, _ := json.Marshal(RPCPacket{Error: "当前节点未注册指令处理器"})
				s.conn.enqueueControlAsync(frameRPCReply, reqID, wire)
				continue
			}
			select {
			case s.rpcJobs <- rpcJob{id: reqID, pkt: pkt}:
			default:
				wire, _ := json.Marshal(RPCPacket{Error: "服务端繁忙：并发请求排队已满，请稍后重试"})
				s.conn.enqueueControlAsync(frameRPCReply, reqID, wire)
			}
		case frameRPCReply:
			var pkt RPCPacket
			if json.Unmarshal(payload, &pkt) != nil {
				continue
			}
			s.mu.Lock()
			ch := s.pendingRPC[reqID]
			delete(s.pendingRPC, reqID)
			s.mu.Unlock()
			if ch != nil {
				ch <- pkt
			}
		case frameStreamData:
			s.mu.Lock()
			pump := s.streamHooks[reqID]
			s.mu.Unlock()
			if pump != nil {
				pump.push(payload)
			}
		case frameChunkPush:
			cf, decErr := DecodeChunkFrame(payload)
			if decErr != nil {
				rawAck, _ := json.Marshal(ChunkAck{OK: false, Error: decErr.Error()})
				s.conn.enqueueControlAsync(frameChunkAck, reqID, rawAck)
				continue
			}
			if s.chunkRecv == nil {
				rawAck, _ := json.Marshal(ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: "当前节点未启用分块接收器"})
				s.conn.enqueueControlAsync(frameChunkAck, reqID, rawAck)
				continue
			}
			select {
			case s.chunkJobs <- chunkJob{id: reqID, frame: cf}:
			default:
				rawAck, _ := json.Marshal(ChunkAck{TransferID: cf.TransferID, Index: cf.Index, OK: false, Error: "接收端繁忙，请稍后重试该分块"})
				s.conn.enqueueControlAsync(frameChunkAck, reqID, rawAck)
			}
		case frameChunkAck:
			var ack ChunkAck
			if json.Unmarshal(payload, &ack) == nil && s.ackRecv != nil {
				s.ackRecv(ack)
			}
		case framePullData:
			pf, decErr := DecodePullDataFrame(payload)
			if decErr != nil {
				continue
			}
			s.mu.Lock()
			hasPull := s.pullHandler != nil
			s.mu.Unlock()
			if !hasPull {
				continue
			}
			select {
			case s.pullJobs <- pf:
			case <-s.closedCh:
				return
			default:
			}
		}
	}
}

func (s *MuxSession) dispatchRPC(reqID uint64, pkt RPCPacket) {
	var reply RPCPacket
	if s.rpcHandler == nil {
		reply.Error = "当前节点未注册指令处理器"
	} else {
		res, err := s.rpcHandler(pkt.Method, pkt.Body, reqID)
		if err != nil {
			reply.Error = err.Error()
		} else if res != nil {
			raw, mErr := json.Marshal(res)
			if mErr != nil {
				reply.Error = mErr.Error()
			} else {
				reply.Body = raw
			}
		}
	}
	wire, _ := json.Marshal(reply)
	_ = s.conn.WriteFrame(frameRPCReply, reqID, wire)
}

func (s *MuxSession) SendStreamData(reqID uint64, data []byte) error {
	return s.conn.WriteFrame(frameStreamData, reqID, data)
}

func (s *MuxSession) Call(method string, arg any, result any, timeout time.Duration, onStream func([]byte)) error {
	return s.CallContext(context.Background(), method, arg, result, timeout, onStream)
}

func (s *MuxSession) CallContext(ctx context.Context, method string, arg any, result any, timeout time.Duration, onStream func([]byte)) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return &notSentError{err: err}
	}
	select {
	case <-s.closedCh:
		return &notSentError{err: s.CloseErr()}
	default:
	}

	var callCtx context.Context
	var cancel context.CancelFunc
	if timeout > 0 {
		callCtx, cancel = context.WithTimeout(ctx, timeout)
	} else {
		callCtx, cancel = context.WithCancel(ctx)
	}
	defer cancel()

	var body json.RawMessage
	if arg != nil {
		raw, err := json.Marshal(arg)
		if err != nil {
			return &notSentError{err: err}
		}
		body = raw
	}
	reqID := s.nextID.Add(1)
	ch := make(chan RPCPacket, 1)
	var pump *streamPump
	if onStream != nil {
		pump = newStreamPump(onStream)
	}

	s.mu.Lock()
	s.pendingRPC[reqID] = ch
	if pump != nil {
		s.streamHooks[reqID] = pump
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.pendingRPC, reqID)
		delete(s.streamHooks, reqID)
		s.mu.Unlock()
		if pump != nil {
			pump.close()
		}
	}()

	wire, _ := json.Marshal(RPCPacket{Method: method, Body: body})
	if err := s.conn.WriteFrameContext(callCtx, frameRPCReq, reqID, wire); err != nil {
		if ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			if IsNotSentError(err) {
				return &rpcSendError{err: &notSentError{err: errRPCResponseTimeout}}
			}
			return &rpcSendError{err: errRPCResponseTimeout}
		}
		return &rpcSendError{err: err}
	}

	select {
	case reply := <-ch:
		if reply.Error != "" {
			return &rpcRemoteError{message: reply.Error}
		}
		if result != nil && len(reply.Body) > 0 {
			return json.Unmarshal(reply.Body, result)
		}
		return nil
	case <-s.closedCh:
		return s.CloseErr()
	case <-ctx.Done():
		return ctx.Err()
	case <-callCtx.Done():
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errRPCResponseTimeout
	}
}

func (s *MuxSession) PushChunkContext(ctx context.Context, cf ChunkFrame) error {
	return s.conn.WriteFrameContext(ctx, frameChunkPush, s.nextID.Add(1), EncodeChunkFrame(cf))
}

func (s *MuxSession) PushPullData(ctx context.Context, pf PullDataFrame) error {
	return s.conn.WriteFrameContext(ctx, framePullData, s.nextID.Add(1), EncodePullDataFrame(pf))
}

// ForceClose 直接关闭底层连接并触发会话清理，不进入发送队列排队写 frameClose，
// 供 B 端五步撤销与半死连接秒级接管在锁外立即打断阻塞读写。
func (s *MuxSession) ForceClose(reason error) {
	if reason == nil {
		reason = errors.New("会话已强制关闭")
	}
	s.shutdown(reason)
}

func (s *MuxSession) CloseGracefully(reason string) {
	closeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = s.conn.WriteFrameContext(closeCtx, frameClose, s.nextID.Add(1), []byte(reason))
	cancel()
	s.shutdown(errors.New(reason))
}

func (s *MuxSession) CloseErr() error {
	if v := s.closeReason.Load(); v != nil {
		return v.(error)
	}
	return io.EOF
}

func (s *MuxSession) shutdown(err error) {
	s.closeOnce.Do(func() {
		if err != nil {
			s.closeReason.Store(err)
		}
		_ = s.conn.Close()
		close(s.closedCh)
	})
}
