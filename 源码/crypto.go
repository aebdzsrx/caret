package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
)

var protoSessionSalt = [4]byte{0x2d, 0x3b, 0x34, 0x3d}

// Crockford Base32 字符表（去除易混淆的 I, L, O, U）
const codeAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

const (
	inviteSecretBytes = 10 // 80-bit 随机密钥材料（16 位 Base32 字符，彻底免疫公网离线 GPU 穷举）
	shortCodeChars    = 16 // XXXX-XXXX-XXXX-XXXX
	ipv4CodeBytes     = 4 + 2 + inviteSecretBytes
	ipv4CodeChars     = 26 // ceil(16*8 / 5) = 26
	ipv6CodeBytes     = 16 + 2 + inviteSecretBytes
	ipv6CodeChars     = 45 // ceil(28*8 / 5) = 45

	ecdhPubKeyLen = 32
	helloNonceLen = 16
	helloMACLen   = 32
	helloWireLen  = ecdhPubKeyLen + helloNonceLen + helloMACLen // 80 bytes
)

var codeEncoding = base32.NewEncoding(codeAlphabet).WithPadding(base32.NoPadding)

// InviteKey 表示一次会话的 80-bit 临时配对密钥。
// 标准短密钥为 16 位字符（XXXX-XXXX-XXXX-XXXX，10 字节 = 80 bit 随机熵）；
// 同时支持携带压缩 IPv4:Port（26 位）或 IPv6:Port（45 位）的手动离线直连码。
type InviteKey struct {
	Raw      []byte // 10 字节核心密钥材料
	DirectIP net.IP // 可选：从离线直连码中解出的 IPv4 或 IPv6
	DirectPt int    // 可选：从离线直连码中解出的端口
}

func NewInviteKey() (InviteKey, error) {
	raw := make([]byte, inviteSecretBytes)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return InviteKey{}, errors.New("无法生成随机安全密钥")
	}
	return InviteKey{Raw: raw}, nil
}

func groupCode(enc string, group int) string {
	var parts []string
	for start := 0; start < len(enc); start += group {
		end := start + group
		if end > len(enc) {
			end = len(enc)
		}
		parts = append(parts, enc[start:end])
	}
	return strings.Join(parts, "-")
}

// ShortCode 返回 16 位易读短密钥，形如 7K3M-9QXT-4P2W-8N6R。
func (k InviteKey) ShortCode() string {
	s := codeEncoding.EncodeToString(k.Raw)
	if len(s) == shortCodeChars {
		return groupCode(s, 4)
	}
	return s
}

// OfflineDirectCode 将直连地址、监听端口与 80-bit 密钥编码为可手动交换的离线直连码。
func (k InviteKey) OfflineDirectCode(ip net.IP, port int) string {
	if ip == nil || port <= 0 || port > 65535 || len(k.Raw) != inviteSecretBytes {
		return ""
	}
	if ip4 := ip.To4(); ip4 != nil {
		buf := make([]byte, ipv4CodeBytes)
		copy(buf[0:4], ip4)
		binary.BigEndian.PutUint16(buf[4:6], uint16(port))
		copy(buf[6:ipv4CodeBytes], k.Raw)
		mask := sha256.Sum256(append([]byte("ra05/ipmask4/"), k.Raw...))
		for i := 0; i < 6; i++ {
			buf[i] ^= mask[i]
		}
		enc := codeEncoding.EncodeToString(buf)
		return groupCode(enc, 5)
	}
	ip6 := ip.To16()
	if ip6 == nil {
		return ""
	}
	buf := make([]byte, ipv6CodeBytes)
	copy(buf[:16], ip6)
	binary.BigEndian.PutUint16(buf[16:18], uint16(port))
	copy(buf[18:ipv6CodeBytes], k.Raw)
	mask := sha256.Sum256(append([]byte("ra05/ipmask6/"), k.Raw...))
	for i := 0; i < 18; i++ {
		buf[i] ^= mask[i]
	}
	enc := codeEncoding.EncodeToString(buf)
	return groupCode(enc, 5)
}

func ParseInviteKey(input string) (InviteKey, error) {
	var norm strings.Builder
	for _, r := range strings.ToUpper(strings.TrimSpace(input)) {
		switch r {
		case '-', ' ', '\t', '_':
			continue
		case 'I', 'L':
			r = '1'
		case 'O':
			r = '0'
		case 'U':
			r = 'V'
		}
		norm.WriteRune(r)
	}
	text := norm.String()
	switch len(text) {
	case shortCodeChars:
		raw, err := codeEncoding.DecodeString(text)
		if err != nil || len(raw) != inviteSecretBytes {
			return InviteKey{}, errors.New("密钥包含无效字符，请检查后重新输入")
		}
		return InviteKey{Raw: raw}, nil
	case ipv4CodeChars:
		raw, err := codeEncoding.DecodeString(text)
		if err != nil || len(raw) != ipv4CodeBytes {
			return InviteKey{}, errors.New("IPv4 离线直连码格式无效，请检查后重新输入")
		}
		secret := append([]byte(nil), raw[6:ipv4CodeBytes]...)
		mask := sha256.Sum256(append([]byte("ra05/ipmask4/"), secret...))
		var addr [6]byte
		for i := 0; i < 6; i++ {
			addr[i] = raw[i] ^ mask[i]
		}
		port := int(binary.BigEndian.Uint16(addr[4:6]))
		if port == 0 {
			return InviteKey{}, errors.New("IPv4 离线直连码中的端口无效")
		}
		ip := net.IPv4(addr[0], addr[1], addr[2], addr[3])
		return InviteKey{Raw: secret, DirectIP: ip, DirectPt: port}, nil
	case ipv6CodeChars:
		raw, err := codeEncoding.DecodeString(text)
		if err != nil || len(raw) != ipv6CodeBytes {
			return InviteKey{}, errors.New("IPv6 离线直连码格式无效，请检查后重新输入")
		}
		secret := append([]byte(nil), raw[18:ipv6CodeBytes]...)
		mask := sha256.Sum256(append([]byte("ra05/ipmask6/"), secret...))
		addr := append([]byte(nil), raw[:18]...)
		for i := 0; i < 18; i++ {
			addr[i] ^= mask[i]
		}
		port := int(binary.BigEndian.Uint16(addr[16:18]))
		if port == 0 {
			return InviteKey{}, errors.New("IPv6 离线直连码中的端口无效")
		}
		return InviteKey{Raw: secret, DirectIP: net.IP(addr[:16]), DirectPt: port}, nil
	default:
		return InviteKey{}, fmt.Errorf("密钥长度不正确：请输入 %d 位短密钥、%d 位 IPv4 直连码或 %d 位 IPv6 直连码", shortCodeChars, ipv4CodeChars, ipv6CodeChars)
	}
}

// RendezvousID 派生公开信令寻址槽位 ID（单向哈希且具备 80-bit 原像熵抗穷举）。
func (k InviteKey) RendezvousID() string {
	sum := sha256.Sum256(append([]byte("remoteassist/0.5/rv/"), k.Raw...))
	return hex.EncodeToString(sum[:16])
}

// DeriveKey 按用途派生 32 字节对称子密钥。
func (k InviteKey) DeriveKey(purpose string) []byte {
	mac := hmac.New(sha256.New, k.Raw)
	mac.Write([]byte("remoteassist/0.5/key/" + purpose))
	return mac.Sum(nil)
}

// SealBeacon 加密信令广播/寻址载荷。
func (k InviteKey) SealBeacon(purpose string, plain []byte) ([]byte, error) {
	return k.SealBeaconWithAAD(purpose, plain, nil)
}

// SealBeaconWithAAD 加密载荷并将额外上下文（如流 ID 与方向）绑定入 AEAD 认证数据，防止跨流/跨方向重放。
func (k InviteKey) SealBeaconWithAAD(purpose string, plain, extraAAD []byte) ([]byte, error) {
	key := k.DeriveKey("beacon/" + purpose)
	aead, err := newAESGCM(key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	aad := buildBeaconAAD(k.RendezvousID(), purpose, extraAAD)
	out := aead.Seal(nonce, nonce, plain, aad)
	return out, nil
}

// OpenBeacon 解密并校验信令广播/寻址载荷。
func (k InviteKey) OpenBeacon(purpose string, cipherBytes []byte) ([]byte, error) {
	return k.OpenBeaconWithAAD(purpose, cipherBytes, nil)
}

// OpenBeaconWithAAD 解密并校验绑定了额外上下文的 AEAD 载荷。
func (k InviteKey) OpenBeaconWithAAD(purpose string, cipherBytes, extraAAD []byte) ([]byte, error) {
	key := k.DeriveKey("beacon/" + purpose)
	aead, err := newAESGCM(key)
	if err != nil {
		return nil, err
	}
	ns := aead.NonceSize()
	if len(cipherBytes) < ns+aead.Overhead() {
		return nil, errors.New("密文长度不足")
	}
	aad := buildBeaconAAD(k.RendezvousID(), purpose, extraAAD)
	return aead.Open(nil, cipherBytes[:ns], cipherBytes[ns:], aad)
}

func buildBeaconAAD(rv, purpose string, extra []byte) []byte {
	base := "ra05/" + rv + "/" + purpose
	if len(extra) == 0 {
		return []byte(base)
	}
	buf := make([]byte, 0, len(base)+1+len(extra))
	buf = append(buf, base...)
	buf = append(buf, '/')
	buf = append(buf, extra...)
	return buf
}

func computeHelloMAC(authKey []byte, domain string, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, authKey)
	mac.Write([]byte(domain))
	for _, p := range parts {
		mac.Write(p)
	}
	return mac.Sum(nil)
}

// EstablishSecureFrameConn 将底层字节流升级为具备 X25519 前向保密（PFS）与双向认证的 AES-256-GCM 帧加密通道。
func EstablishSecureFrameConn(raw io.ReadWriteCloser, key InviteKey, isInitiator bool) (*SecureFrameConn, error) {
	return EstablishSecureFrameConnContext(context.Background(), raw, key, isInitiator)
}

// EstablishSecureFrameConnContext 采用发起方先证明身份 + X25519 临时密钥协商：
// 1. 未持有效密钥的端口扫描器连入被控端时，被控端不回发任何字节直接静默断开；
// 2. 会话流密钥由每次握手临时生成的 X25519 ECDH 共享密钥与双方 Nonce 共同派生，提供严格前向保密（PFS）。
func EstablishSecureFrameConnContext(ctx context.Context, raw io.ReadWriteCloser, key InviteKey, isInitiator bool) (*SecureFrameConn, error) {
	return establishSecureFrameConnWithReplayCheck(ctx, raw, key, isInitiator, nil)
}

func establishSecureFrameConnWithReplayCheck(ctx context.Context, raw io.ReadWriteCloser, key InviteKey, isInitiator bool, checkClientNonce func([16]byte) bool) (*SecureFrameConn, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = raw.Close()
	})
	watchStopped := false
	defer func() {
		if !watchStopped {
			stopCancel()
		}
	}()

	curve := ecdh.X25519()
	localPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	localPubBytes := localPriv.PublicKey().Bytes()

	var localNonce [helloNonceLen]byte
	if _, err := io.ReadFull(rand.Reader, localNonce[:]); err != nil {
		_ = raw.Close()
		return nil, err
	}

	authKey := key.DeriveKey("handshake/auth")
	var pubA, nonceA, pubB, nonceB []byte
	var peerPubBytes []byte

	if isInitiator {
		pubA = localPubBytes
		nonceA = localNonce[:]
		tagA := computeHelloMAC(authKey, "ra05/hello/A", pubA, nonceA)

		var helloA [helloWireLen]byte
		copy(helloA[0:32], pubA)
		copy(helloA[32:48], nonceA)
		copy(helloA[48:80], tagA)

		if err := writeFullBytes(raw, helloA[:]); err != nil {
			_ = raw.Close()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, fmt.Errorf("加密握手发送超时：%w", ctxErr)
			}
			return nil, errors.New("加密握手发送失败")
		}

		var helloB [helloWireLen]byte
		if _, err := io.ReadFull(raw, helloB[:]); err != nil {
			_ = raw.Close()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, fmt.Errorf("加密握手读取超时：%w", ctxErr)
			}
			return nil, errors.New("密钥不匹配或加密握手读取失败")
		}
		pubB = append([]byte(nil), helloB[0:32]...)
		nonceB = append([]byte(nil), helloB[32:48]...)
		expectTagB := computeHelloMAC(authKey, "ra05/hello/B", pubB, nonceB, pubA, nonceA)
		if !hmac.Equal(helloB[48:80], expectTagB) {
			_ = raw.Close()
			return nil, errors.New("密钥不匹配或对端身份校验未通过")
		}
		peerPubBytes = pubB
	} else {
		var helloA [helloWireLen]byte
		if _, err := io.ReadFull(raw, helloA[:]); err != nil {
			_ = raw.Close()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, fmt.Errorf("加密握手读取超时：%w", ctxErr)
			}
			return nil, errors.New("加密握手读取失败")
		}
		pubA = append([]byte(nil), helloA[0:32]...)
		nonceA = append([]byte(nil), helloA[32:48]...)
		expectTagA := computeHelloMAC(authKey, "ra05/hello/A", pubA, nonceA)
		if !hmac.Equal(helloA[48:80], expectTagA) {
			_ = raw.Close()
			return nil, errors.New("密钥不匹配或对端身份校验未通过")
		}
		if checkClientNonce != nil {
			var clientNonce [helloNonceLen]byte
			copy(clientNonce[:], nonceA)
			if !checkClientNonce(clientNonce) {
				_ = raw.Close()
				return nil, errors.New("加密握手防重放校验未通过")
			}
		}

		pubB = localPubBytes
		nonceB = localNonce[:]
		tagB := computeHelloMAC(authKey, "ra05/hello/B", pubB, nonceB, pubA, nonceA)

		var helloB [helloWireLen]byte
		copy(helloB[0:32], pubB)
		copy(helloB[32:48], nonceB)
		copy(helloB[48:80], tagB)

		if err := writeFullBytes(raw, helloB[:]); err != nil {
			_ = raw.Close()
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, fmt.Errorf("加密握手发送超时：%w", ctxErr)
			}
			return nil, errors.New("加密握手发送失败")
		}
		peerPubBytes = pubA
	}

	peerPub, err := curve.NewPublicKey(peerPubBytes)
	if err != nil {
		_ = raw.Close()
		return nil, errors.New("对端临时公钥无效")
	}
	sharedSecret, err := localPriv.ECDH(peerPub)
	if err != nil {
		_ = raw.Close()
		return nil, errors.New("X25519 密钥协商失败")
	}

	transcriptMaster := hmac.New(sha256.New, key.DeriveKey("stream/master"))
	transcriptMaster.Write(sharedSecret)
	transcriptMaster.Write(pubA)
	transcriptMaster.Write(nonceA)
	transcriptMaster.Write(pubB)
	transcriptMaster.Write(nonceB)
	sessionMaster := transcriptMaster.Sum(nil)

	keyA2B := deriveSessionSubkey(sessionMaster, "A->B")
	keyB2A := deriveSessionSubkey(sessionMaster, "B->A")

	var sendKey, recvKey []byte
	if isInitiator {
		sendKey, recvKey = keyA2B, keyB2A
	} else {
		sendKey, recvKey = keyB2A, keyA2B
	}
	sendAEAD, err := newAESGCM(sendKey)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	recvAEAD, err := newAESGCM(recvKey)
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	watchStopped = true
	if !stopCancel() && ctx.Err() != nil {
		_ = raw.Close()
		return nil, ctx.Err()
	}
	return NewSecureFrameConn(raw, sendAEAD, recvAEAD), nil
}

func deriveSessionSubkey(sessionMaster []byte, dir string) []byte {
	mac := hmac.New(sha256.New, sessionMaster)
	mac.Write([]byte("ra05/subkey/" + dir))
	return mac.Sum(nil)
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}
