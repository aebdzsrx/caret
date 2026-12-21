package main

import (
	"os"
	"strings"
)

// ============================================================================
// 自建中继服务器（relay-server）单点固化配置入口
// 后续新增专属域名或公网 IP 中继服务器时，若希望免传命令行参数、免配环境变量直接打包分发：
//   1. 将 BuiltinDefaultRelayURL 改为中继基础地址，例如 "https://relay.example.com" 或 "http://203.0.113.10:8080"
//      （仅填协议+主机+可选端口+可选路径前缀，严禁附带 ?查询参数 或 #片段）；
//   2. 若服务端启用了 --token <SECRET>，将 BuiltinDefaultRelayToken 改为对应密钥（未启用保持 ""）。
// 地址解析优先级：命令行 --relay > 环境变量 ASSIST_RELAY_URL > BuiltinDefaultRelayURL
// 令牌解析优先级：环境变量 ASSIST_RELAY_TOKEN > BuiltinDefaultRelayToken
// ============================================================================

const (
	BuiltinDefaultRelayURL   = ""
	BuiltinDefaultRelayToken = ""
)

// ResolveEffectiveRelayURL 按「CLI 显式参数 > ASSIST_RELAY_URL 环境变量 > BuiltinDefaultRelayURL 编译期常量」返回生效的中继地址。
func ResolveEffectiveRelayURL(cliFlagValue string) string {
	if v := strings.TrimSpace(cliFlagValue); v != "" {
		return v
	}
	if v := strings.TrimSpace(os.Getenv("ASSIST_RELAY_URL")); v != "" {
		return v
	}
	return strings.TrimSpace(BuiltinDefaultRelayURL)
}

// ResolveEffectiveRelayToken 按「ASSIST_RELAY_TOKEN 环境变量 > BuiltinDefaultRelayToken 编译期常量」返回生效的中继鉴权令牌。
func ResolveEffectiveRelayToken() string {
	if v := strings.TrimSpace(os.Getenv("ASSIST_RELAY_TOKEN")); v != "" {
		return v
	}
	return strings.TrimSpace(BuiltinDefaultRelayToken)
}
