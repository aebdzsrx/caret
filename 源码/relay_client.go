package main

import (
	"context"
	"errors"
	"io"
	"net/url"
	"strings"
	"time"

	"remoteassist/internal/ws"
)

const rendezvousRelayReady = "RA05READY"

func dialRendezvousRelay(ctx context.Context, baseURL string, key InviteKey, role string) (io.ReadWriteCloser, error) {
	if role != "a" && role != "b" {
		return nil, errors.New("中继角色必须是 a 或 b")
	}

	u, err := url.Parse(baseURL)
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("无效的中继地址")
	}
	switch u.Scheme {
	case "ws":
		u.Scheme = "http"
	case "wss":
		u.Scheme = "https"
	case "http", "https":
	default:
		return nil, errors.New("中继地址必须使用 http、https、ws 或 wss")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("中继基础地址不能包含查询参数或片段")
	}

	u.Path = strings.TrimRight(u.Path, "/") + "/relay/" + key.RendezvousID() + "/" + role
	u.RawPath = ""

	var headers map[string]string
	if token := ResolveEffectiveRelayToken(); token != "" {
		headers = map[string]string{"X-Relay-Token": token}
	}
	conn, err := ws.DialWithHeaders(ctx, u.String(), 10*time.Second, headers)
	if err != nil {
		return nil, err
	}
	conn.SetIdleReadTimeout(90 * time.Second)

	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	var ready [len(rendezvousRelayReady)]byte
	if _, err := io.ReadFull(conn, ready[:]); err != nil {
		_ = conn.Close()
		stopCancel()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, err
	}
	if string(ready[:]) != rendezvousRelayReady {
		_ = conn.Close()
		stopCancel()
		return nil, errors.New("中继就绪标记无效")
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		_ = conn.Close()
		stopCancel()
		return nil, ctxErr
	}
	if !stopCancel() && ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	conn.SetIdleReadTimeout(0)
	return conn, nil
}
