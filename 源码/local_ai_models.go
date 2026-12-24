package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
)

func validConfigToken(s string) bool {
	return s != "" && !strings.Contains(s, "^H") && !strings.Contains(s, "^[[") &&
		!strings.ContainsRune(s, unicode.ReplacementChar) &&
		strings.IndexFunc(s, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) }) < 0
}

func validModelID(s string) bool {
	return validConfigToken(s) && len(s) <= 512 && !strings.Contains(s, "://")
}

// 从实际对话端点推导同一服务的模型目录，保留兼容网关的路径前缀。
func remoteModelsURL(base string) (string, error) {
	bad := errors.New("请输入有效的 API 地址，例如 https://api.deepseek.com，勿粘贴密钥或网页参数。")
	if !validConfigToken(base) {
		return "", bad
	}
	raw := base
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, "?#\\") {
		return "", bad
	}
	if !strings.ContainsAny(u.Hostname(), ".:") && !strings.EqualFold(u.Hostname(), "localhost") && !strings.Contains(base, "://") {
		return "", bad
	}
	if strings.HasSuffix(strings.TrimRight(u.Path, "/"), "/models") {
		return "", errors.New("请去掉地址末尾的 /models，程序会自动补全。")
	}
	if strings.EqualFold(strings.TrimSuffix(u.Hostname(), "."), "api.deepseek.com") {
		switch strings.TrimRight(u.Path, "/") {
		case "", "/v1", "/chat/completions", "/v1/chat/completions":
		default:
			return "", errors.New("DeepSeek 请填写 https://api.deepseek.com 或 https://api.deepseek.com/v1。")
		}
	}
	endpoint, err := normalizeChatCompletionsURL(base)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(endpoint, "/chat/completions") + "/models", nil
}

var errModelAuth = errors.New("API Key 验证失败（401），请重新输入，或按 0 修改地址。")

func fetchRemoteModels(ctx context.Context, endpoint, key string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errors.New("无法构造模型列表请求，请检查地址。")
	}
	if key != "" {
		req.Header.Set("Authorization", "Bearer "+key)
	}
	req.Header.Set("Accept", "application/json")
	client := buildLocalAIHTTPClient(endpoint, 10*time.Second)
	defer client.CloseIdleConnections()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("未能连接模型列表接口，请检查地址和网络。")
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 200:
	case 401:
		return nil, errModelAuth
	case 403:
		return nil, errors.New("无权列出模型（403），请检查 Key 权限或手填已授权模型。")
	case 404, 405:
		return nil, errors.New("服务未提供模型列表，请检查地址或手动填写模型 ID。")
	case 429:
		return nil, errors.New("请求受限（429），请稍后重试。")
	default:
		return nil, fmt.Errorf("获取模型列表失败（HTTP %d），请核对接口地址。", res.StatusCode)
	}
	const limit = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(raw) > limit {
		return nil, errors.New("模型列表过大或接收不完整。")
	}
	var response struct{ Data []struct{ ID string } }
	if json.Unmarshal(raw, &response) != nil {
		return nil, errors.New("模型列表不是 OpenAI 兼容格式。")
	}
	var models []string
	seen := make(map[string]bool)
	for _, item := range response.Data {
		id := strings.TrimSpace(item.ID)
		if validModelID(id) && !seen[id] {
			seen[id] = true
			models = append(models, id)
		}
	}
	if len(models) == 0 {
		return nil, errors.New("接口没有返回可选模型。")
	}
	return models, nil
}

type modelPrompt func(context.Context, string) (string, error)

func configureRemoteAI(ctx context.Context, dir string, ask modelPrompt) (localAIConfig, bool, error) {
	const (
		address = iota
		key
		fetch
		choose
		manual
		confirm
	)
	const pageSize = 15
	var cfg localAIConfig
	var endpoint string
	var models []string
	var page int
	var fromEnv bool
	envKey := strings.TrimSpace(os.Getenv("ASSIST_AI_API_KEY"))
	if envKey == "" {
		envKey = strings.TrimSpace(os.Getenv("ASSIST_AI_KEY"))
	}
	step := address
	uiLine("0 / back 返回上一步，menu / exit 取消配置。确认前不修改原配置。")
	for {
		if err := ctx.Err(); err != nil {
			return localAIConfig{}, false, err
		}
		var label string
		switch step {
		case address:
			label = "1/3 请输入 API Base URL（如 https://api.deepseek.com；0 取消）："
		case key:
			label = "2/3 请输入 API Key（输入可见，0 修改网址）："
			if envKey != "" {
				label = "2/3 请输入 API Key（输入可见，回车使用环境变量，0 修改网址）："
			}
			uiLine("将向 " + endpoint + " 请求模型列表。")
			if strings.HasPrefix(endpoint, "http://") && !isLoopbackBaseURL(endpoint) {
				uiLine(style(cYellow, "注意：此地址使用明文 HTTP，建议返回改用 HTTPS。"))
			}
		case fetch:
			uiLine("正在读取模型列表…")
			var err error
			models, err = fetchRemoteModels(ctx, endpoint, cfg.APIKey)
			if err != nil {
				uiLine(style(cYellow, err.Error()))
				if errors.Is(err, errModelAuth) {
					step = key
					continue
				}
			}
			page = 0
			step = choose
			continue
		case choose:
			if len(models) > 0 {
				uiLine(fmt.Sprintf("3/3 服务返回 %d 个模型（尚未验证对话和工具支持）：", len(models)))
				for i := page; i < min(page+pageSize, len(models)); i++ {
					uiLine(fmt.Sprintf("%d  %s", i+1, models[i]))
				}
				label = "输入模型编号，m 手填，r 刷新，0 修改 Key，url 修改网址："
				if len(models) > pageSize {
					uiLine("n 下一页 / p 上一页，可直接输入任意页的编号。")
				}
			} else {
				label = "r 重试，m 手填模型 ID，0 修改 Key，url 修改网址："
			}
		case manual:
			label = "请输入模型 ID（0 返回模型选择）："
		case confirm:
			uiLine("接口：" + cfg.BaseURL + "  模型：" + cfg.Model)
			label = "y 保存配置和明文 Key，n 仅本次使用（不覆盖原配置），0 重选模型："
			if fromEnv {
				label = "y 保存地址和模型（不保存环境变量 Key），n 仅本次使用，0 重选模型："
			}
		}
		input, err := ask(ctx, label)
		if err != nil {
			return localAIConfig{}, false, err
		}
		input = strings.TrimSpace(input)
		cmd := strings.ToLower(input)
		switch cmd {
		case "menu", "exit":
			return localAIConfig{}, false, nil
		case "0", "back":
			switch step {
			case address:
				return localAIConfig{}, false, nil
			case key:
				step = address
			case choose:
				step = key
			case manual, confirm:
				step = choose
			}
			continue
		}
		switch step {
		case address:
			endpoint, err = remoteModelsURL(input)
			if err != nil {
				uiLine(style(cYellow, err.Error()))
				continue
			}
			cfg = localAIConfig{Provider: "remote", BaseURL: input}
			step = key
		case key:
			fromEnv = input == "" && envKey != ""
			if fromEnv {
				input = envKey
			}
			if !validConfigToken(input) || strings.Contains(input, "://") || strings.IndexFunc(input, func(r rune) bool { return r > 126 }) >= 0 {
				uiLine("请输入有效的 API Key，或按 0 返回。")
				continue
			}
			cfg.APIKey = input
			step = fetch
		case choose:
			switch cmd {
			case "url":
				step = address
			case "r":
				step = fetch
			case "m":
				step = manual
			case "n":
				if page+pageSize < len(models) {
					page += pageSize
				}
			case "p":
				page = max(0, page-pageSize)
			default:
				n, err := strconv.Atoi(input)
				if err != nil || n < 1 || n > len(models) {
					uiLine("无效编号，请重新选择。")
					continue
				}
				cfg.Model = models[n-1]
				step = confirm
			}
		case manual:
			if !validModelID(input) {
				uiLine("模型 ID 无效，请重新输入。")
				continue
			}
			cfg.Model = input
			step = confirm
		case confirm:
			switch cmd {
			case "n", "no":
				return cfg, true, nil
			case "y", "yes":
				saved := cfg
				if fromEnv {
					saved.APIKey = ""
				}
				if err := saveLocalAIConfig(dir, saved); err != nil {
					uiLine(style(cYellow, "配置保存失败，本次仍可使用："+sanitizeSingleLine(err.Error())))
				} else {
					uiLine("已保存至 " + sanitizeSingleLine(localAIConfigPath(dir)))
				}
				return cfg, true, nil
			default:
				uiLine("请输入 y、n 或 0。")
			}
		}
	}
}
