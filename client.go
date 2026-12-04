package welink

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const apiBase = "https://open.welink.huaweicloud.com/api"
const sendPath = "/applyrobot/v2/webhook/send?channel=standard"
const maxAPIResponse = 1 << 20

type credential struct{ ClientID, ClientSecret, BotID, BotSecret string }

func readCredential(values map[string]any) (credential, error) {
	get := func(k string) string { s, _ := values[k].(string); return strings.TrimSpace(s) }
	c := credential{BotID: get("bot_id"), BotSecret: get("bot_secret")}
	c.ClientID, c.ClientSecret = c.BotID, c.BotSecret
	// Accounts saved with the original schema may have distinct ticket credentials.
	if id, secret := get("client_id"), get("client_secret"); id != "" || secret != "" {
		if id == "" || secret == "" {
			return c, errors.New("incomplete WeLink application credentials")
		}
		c.ClientID, c.ClientSecret = id, secret
		if c.BotSecret == "" {
			c.BotSecret = secret
		}
	}
	if c.BotID == "" || c.BotSecret == "" {
		return c, errors.New("WeLink robot ID and robot secret are required")
	}
	_, err := robotCipher(c.BotSecret)
	return c, err
}

type tokenEntry struct {
	token   string
	expires time.Time
}
type Connector struct {
	mu     sync.Mutex
	tokens map[[32]byte]tokenEntry
}

func NewConnector() *Connector { return &Connector{tokens: make(map[[32]byte]tokenEntry)} }

type client struct {
	connector  *Connector
	http       *http.Client
	credential credential
}

func (c *Connector) client(h *http.Client, credential credential) client {
	if h == nil {
		h = &http.Client{Timeout: 30 * time.Second}
	}
	// No operation follows redirects with application credentials or file bytes.
	hc := *h
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return client{c, &hc, credential}
}

type apiEnvelope struct {
	Code    string          `json:"code"`
	Data    json.RawMessage `json:"data"`
	Token   string          `json:"access_token"`
	Expires int64           `json:"expires_in"`
}

func (c client) request(
	ctx context.Context,
	path string,
	input any,
	token string,
) (apiEnvelope, error) {
	var env apiEnvelope
	body, err := json.Marshal(input)
	if err != nil {
		return env, err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		apiBase+path,
		bytes.NewReader(body),
	)
	if err != nil {
		return env, err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("x-wlk-Authorization", token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return env, fmt.Errorf("WeLink API request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return env, fmt.Errorf("WeLink %s HTTP %d", path, resp.StatusCode)
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, maxAPIResponse)).Decode(&env); err != nil {
		return env, err
	}
	successCode := "0"
	if path == sendPath {
		successCode = "200"
	}
	if env.Code != successCode {
		return env, fmt.Errorf("WeLink %s returned code %q", path, env.Code)
	}
	return env, nil
}
func (c client) tokenKey() [32]byte {
	return sha256.Sum256([]byte(c.credential.ClientID + "\x00" + c.credential.ClientSecret))
}
func (c client) token(ctx context.Context) (string, error) {
	k := c.tokenKey()
	now := time.Now()
	c.connector.mu.Lock()
	entry := c.connector.tokens[k]
	c.connector.mu.Unlock()
	if now.Before(entry.expires) {
		return entry.token, nil
	}
	env, err := c.request(
		ctx,
		"/auth/v2/tickets",
		map[string]string{
			"client_id":     c.credential.ClientID,
			"client_secret": c.credential.ClientSecret,
		},
		"",
	)
	if err != nil {
		return "", err
	}
	if env.Token == "" || env.Expires <= 0 {
		return "", errors.New("WeLink returned an invalid access token or lifetime")
	}
	ttl := time.Duration(env.Expires) * time.Second
	margin := min(ttl/10, 5*time.Minute)
	c.connector.mu.Lock()
	defer c.connector.mu.Unlock()
	for key, e := range c.connector.tokens {
		if !now.Before(e.expires) {
			delete(c.connector.tokens, key)
		}
	}
	c.connector.tokens[k] = tokenEntry{env.Token, now.Add(ttl - margin)}
	return env.Token, nil
}
func (c client) api(ctx context.Context, path string, input, out any) error {
	token, err := c.token(ctx)
	if err != nil {
		return err
	}
	env, err := c.request(ctx, path, input, token)
	if env.Code == "1000" { // Explicit platform rejection before processing.
		c.connector.mu.Lock()
		if c.connector.tokens[c.tokenKey()].token == token {
			delete(c.connector.tokens, c.tokenKey())
		}
		c.connector.mu.Unlock()
		token, err = c.token(ctx)
		if err != nil {
			return err
		}
		env, err = c.request(ctx, path, input, token)
	}
	if err != nil {
		return err
	}
	if out != nil {
		return json.Unmarshal(env.Data, out)
	}
	return nil
}
func driveURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || u.Fragment != "" {
		return nil, errors.New("invalid WeLink cloud drive URL")
	}
	host := strings.ToLower(u.Hostname())
	// This exact host also appears in the application's UAT media reference.
	if host == "space.clouduat.welink.huawei.com" {
		return u, nil
	}
	for _, suffix := range []string{".welink.huaweicloud.com", ".welink.huaweispace.com"} {
		if strings.HasSuffix(host, suffix) {
			return u, nil
		}
	}
	return nil, errors.New("unrecognized WeLink cloud drive host")
}
