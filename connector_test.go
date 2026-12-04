package welink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/GuanceCloud/beak-agent-channel-welink/sdk"
	"image"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const testSecret = "robot-secret-123456"
const cloud = "https://space.welink.huaweicloud.com"

type transport func(*http.Request) (*http.Response, error)

func (fn transport) RoundTrip(req *http.Request) (*http.Response, error) { return fn(req) }

type platformFixture struct {
	t           *testing.T
	data        map[string][]byte
	sent        []outgoing
	tokens      int
	failSend    bool
	uploadCount int
}

func (p *platformFixture) roundTrip(r *http.Request) (*http.Response, error) {
	p.t.Helper()
	var reply any
	var raw []byte
	switch r.URL.Path {
	case "/api/auth/v2/tickets":
		in := p.input(r)
		if in["client_id"] != "bot" || in["client_secret"] != testSecret {
			p.t.Fatal("wrong ticket credentials")
		}
		p.tokens++
		reply = map[string]any{"code": "0", "access_token": "token", "expires_in": 3600}
	case "/api/clouddrive/v1/file/predownload/imrobot":
		in := p.input(r)
		name := strings.TrimPrefix(in["fileLink"].(string), cloud+"/share/")
		reply = ok(map[string]any{"downloadUrl": cloud + "/get/" + name, "size": len(p.data[name])})
	case "/api/clouddrive/v1/file/preupload":
		in := p.input(r)
		name := in["name"].(string)
		if in["md5"] == "" {
			p.t.Fatal("missing fingerprint")
		}
		reply = ok(map[string]any{"file_sn": name, "upload_url": cloud + "/put/" + name})
	case "/api/clouddrive/v1/links":
		in := p.input(r)
		if in["scope"] != "enterprise" || in["plain_access_code"] == "" {
			p.t.Fatal("invalid sharing scope or code")
		}
		reply = ok(map[string]any{"url": cloud + "/share/" + in["file_sn"].(string)})
	case "/api/applyrobot/v2/webhook/send":
		if p.failSend {
			return nil, errors.New("simulated transport failure")
		}
		if r.URL.Query().Get("channel") != "standard" {
			p.t.Fatal("missing standard channel")
		}
		in := p.input(r)
		if in["id"] != "bot" {
			p.t.Fatal("wrong bot ID")
		}
		body, err := decrypt(testSecret, in["encrypt"].(string))
		if err != nil {
			p.t.Fatal(err)
		}
		var msg outgoing
		if err = json.Unmarshal(body, &msg); err != nil {
			p.t.Fatal(err)
		}
		p.sent = append(p.sent, msg)
		reply = map[string]string{"code": "200", "message": "sucess"}
	default:
		switch {
		case strings.HasPrefix(r.URL.Path, "/get/"):
			raw = p.data[strings.TrimPrefix(r.URL.Path, "/get/")]
			if r.Method != "GET" || raw == nil {
				p.t.Fatal("unexpected download")
			}
		case strings.HasPrefix(r.URL.Path, "/put/"):
			file, info, err := r.FormFile("file")
			if err != nil {
				p.t.Fatal(err)
			}
			defer file.Close()
			content, err := io.ReadAll(file)
			if err != nil {
				p.t.Fatal(err)
			}
			if !bytes.Equal(content, p.data[info.Filename]) ||
				fmt.Sprint(len(content)) != r.URL.Query().Get("objectLength") {
				p.t.Fatal("incorrect upload bytes or length")
			}
			p.uploadCount++
			reply = map[string]string{"code": "OK"}
		default:
			p.t.Fatalf("unexpected URL %s", r.URL.Path)
		}
	}
	auth := r.Header.Get("x-wlk-Authorization")
	if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/auth/v2/tickets" {
		if auth != "token" {
			p.t.Fatal("API token missing")
		}
	} else if auth != "" {
		p.t.Fatal("application token forwarded outside API")
	}
	if reply != nil {
		var err error
		raw, err = json.Marshal(reply)
		if err != nil {
			p.t.Fatal(err)
		}
	}
	return &http.Response{
		StatusCode: 200,
		Body:       io.NopCloser(bytes.NewReader(raw)),
		Header:     make(http.Header),
	}, nil
}
func ok(data any) map[string]any { return map[string]any{"code": "0", "data": data} }

func TestRobotCredentialSchemaAndStoredAccounts(t *testing.T) {
	schema := NewConnector().CredentialSchema(context.Background())
	if len(schema.Properties) != 2 || !slices.Equal(schema.Required, []string{"bot_id", "bot_secret"}) ||
		!schema.Properties["bot_secret"].Secret {
		t.Fatal("expected exactly two required fields with a masked robot secret")
	}
	for _, tc := range []struct {
		name   string
		fields map[string]any
		want   credential
	}{
		{"robot", map[string]any{"bot_id": "bot", "bot_secret": testSecret},
			credential{"bot", testSecret, "bot", testSecret}},
		{"stored separate keys", map[string]any{"bot_id": "bot", "bot_secret": testSecret,
			"client_id": "app", "client_secret": "application-secret"},
			credential{"app", "application-secret", "bot", testSecret}},
		{"stored shared key", map[string]any{"bot_id": "bot", "client_id": "app", "client_secret": testSecret},
			credential{"app", testSecret, "bot", testSecret}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := readCredential(tc.fields)
			if err != nil || got != tc.want {
				t.Fatal("incorrect ticket or encryption credentials")
			}
		})
	}
	for _, fields := range []map[string]any{{"bot_id": "bot"}, {"bot_secret": testSecret}} {
		if _, err := readCredential(fields); err == nil {
			t.Fatal("accepted incomplete credentials")
		}
	}
}

func TestSendChecksTheBusinessCodeForEachEndpoint(t *testing.T) {
	for _, tc := range []struct {
		name, ticketCode, sendCode string
		wantCalls                  int
	}{
		{"send code returned by ticket endpoint", "200", "", 0},
		{"ticket code returned by send endpoint", "0", "0", 1},
		{"send rejected", "0", "403", 1},
		{"send code missing", "0", "", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := platformFixture{t: t}
			rt := p.runtime()
			sends := 0
			rt.HTTPClient.Transport = transport(func(r *http.Request) (*http.Response, error) {
				var body string
				switch r.URL.RequestURI() {
				case "/api/auth/v2/tickets":
					body = fmt.Sprintf(`{"code":%q,"access_token":"token","expires_in":3600}`, tc.ticketCode)
				case "/api/applyrobot/v2/webhook/send?channel=standard":
					sends++
					body = fmt.Sprintf(`{"code":%q,"message":"success","data":"success"}`, tc.sendCode)
				default:
					t.Fatalf("unexpected request path %q", r.URL.RequestURI())
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
			})
			_, err := NewConnector().Send(context.Background(), rt,
				sdk.OutboundMessage{ChatType: "group", ChatID: "group", Text: "test"})
			if err == nil || sends != tc.wantCalls {
				t.Fatalf("expected failed operation and %d sends, got err=%v sends=%d", tc.wantCalls, err, sends)
			}
		})
	}
}

func (p *platformFixture) input(r *http.Request) map[string]any {
	p.t.Helper()
	var in map[string]any
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		p.t.Fatal(err)
	}
	return in
}
func (p *platformFixture) runtime() sdk.Runtime {
	account := sdk.ChannelAccount{
		UUID:          "account",
		ChannelUUID:   "channel",
		WorkspaceUUID: "workspace",
		Platform:      Platform,
		Credential: map[string]any{
			"bot_id":     "bot",
			"bot_secret": testSecret,
		},
	}
	return sdk.Runtime{
		WorkspaceUUID: "workspace",
		Account:       account,
		HTTPClient:    &http.Client{Transport: transport(p.roundTrip)},
	}
}

type recorder struct {
	sdk.Gateway
	inbound sdk.InboundMessage
	session sdk.EnsureChatSessionRequest
	blobs   [][]byte
}

func (g *recorder) AgentParticipantID() string        { return "agent:bound" }
func (g *recorder) BridgeParticipantID(string) string { return "bridge:welink" }

func (g *recorder) EnsureChatSession(
	_ context.Context,
	req sdk.EnsureChatSessionRequest,
) (string, error) {
	g.session = req
	return "session", nil
}
func (g *recorder) CreateMessage(_ context.Context, req sdk.CreateMessageRequest) (string, error) {
	g.inbound = req.Metadata["inbound_message"].(sdk.InboundMessage)
	g.blobs = nil
	for _, a := range req.Attachments {
		data, err := os.ReadFile(a.Path)
		if err != nil {
			return "", err
		}
		g.blobs = append(g.blobs, data)
	}
	return "message", nil
}
func callbackBody(t *testing.T, msg callback) []byte {
	t.Helper()
	plain, err := json.Marshal(msg)
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := encrypt(testSecret, plain)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(envelope{Encrypt: cipher})
	if err != nil {
		t.Fatal(err)
	}
	return body
}
func TestEncryptedMediaCallbackAndRetryIdentity(t *testing.T) {
	c := NewConnector()
	p := platformFixture{
		t:    t,
		data: map[string][]byte{"p.png": {1, 2}, "notes.txt": []byte("notes")},
	}
	rt := p.runtime()
	g := &recorder{}
	rt.Gateway = g
	text := "read " + mediaStart + cloud + "/share/p.png|Img|2|p.png|0||md5:x" + mediaEnd + mediaStart + cloud + "/share/notes.txt|File|5|notes.txt|0||md5:y" + mediaEnd
	msg := callback{Body: text, AccountID: "employee", GroupID: "group", BotID: "bot"}
	invoke := func(body []byte) error {
		res, err := c.HandleWebhookRequest(
			context.Background(),
			rt,
			rt.Account,
			httptest.NewRequest("POST", "/", bytes.NewReader(body)),
		)
		if err == nil && res.StatusCode != 200 {
			t.Fatalf("unexpected HTTP %d", res.StatusCode)
		}
		return err
	}
	body := callbackBody(t, msg)
	if err := invoke(body); err != nil {
		t.Fatal(err)
	}
	if g.inbound.Text != "read" || g.inbound.ChatID != "group" || !g.inbound.MentionedMe ||
		g.inbound.SenderID != "employee" ||
		g.inbound.MessageID != "" ||
		g.session.AccountUUID != "account" ||
		g.session.AgentParticipantID != "agent:bound" {
		t.Fatalf("incorrect inbound route: %+v", g.inbound)
	}
	if len(g.blobs) != 2 || !bytes.Equal(g.blobs[0], []byte{1, 2}) ||
		string(g.blobs[1]) != "notes" {
		t.Fatal("missing inbound media bytes")
	}
	for _, a := range g.inbound.Attachments {
		if _, err := os.Stat(a.Path); !os.IsNotExist(err) {
			t.Fatal("temporary file not cleaned up")
		}
	}
	key := g.inbound.DedupeKey
	if err := invoke(body); err != nil || g.inbound.DedupeKey != key {
		t.Fatalf("retry identity: %v", err)
	}
	if err := invoke(callbackBody(t, msg)); err != nil || g.inbound.DedupeKey == key {
		t.Fatalf("independent message identity: %v", err)
	}
	msg.GroupID = ""
	msg.Body = "same question"
	if err := invoke(
		callbackBody(t, msg),
	); err != nil || g.inbound.ChatID != "employee" || g.inbound.ChatType != "direct" ||
		g.inbound.MentionedMe {
		t.Fatal("bad direct route", err)
	}
	msg.BotID = "other"
	var web *sdk.WebhookError
	if err := invoke(callbackBody(t, msg)); !errors.As(err, &web) || web.StatusCode != 403 {
		t.Fatalf("wrong bot accepted: %v", err)
	}
	if err := invoke(
		[]byte(`{"encrypt":"invalid"}`),
	); !errors.As(err, &web) ||
		web.StatusCode != 401 {
		t.Fatalf("invalid ciphertext accepted: %v", err)
	}
}

func TestRepliesUploadFilesAndMixTextWithImages(t *testing.T) {
	var img bytes.Buffer
	if err := png.Encode(&img, image.NewRGBA(image.Rect(0, 0, 3, 2))); err != nil {
		t.Fatal(err)
	}
	p := platformFixture{
		t:    t,
		data: map[string][]byte{"p.png": img.Bytes(), "report.txt": []byte("report")},
	}
	rt := p.runtime()
	c := NewConnector()
	dir := t.TempDir()
	attachments := []sdk.MediaAttachment{}
	for _, name := range []string{"p.png", "report.txt"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, p.data[name], 0600); err != nil {
			t.Fatal(err)
		}
		kind := "file"
		if name == "p.png" {
			kind = "image"
		}
		attachments = append(
			attachments,
			sdk.MediaAttachment{ID: name, Kind: kind, Source: "path", FileName: name, Path: path},
		)
	}
	ctx := context.Background()
	req := sdk.OutboundMessage{
		ChatType:    "group",
		ChatID:      "group",
		Text:        "见图",
		Attachments: attachments,
	}
	result, err := c.Send(ctx, rt, req)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.AttachmentResults) != 2 || len(p.sent) != 2 || p.uploadCount != 2 {
		t.Fatal("wrong number of deliveries")
	}
	mixed, file := p.sent[0], p.sent[1]
	if mixed.MessageType != "graphic_text" || mixed.Target != 0 || mixed.Group != "group" ||
		mixed.User != "" ||
		!strings.HasPrefix(mixed.Content.Text, "见图"+mediaStart) ||
		!strings.Contains(mixed.Content.Text, "|0|3;2;") {
		t.Fatalf("invalid mixed group reply: %+v", mixed)
	}
	if file.MessageType != "file" || !strings.Contains(file.Content.Text, "|File|6|report.txt|") {
		t.Fatal("invalid file reply")
	}
	req.ChatType = "direct"
	req.ChatID = "employee"
	req.Text = ""
	req.Attachments = attachments[:1]
	if _, err = c.Send(ctx, rt, req); err != nil {
		t.Fatal(err)
	}
	direct := p.sent[2]
	if direct.MessageType != "graphic" || direct.Target != 1 || direct.User != "employee" ||
		direct.Group != "" {
		t.Fatal("invalid direct image reply")
	}
	req.Attachments = nil
	req.Text = "text"
	if _, err = c.Send(ctx, rt, req); err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, m := range p.sent {
		if len(m.UUID) != 32 || ids[m.UUID] ||
			time.Since(time.UnixMilli(m.Timestamp)) > time.Minute {
			t.Fatal("invalid request identity or timestamp")
		}
		ids[m.UUID] = true
	}
	if p.tokens != 1 || p.sent[3].MessageType != "text" {
		t.Fatal("token cache or text reply failed")
	}
	p.failSend = true
	if _, err = c.Send(ctx, rt, req); err == nil {
		t.Fatal("failed send was acknowledged")
	}
}
