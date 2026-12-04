package welink

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/GuanceCloud/beak-agent-channel-welink/sdk"
	"io"
	"net/http"
	"os"
	"strings"
)

type envelope struct {
	ID      string `json:"id,omitempty"`
	Encrypt string `json:"encrypt"`
}
type callback struct {
	Body      string `json:"messageBody"`
	AccountID string `json:"accountId"`
	GroupID   string `json:"groupId"`
	BotID     string `json:"id"`
}

func (c *Connector) HandleWebhookRequest(
	ctx context.Context,
	rt sdk.Runtime,
	account sdk.ChannelAccount,
	req *http.Request,
) (*sdk.WebhookResponse, error) {
	if req.Method != http.MethodPost {
		return nil, &sdk.WebhookError{StatusCode: 405, Code: "method_not_allowed"}
	}
	cred, err := readCredential(account.Credential)
	if err != nil {
		return nil, err
	}
	const maxBody = 256 << 10
	body, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBody {
		return nil, &sdk.WebhookError{StatusCode: 413, Code: "callback_too_large"}
	}
	var env envelope
	if json.Unmarshal(body, &env) != nil || env.Encrypt == "" {
		return nil, &sdk.WebhookError{StatusCode: 400, Code: "invalid_envelope"}
	}
	plain, err := decrypt(cred.BotSecret, env.Encrypt)
	if err != nil {
		return nil, &sdk.WebhookError{StatusCode: 401, Code: "invalid_ciphertext", Err: err}
	}
	var msg callback
	if json.Unmarshal(plain, &msg) != nil || strings.TrimSpace(msg.AccountID) == "" {
		return nil, &sdk.WebhookError{StatusCode: 400, Code: "invalid_message"}
	}
	if msg.BotID != cred.BotID {
		return nil, &sdk.WebhookError{StatusCode: 403, Code: "bot_id_mismatch"}
	}
	text, refs, err := parseMedia(msg.Body)
	if err != nil {
		return nil, &sdk.WebhookError{StatusCode: 400, Code: "invalid_media", Err: err}
	}
	if strings.TrimSpace(text) == "" && len(refs) == 0 {
		return nil, &sdk.WebhookError{StatusCode: 400, Code: "empty_message"}
	}
	if rt.Gateway == nil {
		return nil, errors.New("WeLink gateway is required")
	}
	chatType, chatID := sdk.ChatTypeDirect, msg.AccountID
	if msg.GroupID != "" {
		chatType, chatID = sdk.ChatTypeGroup, msg.GroupID
	}
	// An event ID is absent from the documented callback. Only exact re-deliveries
	// share a ciphertext; independent questions use a fresh authenticated IV.
	digest := sha256.Sum256([]byte(account.UUID + "\x00" + env.Encrypt))
	inbound := sdk.InboundMessage{
		WorkspaceUUID: account.WorkspaceUUID,
		Platform:      Platform,
		AccountUUID:   account.UUID,
		ChannelUUID:   account.ChannelUUID,
		ChatType:      chatType,
		ChatID:        chatID,
		SenderID:      msg.AccountID,
		Text:          text,
		MentionedMe:   chatType == sdk.ChatTypeGroup,
		DedupeKey:     Platform + ":" + hex.EncodeToString(digest[:]),
	}
	if len(refs) > 0 {
		dir, err := os.MkdirTemp("", "welink-inbound-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(dir)
		cl := c.client(rt.HTTPClient, cred)
		for _, ref := range refs {
			attachment, err := cl.download(ctx, ref, dir)
			if err != nil {
				return nil, err
			}
			inbound.Attachments = append(inbound.Attachments, attachment)
		}
	}
	session, err := rt.Gateway.EnsureChatSession(
		ctx,
		sdk.EnsureChatSessionRequest{
			WorkspaceUUID:       account.WorkspaceUUID,
			Platform:            Platform,
			AccountUUID:         account.UUID,
			ChatType:            chatType,
			ChatID:              chatID,
			SenderID:            msg.AccountID,
			AgentParticipantID:  rt.Gateway.AgentParticipantID(),
			BridgeParticipantID: rt.Gateway.BridgeParticipantID(Platform),
		},
	)
	if err != nil {
		return nil, err
	}
	_, err = rt.Gateway.CreateMessage(
		ctx,
		sdk.CreateMessageRequest{
			WorkspaceUUID: account.WorkspaceUUID,
			SessionUUID:   session,
			SenderID:      sdk.IMPersonParticipantID(Platform, chatType, chatID, msg.AccountID),
			Content:       text,
			DedupeKey:     inbound.DedupeKey,
			Attachments:   inbound.Attachments,
			Metadata:      map[string]any{"inbound_message": inbound},
		},
	)
	if err != nil {
		return nil, err
	}
	return &sdk.WebhookResponse{
		StatusCode: http.StatusOK,
		Headers:    map[string]string{"Content-Type": "application/json"},
		Body:       []byte(`{"status":0,"errMsg":"ok"}`),
	}, nil
}
