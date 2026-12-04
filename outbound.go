package welink

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/GuanceCloud/beak-agent-channel-welink/sdk"
	"strings"
	"time"
	"unicode/utf16"
)

const maxTextUnits = 10000

type messagePart struct {
	kind, body  string
	attachments []int
}
type outgoing struct {
	MessageType string `json:"messageType"`
	Content     struct {
		Text string `json:"text"`
	} `json:"content"`
	Timestamp int64  `json:"timeStamp"`
	UUID      string `json:"uuid"`
	Target    int    `json:"targetType"`
	Group     string `json:"groupId,omitempty"`
	User      string `json:"toAccount,omitempty"`
}

func textParts(s string) []messagePart {
	var parts []messagePart
	start, units := 0, 0
	for i, r := range s {
		n := utf16.RuneLen(r)
		if units+n > maxTextUnits {
			parts = append(parts, messagePart{kind: "text", body: s[start:i]})
			start = i
			units = 0
		}
		units += n
	}
	if start < len(s) {
		parts = append(parts, messagePart{kind: "text", body: s[start:]})
	}
	return parts
}

func (c client) prepare(ctx context.Context, req sdk.OutboundMessage) ([]messagePart, error) {
	if len(req.Attachments) > maxAttachments {
		return nil, errors.New("too many WeLink attachments")
	}
	parts := textParts(req.Text)
	for i, a := range req.Attachments {
		descriptor, err := c.upload(ctx, a)
		if err != nil {
			return nil, fmt.Errorf("prepare WeLink attachment %d: %w", i+1, err)
		}
		if len(utf16.Encode([]rune(descriptor))) > maxTextUnits {
			return nil, errors.New("WeLink media descriptor exceeds the message limit")
		}
		kind := "file"
		if a.Kind == sdk.MediaKindImage {
			kind = "graphic"
			if n := len(parts); n > 0 {
				p := &parts[n-1]
				if (p.kind == "text" || p.kind == "graphic_text") &&
					len(
						utf16.Encode([]rune(p.body)),
					)+len(
						utf16.Encode([]rune(descriptor)),
					) <= maxTextUnits {
					p.kind = "graphic_text"
					p.body += descriptor
					p.attachments = append(p.attachments, i)
					continue
				}
			}
		}
		parts = append(parts, messagePart{kind: kind, body: descriptor, attachments: []int{i}})
	}
	if len(parts) == 0 {
		return nil, errors.New("empty WeLink reply")
	}
	return parts, nil
}

func (c client) sendPart(ctx context.Context, chatType, chatID string, part messagePart) error {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80
	msg := outgoing{
		MessageType: part.kind,
		Timestamp:   time.Now().UnixMilli(),
		UUID:        hex.EncodeToString(id[:]),
	}
	msg.Content.Text = part.body
	if chatType == sdk.ChatTypeGroup {
		msg.Group = chatID
	} else {
		msg.Target = 1
		msg.User = chatID
	}
	plain, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	encrypted, err := encrypt(c.credential.BotSecret, plain)
	if err != nil {
		return err
	}
	return c.api(
		ctx,
		sendPath,
		envelope{ID: c.credential.BotID, Encrypt: encrypted},
		nil,
	)
}

func (c *Connector) Send(
	ctx context.Context,
	rt sdk.Runtime,
	req sdk.OutboundMessage,
) (*sdk.SendResult, error) {
	if req.ChatType != sdk.ChatTypeDirect && req.ChatType != sdk.ChatTypeGroup ||
		strings.TrimSpace(req.ChatID) == "" ||
		strings.Contains(req.ChatID, ",") {
		return nil, errors.New("WeLink reply requires one chat recipient")
	}
	cred, err := readCredential(rt.Account.Credential)
	if err != nil {
		return nil, err
	}
	cl := c.client(rt.HTTPClient, cred)
	parts, err := cl.prepare(ctx, req)
	if err != nil {
		return nil, err
	}
	result := &sdk.SendResult{Platform: Platform, AccountUUID: rt.Account.UUID}
	for i, p := range parts {
		if err = cl.sendPart(ctx, req.ChatType, req.ChatID, p); err != nil {
			return result, fmt.Errorf("WeLink confirmed %d of %d parts: %w", i, len(parts), err)
		}
		for _, idx := range p.attachments {
			a := req.Attachments[idx]
			result.AttachmentResults = append(
				result.AttachmentResults,
				sdk.AttachmentSendResult{
					Kind:         a.Kind,
					AttachmentID: a.ID,
					Status:       sdk.AttachmentStatusSent,
				},
			)
		}
	}
	return result, nil
}
