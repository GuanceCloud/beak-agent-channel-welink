package welink

import (
	"context"
	"errors"
	"maps"

	"github.com/GuanceCloud/beak-agent-channel-welink/sdk"
)

const Platform = "welink"

var _ sdk.Connector = (*Connector)(nil)

func (*Connector) Metadata() sdk.ConnectorMetadata {
	return sdk.ConnectorMetadata{
		ID:       Platform,
		Platform: Platform,
		Label:    "WeLink",
		Capabilities: sdk.Capabilities{
			LoginModes: []string{
				sdk.LoginModeCredential,
			},
			Text:                true,
			Media:               true,
			MediaKinds:          []string{sdk.MediaKindImage, sdk.MediaKindFile},
			GroupChat:           true,
			DirectChat:          true,
			Webhook:             true,
			WebhookRegistration: sdk.WebhookRegistrationManual,
		},
	}
}
func (*Connector) CredentialSchema(context.Context) sdk.CredentialSchema {
	return sdk.CredentialSchema{
		Type:       "object",
		LoginModes: []string{sdk.LoginModeCredential},
		Required:   []string{"bot_id", "bot_secret"},
		Properties: map[string]sdk.CredentialField{
			"bot_id": {
				Type:  "string",
				Title: "Robot ID",
			},
			"bot_secret": {
				Type:        "string",
				Title:       "Robot secret",
				Description: "Client secret from the WeLink robot's basic information",
				Secret:      true,
			},
		},
	}
}

func (c *Connector) ValidateCredential(
	ctx context.Context,
	req sdk.CredentialValidationRequest,
) (*sdk.CredentialValidationResult, error) {
	cred, err := readCredential(req.Credential)
	if err != nil {
		return nil, err
	}
	if _, err = c.client(req.Runtime.HTTPClient, cred).token(ctx); err != nil {
		return nil, err
	}
	values := maps.Clone(req.Credential)
	values["account_id"] = cred.BotID
	return &sdk.CredentialValidationResult{
		Valid:       true,
		AccountKey:  cred.BotID,
		DisplayName: cred.BotID,
		Credential:  values,
		State: map[string]any{
			"bot_identity": map[string]string{"id": cred.BotID, "id_type": "bot_id"},
		},
		Metadata: map[string]any{"platform": Platform},
	}, nil
}
func (*Connector) StartLogin(context.Context, sdk.LoginStartRequest) (*sdk.LoginChallenge, error) {
	return nil, errors.New("WeLink uses robot credentials")
}
func (*Connector) PollLogin(context.Context, sdk.LoginPollRequest) (*sdk.LoginStatus, error) {
	return nil, errors.New("WeLink uses robot credentials")
}
func (*Connector) Start(_ context.Context, rt sdk.Runtime) error {
	_, err := readCredential(rt.Account.Credential)
	return err
}

func (*Connector) Acknowledge(
	_ context.Context,
	_ sdk.Runtime,
	req sdk.OutboundAck,
) (*sdk.AckResult, error) {
	return &sdk.AckResult{
		Platform:    Platform,
		AccountUUID: req.AccountUUID,
		Status:      "unsupported",
	}, nil
}
func (*Connector) Stop(context.Context, sdk.ChannelAccount) error { return nil }
