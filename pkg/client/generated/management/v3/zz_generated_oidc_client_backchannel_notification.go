package client

const (
	OIDCClientBackchannelNotificationType               = "oidcClientBackchannelNotification"
	OIDCClientBackchannelNotificationFieldFailurePolicy = "failurePolicy"
	OIDCClientBackchannelNotificationFieldWebhook       = "webhook"
)

type OIDCClientBackchannelNotification struct {
	FailurePolicy string                         `json:"failurePolicy,omitempty" yaml:"failurePolicy,omitempty"`
	Webhook       *OIDCClientNotificationWebhook `json:"webhook,omitempty" yaml:"webhook,omitempty"`
}
