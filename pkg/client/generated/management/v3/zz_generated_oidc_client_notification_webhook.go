package client

const (
	OIDCClientNotificationWebhookType            = "oidcClientNotificationWebhook"
	OIDCClientNotificationWebhookFieldSecretName = "secretName"
	OIDCClientNotificationWebhookFieldURL        = "url"
)

type OIDCClientNotificationWebhook struct {
	SecretName string `json:"secretName,omitempty" yaml:"secretName,omitempty"`
	URL        string `json:"url,omitempty" yaml:"url,omitempty"`
}
