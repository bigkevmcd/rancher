package client

const (
	OIDCClientNotificationWebhookType            = "oidcClientNotificationWebhook"
	OIDCClientNotificationWebhookFieldFormat     = "format"
	OIDCClientNotificationWebhookFieldSecretName = "secretName"
	OIDCClientNotificationWebhookFieldURL        = "url"
)

type OIDCClientNotificationWebhook struct {
	Format     string `json:"format,omitempty" yaml:"format,omitempty"`
	SecretName string `json:"secretName,omitempty" yaml:"secretName,omitempty"`
	URL        string `json:"url,omitempty" yaml:"url,omitempty"`
}
