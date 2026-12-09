// +k8s:deepcopy-gen=package
// +groupName=management.cattle.io
package v3

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// +genclient
// +genclient:nonNamespaced
// +kubebuilder:subresource:status
// +kubebuilder:printcolumn:name="Client ID",type="string",JSONPath=".status.clientID"
// +kubebuilder:printcolumn:name="Token Expiration",type="integer",JSONPath=".spec.tokenExpirationSeconds"
// +kubebuilder:printcolumn:name="RefreshToken Expiration",type="integer",JSONPath=".spec.refreshTokenExpirationSeconds"
// +k8s:deepcopy-gen:interfaces=k8s.io/apimachinery/pkg/runtime.Object
// +kubebuilder:resource:scope=Cluster

type OIDCClient struct {
	metav1.TypeMeta `json:",inline"`

	// Standard object metadata; More info: https://git.k8s.io/community/contributors/devel/sig-architecture/api-conventions.md#metadata.
	// +optional
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// Spec is the specification of the desired configuration for the oidc client.
	// +optional
	Spec OIDCClientSpec `json:"spec,omitempty"`

	// Status is the most recently observed status of the oidc client.
	// +optional
	Status OIDCClientStatus `json:"status,omitempty"`
}

// OIDCClientSecretStatus represent the observed status of a client secret.
type OIDCClientSecretStatus struct {
	// LastUsedAt represent when this client secret was used.
	LastUsedAt string `json:"lastUsedAt,omitempty"`
	// CreatedAt represents when this client secret was created.
	CreatedAt string `json:"createdAt,omitempty"`
	// LastFiveCharacters are the 5 last characters of the client secret
	LastFiveCharacters string `json:"lastFiveCharacters,omitempty"`
}

// OIDCClientStatus represents the most recently observed status of the oidc client.
type OIDCClientStatus struct {
	// ClientID represents the ID of the client
	ClientID string `json:"clientID,omitempty"`
	// ClientSecrets represents the observed status of the client secrets
	ClientSecrets map[string]OIDCClientSecretStatus `json:"clientSecrets,omitempty"`
}

// OIDCClient is a description of the oidc client.
type OIDCClientSpec struct {
	// Description provides additional context about the OIDC client.
	// +optional
	Description string `json:"description,omitempty"`
	// RedirectURIs defines the allowed redirect URIs for the OIDC client.
	// These URIs must be registered and used during the authentication flow.
	// +optional
	RedirectURIs []string `json:"redirectURIs"`
	// TokenExpirationSeconds specifies the duration (in seconds) before
	// an access token and ID token expire.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=3600
	TokenExpirationSeconds int64 `json:"tokenExpirationSeconds"`
	// RefreshTokenExpirationSeconds defines how long (in seconds)
	// a refresh token remains valid before expiration.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=86400
	RefreshTokenExpirationSeconds int64 `json:"refreshTokenExpirationSeconds"`

	// Scopes is the list of scopes allowed for this client.
	//
	// If configured, the client will only be able to request these scopes.
	//
	// +optional
	Scopes []string `json:"scopes"`

	// Backchannel enables the client for Client-Initiated Backchannel Authentication (CIBA),
	// by which an agent asks a user to approve access for it, and receives an agent token once
	// the user approved. Without it the client can't make backchannel requests.
	//
	// +optional
	Backchannel *OIDCClientBackchannel `json:"backchannel,omitempty"`
}

// OIDCClientBackchannel configures Client-Initiated Backchannel Authentication for a client.
type OIDCClientBackchannel struct {
	// AgentName identifies the agent in audit records and must be a valid DNS label. It defaults
	// to the name of the client.
	// +optional
	AgentName string `json:"agentName,omitempty"`
	// Scopes are the scopes the client may request. A scope is a name for a set of rules, which
	// limit the agent token issued if the user approves. The user sees the names and the rules
	// when asked to approve.
	// +kubebuilder:validation:MinItems=1
	Scopes []OIDCClientBackchannelScope `json:"scopes"`
	// TokenExpirationSeconds is the lifetime of the agent tokens issued. It is limited by the
	// agent-token-max-ttl-minutes setting.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:default=3600
	// +optional
	TokenExpirationSeconds int64 `json:"tokenExpirationSeconds,omitempty"`
	// RequestExpirationSeconds is how long a user has to approve a request, unless the client asks
	// for less. It can't be more than 600.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=600
	// +kubebuilder:default=120
	// +optional
	RequestExpirationSeconds int64 `json:"requestExpirationSeconds,omitempty"`
	// Notification tells an external service about each new request, so that it can alert the user
	// who is asked to approve it. It is only a notification: the user still approves in Rancher.
	// +optional
	Notification *OIDCClientBackchannelNotification `json:"notification,omitempty"`
}

// OIDCClientBackchannelNotification configures how the approver of a backchannel request is notified.
type OIDCClientBackchannelNotification struct {
	// Webhook is the service which Rancher sends each new request to.
	Webhook OIDCClientNotificationWebhook `json:"webhook"`
	// FailurePolicy is what happens to a request when the first attempt to notify fails. With Continue,
	// the request is kept and Rancher keeps trying until it expires. With Fail, the request is refused
	// with a server error, so that the agent doesn't wait for an approver who was not told.
	// +kubebuilder:validation:Enum=Continue;Fail
	// +kubebuilder:default=Continue
	// +optional
	FailurePolicy string `json:"failurePolicy,omitempty"`
}

// OIDCClientNotificationWebhook is a service which receives a JSON POST for each new request.
// +kubebuilder:validation:XValidation:rule="self.format == 'Keycloak' || has(self.secretName)",message="secretName is required unless the format is Keycloak"
type OIDCClientNotificationWebhook struct {
	// URL is where the notification is sent. It must be https. Rancher refuses to connect to loopback,
	// link-local and unspecified addresses, and doesn't follow redirects.
	// +kubebuilder:validation:Pattern=`^https://.+`
	URL string `json:"url"`
	// Format is what is sent. With Rancher, the default, it is Rancher's own notification, signed with
	// the key of SecretName. It is only a notification: the user approves in Rancher. With Keycloak, it
	// is what Keycloak sends to its HTTP Authentication Channel: a bearer token, which the receiver
	// sends back to Rancher to approve or deny, and a flat body. Anyone who holds that token can decide
	// the request, so the receiver must be trusted with it. The user can still approve in Rancher: the
	// first decision is the one which counts.
	// +kubebuilder:validation:Enum=Rancher;Keycloak
	// +kubebuilder:default=Rancher
	// +optional
	Format string `json:"format,omitempty"`
	// SecretName is the name of a Secret in the cattle-oidc-client-secrets namespace which holds the key
	// the notifications are signed with (HMAC-SHA256), in the key "hmac-key". The Secret must have the
	// label cattle.io/oidc-notification set to "true". It is not used, and not required, with the
	// Keycloak format.
	// +optional
	SecretName string `json:"secretName,omitempty"`
}

const (
	// NotificationFormatRancher is Rancher's own signed notification.
	NotificationFormatRancher = "Rancher"
	// NotificationFormatKeycloak is the request of Keycloak's HTTP Authentication Channel.
	NotificationFormatKeycloak = "Keycloak"
)

const (
	// NotificationFailurePolicyContinue keeps a request whose first notification failed.
	NotificationFailurePolicyContinue = "Continue"
	// NotificationFailurePolicyFail refuses a request whose first notification failed.
	NotificationFailurePolicyFail = "Fail"
)

// OIDCClientBackchannelScope names a set of rules for backchannel requests.
type OIDCClientBackchannelScope struct {
	// Name is the scope as requested, e.g. "read-deployments". It must not contain spaces.
	// +kubebuilder:validation:Pattern=`^[^\s]+$`
	Name string `json:"name"`
	// Description is shown to the user who approves.
	// +optional
	Description string `json:"description,omitempty"`
	// Rules limit the agent token, see AgentRule.
	// +kubebuilder:validation:MinItems=1
	Rules []AgentRule `json:"rules"`
}

// AgentRule is a restricted form of an RBAC policy rule, which limits what an agent may do. Resource
// names and non-resource URLs are not supported.
type AgentRule struct {
	// Verbs is the list of allowed verbs, e.g. get, list, watch, create, update, patch, delete.
	// "*" matches all verbs.
	// +kubebuilder:validation:MinItems=1
	Verbs []string `json:"verbs"`
	// APIGroups is the list of API groups of the allowed resources. The empty string is the core
	// group. "*" matches all groups.
	// +kubebuilder:validation:MinItems=1
	APIGroups []string `json:"apiGroups"`
	// Resources is the list of allowed resources, optionally with a subresource such as "pods/log".
	// "*" matches all resources.
	// +kubebuilder:validation:MinItems=1
	Resources []string `json:"resources"`
}
