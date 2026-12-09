package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/mail"
	"slices"
	"strings"
	"time"

	v3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	corecontrollers "github.com/rancher/wrangler/v3/pkg/generated/controllers/core/v1"
)

// Keycloak-compatible notifications. A client whose webhook has the Keycloak format is sent what
// Keycloak sends to the HTTP Authentication Channel of a CIBA request, so that a service written for
// that channel, such as one which asks for approval in Slack, can be used as it is. The core of it is in
// this file and has no I/O: the body of the request. The bearer token and the callback which takes the
// decision are in ciba_keycloak_approval.go.

// keycloakChannelRequest is the body Keycloak posts to an authentication channel. Only the fields
// which are known to the receivers are set.
type keycloakChannelRequest struct {
	// LoginHint is the username of the user asked to approve. It is empty for an unresolved request, so
	// that the receiver has nobody to send it to.
	LoginHint         string `json:"login_hint"`
	Scope             string `json:"scope"`
	BindingMessage    string `json:"binding_message,omitempty"`
	IsConsentRequired bool   `json:"is_consent_required"`
}

// newKeycloakChannelRequest describes a notification in the form of Keycloak's channel request.
func newKeycloakChannelRequest(n Notification) keycloakChannelRequest {
	return keycloakChannelRequest{
		LoginHint:      loginHint(n.Subject),
		Scope:          strings.Join(n.Scopes, " "),
		BindingMessage: n.BindingMessage,
	}
}

// loginHint is how the receiver is told which user is asked: by the email address of the user if it is
// known, so that a receiver which looks users up by email, as Slack can, finds them, and else by
// username, or by ID for a user who has neither, such as one of an external provider.
func loginHint(s NotificationSubject) string {
	return cmpFirst(s.Contact, s.Username, s.ID)
}

// cmpFirst returns the first of its arguments which isn't empty.
func cmpFirst(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// contactHint returns the email address of a user from the extra attributes their auth providers
// stored (UserAttribute.ExtraByProvider), or the empty string. A value of the "email" key is used
// first, as SCIM stores one. Otherwise it is a "username" which is an email address, as it is for
// providers which log users in by email. Providers are searched by name, so that the answer for a
// user with several does not change from one call to the next.
func contactHint(extra map[string]map[string][]string) string {
	providers := make([]string, 0, len(extra))
	for provider := range extra {
		providers = append(providers, provider)
	}
	slices.Sort(providers)
	for _, key := range []string{"email", "username"} {
		for _, provider := range providers {
			for _, v := range extra[provider][key] {
				if isEmailAddress(v) {
					return v
				}
			}
		}
	}
	return ""
}

// isEmailAddress reports whether s is a bare email address: not a name with an address in angle
// brackets, which mail.ParseAddress accepts.
func isEmailAddress(s string) bool {
	a, err := mail.ParseAddress(s)
	return err == nil && a.Address == s
}

// keycloakNotifier is the notifier of the Keycloak format: what Keycloak posts to its authentication
// channel, with a bearer token with which the receiver decides the request (see approvalTokens). That
// is more than the other format lets the receiver do, which is why the format is a choice of the
// client. Any 2xx status is delivered, as with the other format.
type keycloakNotifier struct {
	url    string
	tokens approvalTokens
	client *http.Client
}

// Notify posts the request of the channel. The error holds no token.
func (k *keycloakNotifier) Notify(ctx context.Context, n Notification) error {
	// Before a token is made, which isn't made for a URL which will be refused.
	if err := checkWebhookURL(k.url); err != nil {
		return err
	}
	body, err := json.Marshal(newKeycloakChannelRequest(n))
	if err != nil {
		return errors.New("the notification can't be encoded")
	}
	token, err := k.tokens.issue(n)
	if err != nil {
		return errors.New("the approval token can't be made")
	}
	return postWebhook(ctx, k.client, k.url, body, map[string]string{
		"Authorization":   "Bearer " + token,
		"Idempotency-Key": n.ID,
	})
}

// notifierFactoryFor returns the notifierFactory of the provider: a client whose webhook has the
// Keycloak format gets a keycloakNotifier, which needs no Secret, and any other gets what
// webhookNotifierFor makes.
func notifierFactoryFor(secrets corecontrollers.SecretCache, client *http.Client, now func() time.Time, tokens approvalTokens) notifierFactory {
	rancherFormat := webhookNotifierFor(secrets, client, now)
	return func(c *v3.OIDCClient) (notifier, error) {
		webhook := notificationWebhook(c)
		if webhook != nil && webhook.Format == v3.NotificationFormatKeycloak {
			return &keycloakNotifier{url: webhook.URL, tokens: tokens, client: client}, nil
		}
		return rancherFormat(c)
	}
}
