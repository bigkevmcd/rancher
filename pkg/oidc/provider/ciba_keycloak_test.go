package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	v3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	"github.com/rancher/wrangler/v3/pkg/generic/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	corev1 "k8s.io/api/core/v1"
)

func TestKeycloakChannelRequest(t *testing.T) {
	n := Notification{
		ID:             "req-1",
		Subject:        NotificationSubject{ID: "u-abc", Username: "alice"},
		Scopes:         []string{"read-pods", "read-clusters"},
		BindingMessage: "scale the web deployment",
	}

	body, err := json.Marshal(newKeycloakChannelRequest(n))
	require.NoError(t, err)

	var got map[string]any
	require.NoError(t, json.Unmarshal(body, &got))
	assert.Equal(t, map[string]any{
		"login_hint":          "alice",
		"scope":               "read-pods read-clusters",
		"binding_message":     "scale the web deployment",
		"is_consent_required": false,
	}, got)
}

func TestKeycloakChannelRequestOmitsEmptyBindingMessage(t *testing.T) {
	n := Notification{Subject: NotificationSubject{Username: "alice"}, Scopes: []string{"read-pods"}}

	body, err := json.Marshal(newKeycloakChannelRequest(n))
	require.NoError(t, err)

	assert.NotContains(t, string(body), "binding_message")
}

func TestKeycloakChannelRequestUnresolvedHasNoLoginHint(t *testing.T) {
	n := Notification{Unresolved: true, Scopes: []string{"read-pods"}}

	req := newKeycloakChannelRequest(n)

	assert.Empty(t, req.LoginHint, "a receiver must have nobody to send an unresolved request to")
}

func TestKeycloakChannelRequestFallsBackToUserID(t *testing.T) {
	n := Notification{Subject: NotificationSubject{ID: "u-yhxsfgxo3f"}, Scopes: []string{"read-pods"}}

	req := newKeycloakChannelRequest(n)

	assert.Equal(t, "u-yhxsfgxo3f", req.LoginHint, "a user with no username, such as one of an external provider, is named by ID")
}

func TestContactHintPrefersAnEmailAttribute(t *testing.T) {
	extra := map[string]map[string][]string{
		"keycloakoidc": {"username": {"alice"}, "email": {"alice@example.com"}},
	}

	assert.Equal(t, "alice@example.com", contactHint(extra))
}

func TestContactHintUsesAnEmailLookingUsername(t *testing.T) {
	extra := map[string]map[string][]string{
		"keycloakoidc": {"username": {"alice@example.com"}, "principalid": {"keycloakoidc_user://abc"}},
	}

	assert.Equal(t, "alice@example.com", contactHint(extra))
}

func TestContactHintIsEmptyWithoutAnEmail(t *testing.T) {
	extra := map[string]map[string][]string{
		"openldap": {"username": {"alice"}},
	}

	assert.Empty(t, contactHint(extra))
	assert.Empty(t, contactHint(nil))
}

func TestContactHintIsStableAcrossProviders(t *testing.T) {
	extra := map[string]map[string][]string{
		"github":       {"username": {"b@example.com"}},
		"keycloakoidc": {"username": {"a@example.com"}},
	}

	for range 20 {
		assert.Equal(t, "b@example.com", contactHint(extra), "the first provider by name wins, not the first of a map")
	}
}

// keycloakNotifier returns a notifier of the receiver, which signs its tokens with a key of the test.
func (rc *receiver) keycloakNotifier(t *testing.T, path string) (*keycloakNotifier, approvalTokens) {
	t.Helper()
	tokens, _ := newApprovalTestTokens(t, notificationNow)
	pool := x509.NewCertPool()
	pool.AddCert(rc.srv.Certificate())
	return &keycloakNotifier{
		url:    rc.srv.URL + path,
		tokens: tokens,
		client: newWebhookHTTPClient(nil, &tls.Config{RootCAs: pool}),
	}, tokens
}

func TestKeycloakNotifierSendsAChannelRequestWithAnApprovalToken(t *testing.T) {
	rc := newReceiver(t)
	notifier, tokens := rc.keycloakNotifier(t, "/authenticate")
	n := testNotification()

	require.NoError(t, notifier.Notify(context.Background(), n))

	assert.Equal(t, int32(1), rc.hits.Load())
	assert.Equal(t, "application/json", rc.headers.Get("Content-Type"))
	assert.Equal(t, n.ID, rc.headers.Get("Idempotency-Key"))
	assert.Empty(t, rc.headers.Get("X-Rancher-Signature"), "the bearer token is what authenticates, not an HMAC")

	bearer, ok := strings.CutPrefix(rc.headers.Get("Authorization"), "Bearer ")
	require.True(t, ok)
	grant, err := tokens.verify(bearer)
	require.NoError(t, err)
	assert.Equal(t, n.ID, grant.RequestID)
	assert.Equal(t, n.Subject.ID, grant.UserID)

	var got map[string]any
	require.NoError(t, json.Unmarshal(rc.body, &got))
	assert.Equal(t, "alice", got["login_hint"])
	assert.NotContains(t, string(rc.body), bearer, "the token goes in the header only")
}

func TestKeycloakNotifierErrorsHoldNoToken(t *testing.T) {
	rc := newReceiver(t)
	rc.respond = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }
	notifier, _ := rc.keycloakNotifier(t, "/authenticate")

	err := notifier.Notify(context.Background(), testNotification())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "502")
	assert.NotContains(t, err.Error(), strings.TrimPrefix(rc.headers.Get("Authorization"), "Bearer "))
}

func TestKeycloakNotifierRefusesPlainHTTP(t *testing.T) {
	notifier := &keycloakNotifier{url: "http://receiver.example/authenticate"}

	assert.Error(t, notifier.Notify(context.Background(), testNotification()))
}

func clientWithKeycloakWebhook() *v3.OIDCClient {
	c := clientWithWebhook()
	c.Spec.Backchannel.Notification.Webhook = v3.OIDCClientNotificationWebhook{
		URL: "https://slack.example.com/authenticate", Format: v3.NotificationFormatKeycloak,
	}
	return c
}

func TestNotifierFactoryMakesAKeycloakNotifierWithoutASecret(t *testing.T) {
	ctrl := gomock.NewController(t) // the HMAC key isn't used, so the secret cache must not be read
	tokens, _ := newApprovalTestTokens(t, notificationNow)
	factory := notifierFactoryFor(fake.NewMockCacheInterface[*corev1.Secret](ctrl), http.DefaultClient, time.Now, tokens)

	n, err := factory(clientWithKeycloakWebhook())

	require.NoError(t, err)
	kn, ok := n.(*keycloakNotifier)
	require.True(t, ok)
	assert.Equal(t, "https://slack.example.com/authenticate", kn.url)
}

func TestNotifierFactoryKeepsTheRancherFormatByDefault(t *testing.T) {
	ctrl := gomock.NewController(t)
	secrets := fake.NewMockCacheInterface[*corev1.Secret](ctrl)
	secrets.EXPECT().Get(secretsNamespace, "hook-key").Return(
		notificationSecret(map[string]string{"cattle.io/oidc-notification": "true"}, map[string][]byte{"hmac-key": []byte("k3y")}), nil)
	tokens, _ := newApprovalTestTokens(t, notificationNow)

	n, err := notifierFactoryFor(secrets, http.DefaultClient, time.Now, tokens)(clientWithWebhook())

	require.NoError(t, err)
	_, ok := n.(*webhookNotifier)
	assert.True(t, ok)
}

func TestNotifierFactoryWithoutWebhookStillMakesNothing(t *testing.T) {
	ctrl := gomock.NewController(t)
	tokens, _ := newApprovalTestTokens(t, notificationNow)
	factory := notifierFactoryFor(fake.NewMockCacheInterface[*corev1.Secret](ctrl), http.DefaultClient, time.Now, tokens)

	n, err := factory(notifiableClient())

	require.NoError(t, err)
	assert.Nil(t, n)
}

func TestDeliveryAddsTheContactOfTheApprover(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	f.handler.contact = func(id string) (string, error) {
		assert.Equal(t, "u-1", id)
		return "alice@example.com", nil
	}

	f.startAndDeliver(t, "alice")

	got := fn.notifications()
	require.Len(t, got, 1)
	assert.Equal(t, "alice@example.com", got[0].Subject.Contact)
}

func TestDeliveryGoesOnWithoutAContact(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	f.handler.contact = func(string) (string, error) { return "", errors.New("no attributes") }

	f.startAndDeliver(t, "alice")

	got := fn.notifications()
	require.Len(t, got, 1, "a contact is a convenience: the notification is sent without one")
	assert.Empty(t, got[0].Subject.Contact)
	assert.Equal(t, "alice", got[0].Subject.Username)
}

func TestRancherFormatNeverCarriesTheContact(t *testing.T) {
	n := testNotification()
	n.Subject.Contact = "alice@example.com"

	data, err := json.Marshal(n)

	require.NoError(t, err)
	assert.NotContains(t, string(data), "alice@example.com")
}
