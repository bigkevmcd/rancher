package provider

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	ext "github.com/rancher/rancher/pkg/apis/ext.cattle.io/v1"
	v3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	"github.com/rancher/rancher/pkg/oidc/provider/ciba"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestPlainText(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"plain text is kept", "Restart the web pods", "Restart the web pods"},
		{"newlines and tabs are dropped", "line one\nline two\r\n\tindented", "line oneline twoindented"},
		{"control characters are dropped", "a\x00b\x1b[31mc\x7fd", "ab[31mcd"},
		{"bidi controls are dropped", "approve\u202eevil\u202c \u2066x\u2069 \u200f\u200e\u061c", "approveevil x"},
		{"line and paragraph separators are dropped", "a\u2028b\u2029c", "abc"},
		{"invalid utf-8 is dropped", "a\xffb", "ab"},
		{"surrounding space is trimmed", "  hello  ", "hello"},
		{"long text is cut at 100 runes", strings.Repeat("é", 150), strings.Repeat("é", 100)},
		{"empty stays empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, plainText(tt.in))
		})
	}
}

var notificationNow = time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)

func notifiableRequest() *ciba.Request {
	return &ciba.Request{
		ID:                "ciba-abc123",
		ClientID:          "client-1",
		UserID:            "u-1",
		Scopes:            []string{"read-pods", "openid"},
		AgentName:         "ops-agent",
		Rules:             []ext.TokenAgentRule{{Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"pods"}}},
		TokenTTLSeconds:   600,
		BindingMessage:    "Restart the web pods",
		Status:            ciba.Pending,
		CreatedAt:         notificationNow.Add(-5 * time.Second),
		ExpiresAt:         notificationNow.Add(115 * time.Second),
		IntervalSeconds:   5,
		SecretHash:        "the-secret-hash",
		ApproverPrincipal: &ext.TokenPrincipal{Name: "github_user://42"},
	}
}

func notifiableClient() *v3.OIDCClient {
	return &v3.OIDCClient{ObjectMeta: metav1.ObjectMeta{Name: "ops"}, Status: v3.OIDCClientStatus{ClientID: "client-1"}}
}

func TestNewNotification(t *testing.T) {
	n := newNotification(notifiableRequest(), notifiableClient(), "alice", notificationNow)

	assert.Equal(t, "ciba-abc123", n.ID)
	assert.Equal(t, "requested", n.Type)
	assert.Equal(t, "ops", n.Client)
	assert.Equal(t, "ops-agent", n.Agent)
	assert.Equal(t, NotificationSubject{ID: "u-1", Username: "alice"}, n.Subject)
	assert.Equal(t, []string{"read-pods", "openid"}, n.Scopes)
	assert.Equal(t, []ext.TokenAgentRule{{Verbs: []string{"get", "list"}, APIGroups: []string{""}, Resources: []string{"pods"}}}, n.Rules)
	assert.Equal(t, "Restart the web pods", n.BindingMessage)
	assert.True(t, n.BindingMessageFromAgent)
	assert.Equal(t, notificationNow.Add(-5*time.Second), n.CreatedAt)
	assert.Equal(t, notificationNow.Add(115*time.Second), n.ExpiresAt)
	assert.Equal(t, int64(115), n.ExpiresInSeconds)
	assert.Equal(t, 1, n.Attempt)
}

func TestNewNotificationExpiry(t *testing.T) {
	tests := []struct {
		name      string
		expiresIn time.Duration
		want      int64
	}{
		{"whole seconds", 90 * time.Second, 90},
		{"fractions round down", 1500 * time.Millisecond, 1},
		{"expired is zero, not negative", -10 * time.Second, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := notifiableRequest()
			req.ExpiresAt = notificationNow.Add(tt.expiresIn)
			assert.Equal(t, tt.want, newNotification(req, notifiableClient(), "alice", notificationNow).ExpiresInSeconds)
		})
	}
}

func TestNewNotificationAttemptCountsFromTheState(t *testing.T) {
	req := notifiableRequest()
	req.Notification = &ciba.NotificationState{State: ciba.NotificationPending, Attempts: 3}
	assert.Equal(t, 4, newNotification(req, notifiableClient(), "alice", notificationNow).Attempt)
}

func TestNewNotificationSanitisesTheBindingMessage(t *testing.T) {
	req := notifiableRequest()
	req.BindingMessage = "ok\n‮evil"
	n := newNotification(req, notifiableClient(), "alice", notificationNow)
	assert.Equal(t, "okevil", n.BindingMessage)
	assert.True(t, n.BindingMessageFromAgent)
}

func TestNewNotificationWithoutBindingMessage(t *testing.T) {
	req := notifiableRequest()
	req.BindingMessage = ""
	data, err := json.Marshal(newNotification(req, notifiableClient(), "alice", notificationNow))
	require.NoError(t, err)
	assert.NotContains(t, string(data), "bindingMessage")
}

func TestNotificationCarriesNoCredentials(t *testing.T) {
	req := notifiableRequest()
	secret := "the-auth-req-secret-part"
	req.SecretHash = ciba.HashSecret(secret)
	authReqID := ciba.AuthReqID(req.ID, secret)
	req.ApproverPrincipal = &ext.TokenPrincipal{Name: "github_user://42", ExtraInfo: map[string]string{"token": "tok-12345"}}
	req.ApprovedAt = notificationNow

	n := newNotification(req, notifiableClient(), "alice", notificationNow)
	n.ApprovalURL = approvalURL("https://rancher.example.com", req.ID)
	data, err := json.Marshal(n)
	require.NoError(t, err)

	for _, secretValue := range []string{secret, authReqID, req.SecretHash, "tok-12345", "github_user://42", "secretHash", "auth_req_id"} {
		assert.NotContains(t, string(data), secretValue)
	}
	assert.Contains(t, string(data), `"id":"ciba-abc123"`)
}

func TestApprovalURL(t *testing.T) {
	assert.Equal(t, "https://rancher.example.com/dashboard/auth/ciba/ciba-1", approvalURL("https://rancher.example.com", "ciba-1"))
	assert.Equal(t, "https://rancher.example.com/dashboard/auth/ciba/ciba-1", approvalURL("https://rancher.example.com/", "ciba-1"))
	assert.Equal(t, "", approvalURL("", "ciba-1"), "no server URL, no link")
}

func TestSignPayload(t *testing.T) {
	// Computed independently: printf '1764579600.{"id":"ciba-abc123"}' | openssl dgst -sha256 -hmac test-key
	got := signPayload([]byte("test-key"), 1764579600, []byte(`{"id":"ciba-abc123"}`))
	assert.Equal(t, "sha256=bc94c4e7419ecc61e7866e7a1f3cb709cba0b08eb22f46e2862d159ade2feb63", got)
}

func TestSignPayloadCoversTimestampBodyAndKey(t *testing.T) {
	base := signPayload([]byte("k"), 100, []byte("body"))
	assert.NotEqual(t, base, signPayload([]byte("k"), 101, []byte("body")))
	assert.NotEqual(t, base, signPayload([]byte("k"), 100, []byte("bodz")))
	assert.NotEqual(t, base, signPayload([]byte("j"), 100, []byte("body")))
}

func TestNextAttempt(t *testing.T) {
	expires := notificationNow.Add(10 * time.Minute)
	state := func(attempts int) *ciba.NotificationState {
		return &ciba.NotificationState{State: ciba.NotificationPending, Attempts: attempts}
	}
	tests := []struct {
		attempts int
		wait     time.Duration
	}{
		{1, 1 * time.Second}, {2, 2 * time.Second}, {3, 4 * time.Second}, {4, 8 * time.Second},
		{5, 16 * time.Second}, {6, 30 * time.Second}, {7, 30 * time.Second}, {20, 30 * time.Second},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("after %d attempts", tt.attempts), func(t *testing.T) {
			next, ok := nextAttempt(state(tt.attempts), notificationNow, expires)
			require.True(t, ok)
			assert.Equal(t, notificationNow.Add(tt.wait), next)
		})
	}
}

func TestNextAttemptStopsAtExpiry(t *testing.T) {
	state := &ciba.NotificationState{Attempts: 3} // the next one is in 4 seconds

	_, ok := nextAttempt(state, notificationNow, notificationNow.Add(5*time.Second))
	assert.True(t, ok, "there is time for another attempt")

	_, ok = nextAttempt(state, notificationNow, notificationNow.Add(4*time.Second))
	assert.False(t, ok, "the attempt would be at the moment of expiry")

	_, ok = nextAttempt(state, notificationNow, notificationNow.Add(-time.Second))
	assert.False(t, ok, "the request has expired")
}

func TestNextAttemptStopsAtTheMaximum(t *testing.T) {
	expires := notificationNow.Add(24 * time.Hour)

	_, ok := nextAttempt(&ciba.NotificationState{Attempts: notificationMaxAttempts - 1}, notificationNow, expires)
	assert.True(t, ok)

	_, ok = nextAttempt(&ciba.NotificationState{Attempts: notificationMaxAttempts}, notificationNow, expires)
	assert.False(t, ok)
}

func TestNewNotificationForAnUnresolvedHint(t *testing.T) {
	req := notifiableRequest()
	req.UserID = ""

	n := newNotification(req, notifiableClient(), "", notificationNow)

	assert.True(t, n.Unresolved)
	assert.Equal(t, NotificationSubject{}, n.Subject)
	data, err := json.Marshal(n)
	require.NoError(t, err)
	assert.Contains(t, string(data), `"unresolved":true`)
	assert.Contains(t, string(data), `"subject":{"id":"","username":""}`)
}

func TestNewNotificationOmitsUnresolvedWhenResolved(t *testing.T) {
	n := newNotification(notifiableRequest(), notifiableClient(), "alice", notificationNow)
	assert.False(t, n.Unresolved)
	data, err := json.Marshal(n)
	require.NoError(t, err)
	assert.NotContains(t, string(data), "unresolved")
}

func TestUnresolvedNotificationCarriesNoCredentials(t *testing.T) {
	req := notifiableRequest()
	req.UserID = ""
	secret := "the-auth-req-secret-part"
	req.SecretHash = ciba.HashSecret(secret)

	n := newNotification(req, notifiableClient(), "someone", notificationNow)
	n.ApprovalURL = approvalURL("https://rancher.example.com", req.ID)
	data, err := json.Marshal(n)
	require.NoError(t, err)

	for _, value := range []string{secret, ciba.AuthReqID(req.ID, secret), req.SecretHash, "github_user://42", "someone", "u-1"} {
		assert.NotContains(t, string(data), value)
	}
}
