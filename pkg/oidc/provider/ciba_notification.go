package provider

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	ext "github.com/rancher/rancher/pkg/apis/ext.cattle.io/v1"
	v3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	"github.com/rancher/rancher/pkg/oidc/provider/ciba"
)

// Notifying the approver of a backchannel request. The core of it is in this file and has no I/O: what
// is sent (Notification), when it is retried (nextAttempt) and how it is signed (signPayload). The
// notifier port and its adapter are in ciba_notifier.go, and the delivery of the requests in
// ciba_delivery.go.

// notificationMaxMessage is the most runes of the binding message which are sent on.
const notificationMaxMessage = 100

// notificationMaxAttempts bounds the deliveries of one notification, apart from the request expiring.
const notificationMaxAttempts = 30

// notificationBackoff is the wait after the first failures. The last wait is the wait from then on.
var notificationBackoff = []time.Duration{1 * time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second}

// plainText makes text from an agent safe to put in a message to a person: control characters (which
// include newlines), format characters (which include the characters which change the direction of
// text), and line and paragraph separators are dropped, as is invalid UTF-8, and what is left is
// trimmed and cut at notificationMaxMessage runes.
func plainText(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			continue
		}
		b.WriteRune(r)
	}
	runes := []rune(strings.TrimSpace(b.String()))
	if len(runes) > notificationMaxMessage {
		runes = runes[:notificationMaxMessage]
	}
	return string(runes)
}

const (
	notificationTypeRequested = "requested"

	// approvalPath is where the approval page of a request is meant to be, under the server URL. There
	// is no such page yet: the link is a placeholder, and the user approves with the requests API.
	approvalPath = "/dashboard/auth/ciba/"
)

// Notification is what the webhook is sent about a request. It tells a person what is asked and by
// whom, and lets the receiver drop repeats. It has nothing with which to approve, nor to poll: not the
// auth_req_id, nor its secret or the hash of it, nor any token.
type Notification struct {
	// ID is the ID of the request, which isn't secret. It is also the idempotency key.
	ID   string `json:"id"`
	Type string `json:"type"`
	// Client is the name of the OIDCClient.
	Client string `json:"client"`
	Agent  string `json:"agent"`
	// Subject is the user asked to approve. It is empty when Unresolved.
	Subject NotificationSubject `json:"subject"`
	// Unresolved is true, and Subject empty, for a request whose login_hint named no user who may approve.
	// Such notifications are only sent for clients whose failure policy is Fail, to every request, so that
	// how long the request takes, and whether it is refused, doesn't tell if the user exists. Nobody can
	// approve such a request: a receiver must ignore it or route it, e.g. as a health check of the
	// webhook, and must not show it to a person as something to approve. It is omitted when false.
	Unresolved bool     `json:"unresolved,omitempty"`
	Scopes     []string `json:"scopes"`
	// Rules are the rules the agent token will have if the request is approved.
	Rules []ext.TokenAgentRule `json:"rules"`
	// BindingMessage is the message of the agent, as plain text. A receiver must show it as the agent's
	// words: BindingMessageFromAgent says so, and it can be anything an agent chose.
	BindingMessage          string    `json:"bindingMessage,omitempty"`
	BindingMessageFromAgent bool      `json:"bindingMessageFromAgent,omitempty"`
	CreatedAt               time.Time `json:"createdAt"`
	ExpiresAt               time.Time `json:"expiresAt"`
	ExpiresInSeconds        int64     `json:"expiresInSeconds"`
	// ApprovalURL is a placeholder, see approvalPath. It is empty without a server URL.
	ApprovalURL string `json:"approvalURL,omitempty"`
	// Attempt counts the tries to deliver this notification, from 1.
	Attempt int `json:"attempt"`
}

// NotificationSubject is the user who is asked to approve.
type NotificationSubject struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	// Contact is the email address of the user, if Rancher knows one. It isn't part of Rancher's own
	// notification, which doesn't tell the receiver more than it did, and is only used by the Keycloak
	// format.
	Contact string `json:"-"`
}

// newNotification describes a request to the user asked to approve it. It copies fields one by one,
// so that nothing is sent which isn't named here. A request with no user is described as unresolved, with
// an empty subject: the username given is not used for it.
func newNotification(req *ciba.Request, client *v3.OIDCClient, username string, now time.Time) Notification {
	attempt := 1
	if req.Notification != nil {
		attempt = req.Notification.Attempts + 1
	}
	message := plainText(req.BindingMessage)
	subject, unresolved := NotificationSubject{ID: req.UserID, Username: username}, false
	if req.UserID == "" {
		subject, unresolved = NotificationSubject{}, true
	}
	return Notification{
		ID:                      req.ID,
		Type:                    notificationTypeRequested,
		Client:                  client.Name,
		Agent:                   req.AgentName,
		Subject:                 subject,
		Unresolved:              unresolved,
		Scopes:                  req.Scopes,
		Rules:                   req.Rules,
		BindingMessage:          message,
		BindingMessageFromAgent: message != "",
		CreatedAt:               req.CreatedAt,
		ExpiresAt:               req.ExpiresAt,
		ExpiresInSeconds:        max(0, int64(req.ExpiresAt.Sub(now)/time.Second)),
		Attempt:                 attempt,
	}
}

// approvalURL is the link to the request under the server URL, or empty if there is no server URL.
func approvalURL(serverURL, id string) string {
	if serverURL == "" {
		return ""
	}
	return strings.TrimRight(serverURL, "/") + approvalPath + id
}

// nextAttempt returns when to try delivering again after the attempts in the state, or false if there
// should be no more: the request would be expired by then, or the attempts reached their bound.
func nextAttempt(state *ciba.NotificationState, now, expiresAt time.Time) (time.Time, bool) {
	attempts := 0
	if state != nil {
		attempts = state.Attempts
	}
	if attempts >= notificationMaxAttempts {
		return time.Time{}, false
	}
	wait := notificationBackoff[min(max(attempts, 1)-1, len(notificationBackoff)-1)]
	next := now.Add(wait)
	if !next.Before(expiresAt) {
		return time.Time{}, false
	}
	return next, true
}

// signPayload signs a notification the way a receiver can verify: HMAC-SHA256, with the key, of the
// timestamp (unix seconds), a dot and the body, as "sha256=" and hex. The timestamp is in it so that a
// receiver can refuse old messages.
func signPayload(key []byte, timestamp int64, body []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}
