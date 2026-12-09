package provider

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	v3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	"github.com/rancher/rancher/pkg/oidc/provider/ciba"
	"github.com/rancher/wrangler/v3/pkg/generic/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// keycloakFixture is a cibaFixture whose client has a webhook of the Keycloak format, and a handler
// which takes the callback.
type keycloakFixture struct {
	*cibaFixture
	tokens approvalTokens
}

func newKeycloakFixture(t *testing.T) *keycloakFixture {
	t.Helper()
	f := &keycloakFixture{cibaFixture: newCIBAFixture(t, func(c *v3.OIDCClient) {
		c.Spec.Backchannel.Notification = &v3.OIDCClientBackchannelNotification{
			Webhook: v3.OIDCClientNotificationWebhook{URL: "https://slack.example.com/authenticate", Format: v3.NotificationFormatKeycloak},
		}
	})}
	f.tokens, _ = newApprovalTestTokens(t, f.clock)
	f.tokens.now = func() time.Time { return f.clock }
	f.handler.approvals = &f.tokens
	return f
}

// approvalToken is the token the receiver of the notification of a request is given.
func (f *keycloakFixture) approvalToken(t *testing.T, authReqID string) string {
	t.Helper()
	req := f.request(t, authReqID)
	token, err := f.tokens.issue(newNotification(req, f.clients.clients[cibaClientID], "alice", f.clock))
	require.NoError(t, err)
	return token
}

// callback is what the receiver does when the user decides: a POST of the status with the token.
func (f *keycloakFixture) callback(bearer, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, keycloakChannelPath+keycloakCallbackPath, strings.NewReader(body))
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	w := httptest.NewRecorder()
	f.handler.callbackEndpoint(w, r)
	return w
}

func (f *keycloakFixture) decideWithCallback(bearer, status string) *httptest.ResponseRecorder {
	return f.callback(bearer, "application/json", `{"status":"`+status+`"}`)
}

func TestCallbackSucceedApproves(t *testing.T) {
	f := newKeycloakFixture(t)
	authReqID := f.start(t, "alice")

	w := f.decideWithCallback(f.approvalToken(t, authReqID), "SUCCEED")

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	req := f.request(t, authReqID)
	assert.Equal(t, ciba.Approved, req.Status)
	assert.Equal(t, f.clock, req.ApprovedAt)
	assert.Nil(t, req.ApproverPrincipal, "the token is issued with the principal of the user the request is for")
}

func TestCallbackUnauthorizedAndCancelledDeny(t *testing.T) {
	for _, status := range []string{"UNAUTHORIZED", "CANCELLED"} {
		t.Run(status, func(t *testing.T) {
			f := newKeycloakFixture(t)
			authReqID := f.start(t, "alice")

			w := f.decideWithCallback(f.approvalToken(t, authReqID), status)

			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			assert.Equal(t, ciba.Denied, f.request(t, authReqID).Status)
		})
	}
}

func TestCallbackRefusesWithoutAValidToken(t *testing.T) {
	f := newKeycloakFixture(t)
	authReqID := f.start(t, "alice")

	for name, bearer := range map[string]string{
		"none":          "",
		"garbage":       "not-a-token",
		"a login token": "user-1",
	} {
		t.Run(name, func(t *testing.T) {
			w := f.decideWithCallback(bearer, "SUCCEED")

			assert.Equal(t, http.StatusUnauthorized, w.Code)
			assert.Equal(t, ciba.Pending, f.request(t, authReqID).Status)
		})
	}
}

func TestCallbackRefusesAnIDTokenOfTheProvider(t *testing.T) {
	f := newKeycloakFixture(t)
	authReqID := f.start(t, "alice")
	idToken, err := f.handler.signIDToken(jwt.MapClaims{
		"iss": f.tokens.issuer(), "aud": f.tokens.issuer(), "sub": "u-1", "jti": idOf(authReqID),
		"exp": f.clock.Add(time.Minute).Unix(),
	})
	require.NoError(t, err)

	w := f.decideWithCallback(idToken, "SUCCEED")

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assert.Equal(t, ciba.Pending, f.request(t, authReqID).Status)
}

func TestCallbackAfterApprovingInRancherIsRefused(t *testing.T) {
	f := newKeycloakFixture(t)
	authReqID := f.start(t, "alice")
	token := f.approvalToken(t, authReqID)
	require.Equal(t, http.StatusNoContent, f.approve("user-1", idOf(authReqID)).Code)

	w := f.decideWithCallback(token, "UNAUTHORIZED")

	assert.Equal(t, http.StatusForbidden, w.Code, "the first decision counts")
	assert.Equal(t, ciba.Approved, f.request(t, authReqID).Status)
}

func TestApprovingInRancherAfterTheCallbackIsRefused(t *testing.T) {
	f := newKeycloakFixture(t)
	authReqID := f.start(t, "alice")
	require.Equal(t, http.StatusOK, f.decideWithCallback(f.approvalToken(t, authReqID), "UNAUTHORIZED").Code)

	w := f.approve("user-1", idOf(authReqID))

	assert.Equal(t, http.StatusNotFound, w.Code)
	assert.Equal(t, ciba.Denied, f.request(t, authReqID).Status)
}

func TestCallbackTwiceIsRefusedTheSecondTime(t *testing.T) {
	f := newKeycloakFixture(t)
	authReqID := f.start(t, "alice")
	token := f.approvalToken(t, authReqID)
	require.Equal(t, http.StatusOK, f.decideWithCallback(token, "SUCCEED").Code)

	assert.Equal(t, http.StatusForbidden, f.decideWithCallback(token, "SUCCEED").Code)
}

func TestCallbackOfAnotherUsersTokenIsRefused(t *testing.T) {
	f := newKeycloakFixture(t)
	authReqID := f.start(t, "alice")
	req := f.request(t, authReqID)
	// A valid token, for the request, but of a user the request is not for.
	n := newNotification(req, f.clients.clients[cibaClientID], "bob", f.clock)
	n.Subject.ID = "u-2"
	token, err := f.tokens.issue(n)
	require.NoError(t, err)

	w := f.decideWithCallback(token, "SUCCEED")

	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, ciba.Pending, f.request(t, authReqID).Status)
}

func TestCallbackOfATokenForAnotherRequestIsRefused(t *testing.T) {
	f := newKeycloakFixture(t)
	first := f.start(t, "alice")
	second := f.start(t, "alice")

	w := f.decideWithCallback(f.approvalToken(t, first), "SUCCEED")

	require.Equal(t, http.StatusOK, w.Code)
	assert.Equal(t, ciba.Pending, f.request(t, second).Status, "a token decides its own request only")
}

func TestCallbackIsRefusedForAClientWithTheRancherFormat(t *testing.T) {
	f := newKeycloakFixture(t)
	authReqID := f.start(t, "alice")
	token := f.approvalToken(t, authReqID)
	// The administrator takes the Slack channel away from the client while the request waits.
	f.clients.clients[cibaClientID].Spec.Backchannel.Notification.Webhook.Format = v3.NotificationFormatRancher

	w := f.decideWithCallback(token, "SUCCEED")

	assert.Equal(t, http.StatusForbidden, w.Code)
	assert.Equal(t, ciba.Pending, f.request(t, authReqID).Status)
}

func TestCallbackAfterExpiryIsRefused(t *testing.T) {
	f := newKeycloakFixture(t)
	authReqID := f.start(t, "alice")
	token := f.approvalToken(t, authReqID)
	f.clock = f.clock.Add(121 * time.Second)

	w := f.decideWithCallback(token, "SUCCEED")

	assert.Equal(t, http.StatusUnauthorized, w.Code, "the token expires with the request")
	assert.Equal(t, ciba.Pending, f.request(t, authReqID).Status)
}

func TestCallbackRefusesABadBody(t *testing.T) {
	f := newKeycloakFixture(t)
	authReqID := f.start(t, "alice")
	token := f.approvalToken(t, authReqID)

	assert.Equal(t, http.StatusBadRequest, f.callback(token, "application/json", `{"status":"APPROVED"}`).Code)
	assert.Equal(t, http.StatusBadRequest, f.callback(token, "application/json", `{"status":""}`).Code)
	assert.Equal(t, http.StatusBadRequest, f.callback(token, "application/json", `nope`).Code)
	assert.Equal(t, http.StatusUnsupportedMediaType, f.callback(token, "text/plain", `{"status":"SUCCEED"}`).Code)
	assert.Equal(t, ciba.Pending, f.request(t, authReqID).Status)
}

func TestCallbackIsNotFoundWithoutApprovalTokens(t *testing.T) {
	f := newKeycloakFixture(t)
	f.handler.approvals = nil

	assert.Equal(t, http.StatusNotFound, f.decideWithCallback("any", "SUCCEED").Code)
}

func TestTokenOfACallbackApprovalHasThePrincipalOfTheUser(t *testing.T) {
	f := newKeycloakFixture(t)
	authReqID := f.start(t, "alice")
	require.Equal(t, http.StatusOK, f.decideWithCallback(f.approvalToken(t, authReqID), "SUCCEED").Code)

	w := f.poll(authReqID)

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.Len(t, f.creator.requests, 1)
	assert.Equal(t, "u-1", f.creator.requests[0].UserID)
	assert.Nil(t, f.creator.requests[0].Principal, "the token store gives the token the local principal of the user")
}

func TestKeycloakChannelRoutes(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			f := newKeycloakFixture(t)
			setCIBAFeatures(t, true, enabled)
			ctrl := gomock.NewController(t)
			clients := fake.NewMockNonNamespacedCacheInterface[*v3.OIDCClient](ctrl)
			clients.EXPECT().List(gomock.Any()).Return(nil, nil).AnyTimes()
			// The key is only read when the route is served.
			p := Provider{jwksHandler: &jwksHandler{}, authHandler: &authorizeHandler{oidcClientCache: clients}}
			if enabled {
				p = newJWKSRouteTestProvider(ctrl, clients)
			}
			p.cibaHandler = f.handler
			mux := http.NewServeMux()
			p.RegisterOIDCProviderHandles(mux)

			certs := httptest.NewRecorder()
			mux.ServeHTTP(certs, httptest.NewRequest(http.MethodGet, keycloakChannelPath+keycloakCertsPath, nil))
			callback := httptest.NewRecorder()
			mux.ServeHTTP(callback, httptest.NewRequest(http.MethodPost, keycloakChannelPath+keycloakCallbackPath, nil))

			if !enabled {
				assert.Equal(t, http.StatusNotFound, certs.Code)
				assert.Equal(t, http.StatusNotFound, callback.Code)
				return
			}
			assertJWKSResponse(t, certs)
			assert.Equal(t, http.StatusUnauthorized, callback.Code, "the callback is served, and wants a token")
		})
	}
}
