package provider

import (
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	v3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	"github.com/rancher/rancher/pkg/oidc/provider/ciba"
	oidcerror "github.com/rancher/rancher/pkg/oidc/provider/error"
	"github.com/sirupsen/logrus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
)

const (
	// keycloakChannelPath is where the endpoints of a Keycloak-compatible approval channel are, under
	// the server URL. A service written for Keycloak's HTTP Authentication Channel is given the
	// resulting URL where it would be given the URL of a realm, and finds the keys and the callback at
	// the paths Keycloak has under a realm.
	keycloakChannelPath = "/oidc/ciba/channel"
	// keycloakCertsPath and keycloakCallbackPath are those paths, under keycloakChannelPath.
	keycloakCertsPath    = "/protocol/openid-connect/certs"
	keycloakCallbackPath = "/protocol/openid-connect/ext/ciba/auth/callback"

	// approvalPurposeClaim and approvalPurpose mark a token as one which approves a request. The
	// signing key also signs ID tokens, which must never be taken for one.
	approvalPurposeClaim = "rancher_purpose"
	approvalPurpose      = "ciba-approval"
)

// keycloakIssuer is the issuer and audience of the approval tokens, and the URL a receiver is given as
// that of its "realm". It is empty without a server URL.
func keycloakIssuer(serverURL string) string {
	if serverURL == "" {
		return ""
	}
	return strings.TrimRight(serverURL, "/") + keycloakChannelPath
}

// approvalTokens issues and verifies the bearer tokens of the Keycloak format. The token which comes
// with a notification is what the receiver sends back to decide the request. It is only good for that
// request, which it names, and until the request expires.
type approvalTokens struct {
	keys   signingKeyGetter
	issuer func() string
	now    func() time.Time
}

// issue signs the token which lets the receiver of a notification decide its request. The claims are
// those of the token Keycloak sends: jti is the request, azp the client, sub the user asked to
// approve.
func (a approvalTokens) issue(n Notification) (string, error) {
	key, kid, err := a.keys.GetSigningKey()
	if err != nil {
		return "", fmt.Errorf("getting signing key: %w", err)
	}
	issuer := a.issuer()
	if issuer == "" {
		return "", errors.New("the server URL isn't set")
	}
	claims := jwt.MapClaims{
		"iss":                issuer,
		"aud":                issuer,
		"jti":                n.ID,
		"azp":                n.Client,
		"sub":                n.Subject.ID,
		"iat":                a.now().Unix(),
		"exp":                n.ExpiresAt.Unix(),
		approvalPurposeClaim: approvalPurpose,
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	token.Header["kid"] = kid
	return token.SignedString(key)
}

// approvalGrant is what a verified approval token allows: the user to decide the request, and the
// request.
type approvalGrant struct {
	RequestID string
	UserID    string
}

// verify checks the signature, issuer, audience and expiry of an approval token and that it is one
// which approves, and returns what it allows. Only RS256 is accepted and the key is that of the
// key ID in the header, which has to be one the provider holds. The error holds no part of the token.
func (a approvalTokens) verify(signed string) (approvalGrant, error) {
	issuer := a.issuer()
	if issuer == "" {
		return approvalGrant{}, errors.New("the server URL isn't set")
	}
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(signed, claims, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("the token has no key ID")
		}
		return a.keys.GetPublicKey(kid)
	},
		jwt.WithValidMethods([]string{jwt.SigningMethodRS256.Alg()}),
		jwt.WithIssuer(issuer),
		jwt.WithAudience(issuer),
		jwt.WithExpirationRequired(),
		jwt.WithTimeFunc(a.now),
	)
	if err != nil {
		return approvalGrant{}, errors.New("the token is not valid")
	}
	if purpose, _ := claims[approvalPurposeClaim].(string); purpose != approvalPurpose {
		return approvalGrant{}, errors.New("the token is not an approval token")
	}
	id, _ := claims["jti"].(string)
	user, _ := claims["sub"].(string)
	if id == "" || user == "" {
		return approvalGrant{}, errors.New("the token names no request or user")
	}
	return approvalGrant{RequestID: id, UserID: user}, nil
}

// The statuses of the callback, which are those of Keycloak's: SUCCEED approves, and the others deny.
const (
	callbackSucceed      = "SUCCEED"
	callbackUnauthorized = "UNAUTHORIZED"
	callbackCancelled    = "CANCELLED"
)

type callbackBody struct {
	Status string `json:"status"`
}

// callbackEndpoint takes the decision of the receiver of a notification of the Keycloak format, as
// Keycloak's callback endpoint does: the status is in the body, and the approval token, which names the
// request, is the bearer token. As for a decision in Rancher, only a request which waits and is for the
// user of the token can be decided, and the first decision is the one which counts. A decision of the
// receiver is that of the user the request is for, so the token issued if it is approved has the
// principal Rancher has for that user. It isn't served for a client whose webhook has another format.
func (h *cibaHandler) callbackEndpoint(w http.ResponseWriter, r *http.Request) {
	if h.approvals == nil {
		http.NotFound(w, r)
		return
	}
	auth := r.Header.Get("Authorization")
	if len(auth) < 7 || !strings.EqualFold(auth[:7], "bearer ") {
		oidcerror.WriteError(oidcerror.InvalidRequest, "must authenticate", http.StatusUnauthorized, w)
		return
	}
	grant, err := h.approvals.verify(strings.TrimSpace(auth[7:]))
	if err != nil {
		logrus.Debugf("[OIDC provider] backchannel callback authentication failed: %v", err)
		oidcerror.WriteError(oidcerror.InvalidRequest, "must authenticate", http.StatusUnauthorized, w)
		return
	}

	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		oidcerror.WriteError(oidcerror.InvalidRequest, "content type must be application/json", http.StatusUnsupportedMediaType, w)
		return
	}
	var body callbackBody
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, cibaMaxDecisionBody)).Decode(&body); err != nil {
		oidcerror.WriteError(oidcerror.InvalidRequest, "invalid body", http.StatusBadRequest, w)
		return
	}
	var status ciba.Status
	switch body.Status {
	case callbackSucceed:
		status = ciba.Approved
	case callbackUnauthorized, callbackCancelled:
		status = ciba.Denied
	default:
		oidcerror.WriteError(oidcerror.InvalidRequest, "invalid status", http.StatusBadRequest, w)
		return
	}

	now := h.now()
	_, err = h.store.Update(grant.RequestID, func(req *ciba.Request) error {
		if req.UserID == "" || req.UserID != grant.UserID || req.Status != ciba.Pending || req.Expired(now) ||
			!h.usesKeycloakFormat(req.ClientID) {
			return errNotApprovable
		}
		req.Status = status
		if status == ciba.Approved {
			req.ApprovedAt = now
		}
		return nil
	})
	if err != nil {
		// Keycloak's answer for a request which isn't pending, or has expired, is 403.
		if errors.Is(err, errNotApprovable) || apierrors.IsNotFound(err) {
			oidcerror.WriteError(oidcerror.AccessDenied, "the request can't be decided", http.StatusForbidden, w)
			return
		}
		logrus.Errorf("[OIDC provider] failed to record the callback on backchannel request: %v", err)
		oidcerror.WriteError(oidcerror.ServerError, "failed to record the decision", http.StatusInternalServerError, w)
		return
	}

	logrus.Infof("[OIDC provider] user %s decided %s through the callback on backchannel request %s", grant.UserID, body.Status, grant.RequestID)
	w.WriteHeader(http.StatusOK)
}

// usesKeycloakFormat reports whether the client, by its client ID, is notified in the Keycloak format,
// and so may be decided with the callback.
func (h *cibaHandler) usesKeycloakFormat(clientID string) bool {
	clients, err := h.oidc.List(labels.Everything())
	if err != nil {
		return false
	}
	for _, c := range clients {
		if c.Status.ClientID == clientID {
			webhook := notificationWebhook(c)
			return webhook != nil && webhook.Format == v3.NotificationFormatKeycloak
		}
	}
	return false
}
