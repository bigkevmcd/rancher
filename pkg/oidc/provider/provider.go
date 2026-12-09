package provider

import (
	"context"
	"net/http"
	"net/url"
	"time"

	v3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	exttokenstore "github.com/rancher/rancher/pkg/ext/stores/tokens"
	"github.com/rancher/rancher/pkg/features"
	wrangmgmtv3 "github.com/rancher/rancher/pkg/generated/controllers/management.cattle.io/v3"
	"github.com/rancher/rancher/pkg/oidc/provider/ciba"
	oidcerror "github.com/rancher/rancher/pkg/oidc/provider/error"
	"github.com/rancher/rancher/pkg/oidc/provider/session"
	"github.com/rancher/rancher/pkg/oidc/randomstring"
	"github.com/rancher/rancher/pkg/settings"
	corecontrollers "github.com/rancher/wrangler/v3/pkg/generated/controllers/core/v1"
	"github.com/sirupsen/logrus"
	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/tools/cache"
)

const (
	// OIDCClientByIDIndex indexes the `.status.clientID` field on OIDCClient
	// resources.
	OIDCClientByIDIndex = "oidc.management.cattle.io/oidcclient-by-id"
	secretsNamespace    = "cattle-oidc-client-secrets"
	codesNamespace      = "cattle-oidc-codes"
	maxTime             = 10 * time.Minute
)

type Provider struct {
	jwksHandler     *jwksHandler
	authHandler     *authorizeHandler
	tokenHandler    *tokenHandler
	userInfoHandler *userInfoHandler
	cibaHandler     *cibaHandler
}

// OIDCClientIDIndexFunc indexes the .status.clientID field from OIDCClient
// resources.
func OIDCClientIDIndexFunc(obj interface{}) ([]string, error) {
	o, ok := obj.(*v3.OIDCClient)
	if !ok {
		return []string{}, nil
	}

	return []string{o.Status.ClientID}, nil
}

func NewProvider(ctx context.Context, extTokenStore *exttokenstore.SystemStore, tokenCache wrangmgmtv3.TokenCache, tokenClient wrangmgmtv3.TokenClient, userLister wrangmgmtv3.UserCache, userAttributeLister wrangmgmtv3.UserAttributeCache, secretCache corecontrollers.SecretCache, secretClient corecontrollers.SecretClient, oidcClientCache wrangmgmtv3.OIDCClientCache, oidcClientController wrangmgmtv3.OIDCClientController, namespaceClient corecontrollers.NamespaceClient) (Provider, error) {
	sessionStorage := session.NewSecretSessionStore(ctx, secretCache, secretClient, maxTime)
	jwks, err := newJWKSHandler(secretCache, secretClient)
	if err != nil {
		return Provider{}, err
	}
	oidcClientInformer := oidcClientController.Informer()
	oidcClientIndexers := map[string]cache.IndexFunc{
		OIDCClientByIDIndex: OIDCClientIDIndexFunc,
	}
	err = oidcClientInformer.AddIndexers(oidcClientIndexers)
	if err != nil {
		return Provider{}, err
	}

	// create necessary namespaces
	if err := ensureNamespaceWithRetry(ctx, namespaceClient, secretsNamespace); err != nil {
		return Provider{}, err
	}

	if err := ensureNamespaceWithRetry(ctx, namespaceClient, codesNamespace); err != nil {
		return Provider{}, err
	}

	if err := ensureNamespaceWithRetry(ctx, namespaceClient, ciba.Namespace); err != nil {
		return Provider{}, err
	}

	tokenHandler := newTokenHandler(extTokenStore, tokenCache, userLister, userAttributeLister, sessionStorage, jwks, oidcClientCache, oidcClientController, secretCache, tokenClient)

	authHandler := newAuthorizeHandler(extTokenStore, userLister, sessionStorage, &randomstring.Generator{}, oidcClientCache)

	cibaStore := ciba.NewStore(secretClient, secretCache)
	go cibaStore.Cleanup(ctx, cibaCleanupInterval, cibaEnabled)
	cibaHandler := newCIBAHandler(cibaStore, tokenHandler, newUserResolver(userLister), oidcClientCache, extTokenStore,
		// Approving takes a login token, which is what the authorize endpoint accepts too.
		authHandler.getAndVerifyRancherTokenFromRequest)
	approvals := approvalTokens{
		keys:   jwks,
		issuer: func() string { return keycloakIssuer(settings.ServerURL.Get()) },
		now:    time.Now,
	}
	cibaHandler.approvals = &approvals
	cibaHandler.notifiers = notifierFactoryFor(secretCache, newWebhookHTTPClient(refuseBlockedConnection, nil), time.Now, approvals)
	cibaHandler.contact = func(userID string) (string, error) {
		attributes, err := userAttributeLister.Get(userID)
		if err != nil {
			return "", err
		}
		return contactHint(attributes.ExtraByProvider), nil
	}
	cibaHandler.username = func(userID string) (string, error) {
		user, err := userLister.Get(userID)
		if err != nil {
			return "", err
		}
		return user.Username, nil
	}
	cibaHandler.serverURL = settings.ServerURL.Get
	// Every replica runs the loop, and the claim of a request keeps all but one from sending it.
	go cibaHandler.runDeliveries(ctx, notificationLoopInterval, cibaEnabled)
	tokenHandler.ciba = cibaHandler
	cibaHandler.signIDToken = tokenHandler.signIDTokenClaims

	return Provider{
		jwksHandler:     jwks,
		authHandler:     authHandler,
		tokenHandler:    tokenHandler,
		userInfoHandler: newUserInfoHandler(userLister, userAttributeLister, jwks, extTokenStore),
		cibaHandler:     cibaHandler,
	}, nil
}

func ensureNamespaceWithRetry(ctx context.Context, namespaceClient corecontrollers.NamespaceClient, name string) error {
	return wait.PollUntilContextTimeout(ctx, 10*time.Second, 3*time.Minute, true, func(context.Context) (bool, error) {
		_, err := namespaceClient.Create(&v1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: name},
		})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			logrus.WithError(err).Warnf("creating namespace %s failed; retrying", name)
			return false, nil
		}

		return true, nil
	})
}

// middleware adds security and CORS headers.
func (p *Provider) middleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST")

		oidcClients, err := p.authHandler.oidcClientCache.List(labels.Everything())
		if err != nil {
			oidcerror.WriteError(oidcerror.ServerError, "failed to list OIDCCLients", http.StatusInternalServerError, w)
			return
		}
		for _, oidcClient := range oidcClients {
			for _, redirectURI := range oidcClient.Spec.RedirectURIs {
				url, err := url.Parse(redirectURI)
				if err != nil {
					continue
				}
				if r.URL.Host == url.Host {
					w.Header().Set("Access-Control-Allow-Origin", redirectURI)
					break
				}
			}
		}

		next.ServeHTTP(w, r)
	}
}

// RegisterOIDCProviderHandles register all Handlers for the OIDC provider.
func (p *Provider) RegisterOIDCProviderHandles(mux *http.ServeMux) {
	mux.HandleFunc("/oidc/.well-known/openid-configuration", p.middleware(openIDConfigurationEndpoint))
	mux.HandleFunc("/oidc/.well-known/jwks.json", p.middleware(p.jwksHandler.jwksEndpoint))
	mux.HandleFunc("/oidc/authorize", p.middleware(p.authHandler.authEndpoint))
	mux.HandleFunc("/oidc/token", p.middleware(p.tokenHandler.tokenEndpoint))
	mux.HandleFunc("/oidc/userinfo", p.middleware(p.userInfoHandler.userInfoEndpoint))
	if p.cibaHandler != nil {
		// The routes are always registered and answer 404 while the feature is off, so that the
		// feature can be toggled without a restart.
		mux.HandleFunc("POST /oidc/bc-authorize", p.middleware(whenCIBAEnabled(p.cibaHandler.authorizeEndpoint)))
		mux.HandleFunc("GET /oidc/ciba/requests", p.middleware(whenCIBAEnabled(p.cibaHandler.listEndpoint)))
		mux.HandleFunc("POST /oidc/ciba/requests/{id}", p.middleware(whenCIBAEnabled(p.cibaHandler.decideEndpoint)))
		// What a service written for Keycloak's HTTP Authentication Channel finds under the URL it is
		// given as that of its realm: the keys to verify the approval tokens with, and the callback.
		mux.HandleFunc("GET "+keycloakChannelPath+keycloakCertsPath, p.middleware(whenCIBAEnabled(p.jwksHandler.jwksEndpoint)))
		mux.HandleFunc("POST "+keycloakChannelPath+keycloakCallbackPath, p.middleware(whenCIBAEnabled(p.cibaHandler.callbackEndpoint)))
	}
}

// cibaEnabled returns whether backchannel authentication is on. It lives on the OIDC provider, so it
// needs that feature too.
func cibaEnabled() bool {
	return features.OIDCProvider.Enabled() && features.CIBAAuthorization.Enabled()
}

// whenCIBAEnabled serves next only while the ciba-authorization feature is enabled.
func whenCIBAEnabled(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !cibaEnabled() {
			http.NotFound(w, r)
			return
		}
		next(w, r)
	}
}
