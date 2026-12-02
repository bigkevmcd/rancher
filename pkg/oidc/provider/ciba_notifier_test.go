package provider

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	v3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	"github.com/rancher/wrangler/v3/pkg/generic/fake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

func TestBlockedAddress(t *testing.T) {
	tests := []struct {
		addr    string
		blocked bool
	}{
		{"127.0.0.1", true},
		{"127.1.2.3", true},
		{"::1", true},
		{"::ffff:127.0.0.1", true},
		{"169.254.169.254", true},
		{"169.254.0.1", true},
		{"fe80::1", true},
		{"fe80::a9fe:a9fe", true},
		{"0.0.0.0", true},
		{"::", true},
		{"::ffff:169.254.169.254", true},
		{"224.0.0.1", true},
		{"10.0.0.5", false},
		{"192.168.1.10", false},
		{"172.16.0.1", false},
		{"93.184.216.34", false},
		{"2606:4700:4700::1111", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			assert.Equal(t, tt.blocked, blockedAddress(netip.MustParseAddr(tt.addr)))
		})
	}
}

func TestRefuseBlockedConnections(t *testing.T) {
	assert.Error(t, refuseBlockedConnection("tcp", "127.0.0.1:443", nil))
	assert.Error(t, refuseBlockedConnection("tcp", "169.254.169.254:80", nil))
	assert.Error(t, refuseBlockedConnection("tcp6", "[::1]:443", nil))
	assert.Error(t, refuseBlockedConnection("tcp", "not-an-address", nil), "an address which can't be checked is refused")
	assert.NoError(t, refuseBlockedConnection("tcp", "10.1.2.3:443", nil))
	assert.NoError(t, refuseBlockedConnection("tcp", "93.184.216.34:443", nil))
}

// receiver is a TLS server which records what it is sent.
type receiver struct {
	srv     *httptest.Server
	hits    atomic.Int32
	headers http.Header
	body    []byte
	respond func(w http.ResponseWriter, r *http.Request)
}

func newReceiver(t *testing.T) *receiver {
	t.Helper()
	rc := &receiver{}
	rc.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc.hits.Add(1)
		rc.headers = r.Header.Clone()
		rc.body, _ = io.ReadAll(r.Body)
		if rc.respond != nil {
			rc.respond(w, r)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(rc.srv.Close)
	return rc
}

// notifier returns a notifier of the receiver, with the HTTP client of production, except that it can
// connect to loopback and trusts the server's certificate.
func (rc *receiver) notifier(path string) *webhookNotifier {
	pool := x509.NewCertPool()
	pool.AddCert(rc.srv.Certificate())
	return &webhookNotifier{
		url:    rc.srv.URL + path,
		key:    []byte("test-key"),
		client: newWebhookHTTPClient(nil, &tls.Config{RootCAs: pool}),
		now:    func() time.Time { return time.Unix(1764579600, 0) },
	}
}

func testNotification() Notification {
	return newNotification(notifiableRequest(), notifiableClient(), "alice", notificationNow)
}

func TestWebhookNotifierSendsTheNotification(t *testing.T) {
	rc := newReceiver(t)
	n := testNotification()

	require.NoError(t, rc.notifier("/hook").Notify(context.Background(), n))

	assert.Equal(t, int32(1), rc.hits.Load())
	assert.Equal(t, "application/json", rc.headers.Get("Content-Type"))
	assert.Equal(t, n.ID, rc.headers.Get("X-Rancher-Notification-Id"))
	assert.Equal(t, n.ID, rc.headers.Get("Idempotency-Key"))
	assert.Equal(t, "1764579600", rc.headers.Get("X-Rancher-Timestamp"))
	assert.Contains(t, rc.headers.Get("User-Agent"), "Rancher")

	var got Notification
	require.NoError(t, json.Unmarshal(rc.body, &got))
	assert.Equal(t, n.ID, got.ID)
	assert.Equal(t, "alice", got.Subject.Username)
}

func TestWebhookNotifierSignatureVerifies(t *testing.T) {
	rc := newReceiver(t)
	require.NoError(t, rc.notifier("/hook").Notify(context.Background(), testNotification()))

	// What a receiver does: sign timestamp.body with the shared key and compare.
	timestamp, err := strconv.ParseInt(rc.headers.Get("X-Rancher-Timestamp"), 10, 64)
	require.NoError(t, err)
	assert.Equal(t, signPayload([]byte("test-key"), timestamp, rc.body), rc.headers.Get("X-Rancher-Signature"))
	assert.True(t, strings.HasPrefix(rc.headers.Get("X-Rancher-Signature"), "sha256="))
}

func TestWebhookNotifierAcceptsAny2xx(t *testing.T) {
	rc := newReceiver(t)
	rc.respond = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusAccepted) }
	assert.NoError(t, rc.notifier("/").Notify(context.Background(), testNotification()))
}

func TestWebhookNotifierFailsOnOtherStatuses(t *testing.T) {
	for _, status := range []int{http.StatusInternalServerError, http.StatusNotFound, http.StatusUnauthorized, http.StatusMovedPermanently} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			rc := newReceiver(t)
			rc.respond = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }
			err := rc.notifier("/").Notify(context.Background(), testNotification())
			require.Error(t, err)
			assert.Contains(t, err.Error(), strconv.Itoa(status))
		})
	}
}

func TestWebhookNotifierDoesNotFollowRedirects(t *testing.T) {
	target := newReceiver(t)
	rc := newReceiver(t)
	rc.respond = func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.srv.URL+"/elsewhere", http.StatusTemporaryRedirect)
	}

	err := rc.notifier("/").Notify(context.Background(), testNotification())

	require.Error(t, err)
	assert.Equal(t, int32(0), target.hits.Load(), "the redirect target must never be called")
	assert.Equal(t, int32(1), rc.hits.Load())
}

func TestWebhookNotifierRefusesPlainHTTP(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	n := &webhookNotifier{url: srv.URL, key: []byte("k"), client: srv.Client(), now: time.Now}

	err := n.Notify(context.Background(), testNotification())

	require.Error(t, err)
	assert.Equal(t, int32(0), hits.Load())
}

func TestWebhookNotifierTimesOut(t *testing.T) {
	rc := newReceiver(t)
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	rc.respond = func(http.ResponseWriter, *http.Request) { <-release }
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	start := time.Now()
	err := rc.notifier("/").Notify(ctx, testNotification())

	require.Error(t, err)
	assert.Less(t, time.Since(start), 3*time.Second)
}

func TestWebhookClientSettings(t *testing.T) {
	c := newWebhookHTTPClient(refuseBlockedConnection, nil)
	assert.Equal(t, 5*time.Second, c.Timeout)
	assert.Nil(t, c.Jar, "no cookies")
	require.NotNil(t, c.CheckRedirect)
	assert.ErrorIs(t, c.CheckRedirect(nil, nil), http.ErrUseLastResponse)
	assert.Nil(t, c.Transport.(*http.Transport).Proxy, "a proxy would connect for the dialer, past its check")
}

func TestWebhookNotifierReadsLimitedResponse(t *testing.T) {
	rc := newReceiver(t)
	var written atomic.Int64
	rc.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := make([]byte, 32*1024)
		for i := 0; i < 2000; i++ { // 64 MiB, if nobody stops
			n, err := w.Write(chunk)
			written.Add(int64(n))
			if err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	}

	done := make(chan error, 1)
	go func() { done <- rc.notifier("/").Notify(context.Background(), testNotification()) }()

	select {
	case err := <-done:
		assert.NoError(t, err, "a 2xx is delivered, whatever the body")
	case <-time.After(10 * time.Second):
		t.Fatal("the response was read without a limit")
	}
	assert.Less(t, written.Load(), int64(16*1024*1024))
}

func TestWebhookNotifierErrorsHoldNoSecrets(t *testing.T) {
	rc := newReceiver(t)
	rc.respond = func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte("body-secret-xyz"))
	}
	n := rc.notifier("/hook?token=query-secret")
	err := n.Notify(context.Background(), testNotification())
	require.Error(t, err)
	assertNoSecrets(t, err.Error(), rc, "query-secret")

	// A failure to connect has the URL in the error of the HTTP client.
	rc.srv.Close()
	err = n.Notify(context.Background(), testNotification())
	require.Error(t, err)
	assertNoSecrets(t, err.Error(), rc, "query-secret")
}

func assertNoSecrets(t *testing.T, text string, rc *receiver, more ...string) {
	t.Helper()
	signature := signPayload([]byte("test-key"), 1764579600, rc.body)
	for _, secret := range append(more, "test-key", signature, strings.TrimPrefix(signature, "sha256="), "body-secret-xyz", "token=") {
		assert.NotContains(t, text, secret)
	}
}

func TestProductionClientRefusesLoopback(t *testing.T) {
	rc := newReceiver(t)
	n := rc.notifier("/")
	n.client = newWebhookHTTPClient(refuseBlockedConnection, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // the test server's certificate

	err := n.Notify(context.Background(), testNotification())

	require.Error(t, err)
	assert.Equal(t, int32(0), rc.hits.Load())
}

func clientWithWebhook() *v3.OIDCClient {
	c := notifiableClient()
	c.Spec.Backchannel = &v3.OIDCClientBackchannel{Notification: &v3.OIDCClientBackchannelNotification{
		Webhook: v3.OIDCClientNotificationWebhook{URL: "https://hooks.example.com/rancher", SecretName: "hook-key"},
	}}
	return c
}

func notificationSecret(labels map[string]string, data map[string][]byte) *corev1.Secret {
	return &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: "hook-key", Namespace: secretsNamespace, Labels: labels}, Data: data}
}

func TestWebhookNotifierFactory(t *testing.T) {
	good := map[string]string{"cattle.io/oidc-notification": "true"}
	tests := []struct {
		name    string
		client  *v3.OIDCClient
		secret  *corev1.Secret
		getErr  error
		wantErr string
	}{
		{name: "key from a labelled secret", client: clientWithWebhook(), secret: notificationSecret(good, map[string][]byte{"hmac-key": []byte("k3y")})},
		{name: "no label", client: clientWithWebhook(), secret: notificationSecret(nil, map[string][]byte{"hmac-key": []byte("k3y")}), wantErr: "label"},
		{name: "label is not true", client: clientWithWebhook(), secret: notificationSecret(map[string]string{"cattle.io/oidc-notification": "false"}, map[string][]byte{"hmac-key": []byte("k3y")}), wantErr: "label"},
		{name: "no key", client: clientWithWebhook(), secret: notificationSecret(good, map[string][]byte{"other": []byte("k3y")}), wantErr: "hmac-key"},
		{name: "empty key", client: clientWithWebhook(), secret: notificationSecret(good, map[string][]byte{"hmac-key": {}}), wantErr: "hmac-key"},
		{name: "no secret", client: clientWithWebhook(), getErr: apierrors.NewNotFound(schema.GroupResource{Resource: "secrets"}, "hook-key"), wantErr: "secret"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := gomock.NewController(t)
			secrets := fake.NewMockCacheInterface[*corev1.Secret](ctrl)
			secrets.EXPECT().Get(secretsNamespace, "hook-key").Return(tt.secret, tt.getErr)

			n, err := webhookNotifierFor(secrets, http.DefaultClient, time.Now)(tt.client)

			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				assert.NotContains(t, err.Error(), "k3y")
				assert.Nil(t, n)
				return
			}
			require.NoError(t, err)
			wn, ok := n.(*webhookNotifier)
			require.True(t, ok)
			assert.Equal(t, "https://hooks.example.com/rancher", wn.url)
			assert.Equal(t, []byte("k3y"), wn.key)
		})
	}
}

func TestWebhookNotifierFactoryWithoutWebhook(t *testing.T) {
	ctrl := gomock.NewController(t) // the secret cache must not be read
	factory := webhookNotifierFor(fake.NewMockCacheInterface[*corev1.Secret](ctrl), http.DefaultClient, time.Now)

	for name, client := range map[string]*v3.OIDCClient{
		"no backchannel":  notifiableClient(),
		"no notification": {Spec: v3.OIDCClientSpec{Backchannel: &v3.OIDCClientBackchannel{}}},
		"no webhook url":  {Spec: v3.OIDCClientSpec{Backchannel: &v3.OIDCClientBackchannel{Notification: &v3.OIDCClientBackchannelNotification{}}}},
	} {
		t.Run(name, func(t *testing.T) {
			n, err := factory(client)
			require.NoError(t, err)
			assert.Nil(t, n)
		})
	}
}
