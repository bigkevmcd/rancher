package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"syscall"
	"time"

	v3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	corecontrollers "github.com/rancher/wrangler/v3/pkg/generated/controllers/core/v1"
	corev1 "k8s.io/api/core/v1"
)

// notifier tells the approver of a request that it waits. It is the port of the notification: how the
// approver is reached is up to the adapter, and whoever calls it decides when to try again. A nil
// notifier means the client has no notification. Notify returns nil only if the notification was
// received. The error is safe to log and store: it holds no key, signature or response.
type notifier interface {
	Notify(ctx context.Context, n Notification) error
}

const (
	webhookTimeout     = 5 * time.Second
	webhookMaxResponse = 64 * 1024
	webhookUserAgent   = "Rancher-CIBA-Notifier/1"
)

// webhookNotifier is the default notifier: a JSON POST, signed with a key both sides share, to a service
// which delivers it to the approver by whatever means it has.
type webhookNotifier struct {
	url    string
	key    []byte
	client *http.Client
	now    func() time.Time
}

// Notify posts the notification. Any 2xx status is delivered. The receiver is told the ID of the
// notification twice, as the idempotency key, as delivery is at least once.
func (w *webhookNotifier) Notify(ctx context.Context, n Notification) error {
	body, err := json.Marshal(n)
	if err != nil {
		return errors.New("the notification can't be encoded")
	}
	timestamp := w.now().Unix()
	return postWebhook(ctx, w.client, w.url, body, map[string]string{
		"X-Rancher-Notification-Id": n.ID,
		"Idempotency-Key":           n.ID,
		"X-Rancher-Timestamp":       strconv.FormatInt(timestamp, 10),
		"X-Rancher-Signature":       signPayload(w.key, timestamp, body),
	})
}

// checkWebhookURL returns an error unless the URL is an https URL.
func checkWebhookURL(webhookURL string) error {
	if u, err := url.Parse(webhookURL); err != nil || u.Scheme != "https" || u.Host == "" {
		return errors.New("the webhook URL is not an https URL")
	}
	return nil
}

// postWebhook posts a JSON body with the headers to an https URL, and returns nil only if the status is
// 2xx. The error holds neither the URL, nor the headers, nor what the receiver said.
func postWebhook(ctx context.Context, client *http.Client, webhookURL string, body []byte, headers map[string]string) error {
	if err := checkWebhookURL(webhookURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(body))
	if err != nil {
		// The error of the request holds the URL, which may hold a secret in its query.
		return errors.New("the webhook request can't be made")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", webhookUserAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return describeTransportError(err)
	}
	defer resp.Body.Close()
	// What the receiver says is of no use, and is not trusted: read a little of it, so that a slow
	// body can't hold this up, and drop it.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, webhookMaxResponse))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("the webhook answered with status %d", resp.StatusCode)
	}
	return nil
}

// describeTransportError names what went wrong without the URL, which the error of the HTTP client
// has, with its query.
func describeTransportError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return errors.New("the webhook request timed out")
	case errors.Is(err, context.Canceled):
		return errors.New("the webhook request was canceled")
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return errors.New("the webhook request timed out")
	}
	return fmt.Errorf("the webhook request failed: %v", err)
}

// newWebhookHTTPClient returns the client which sends notifications. It doesn't follow redirects, keep
// cookies or use a proxy, and gives up after webhookTimeout. control checks each connection once its
// address is known, see refuseBlockedConnection: the check is of the address which is connected to,
// not of the name, so that a name which resolves to a blocked address is refused too.
func newWebhookHTTPClient(control func(network, address string, c syscall.RawConn) error, tlsConfig *tls.Config) *http.Client {
	dialer := &net.Dialer{Timeout: webhookTimeout, Control: control}
	return &http.Client{
		Timeout: webhookTimeout,
		Transport: &http.Transport{
			Proxy:               nil,
			DialContext:         dialer.DialContext,
			TLSClientConfig:     tlsConfig,
			TLSHandshakeTimeout: webhookTimeout,
			ForceAttemptHTTP2:   true,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// blockedAddress reports whether a webhook may not be reached at the address: loopback, link-local
// (which has the metadata service of clouds, 169.254.169.254), unspecified (which is this host) and
// multicast. Private ranges are allowed, as a webhook is often inside the network.
func blockedAddress(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() || addr.IsMulticast()
}

// refuseBlockedConnection is the control of the dialer of production: it refuses an address which is
// blocked, or which can't be read.
func refuseBlockedConnection(_, address string, _ syscall.RawConn) error {
	addrPort, err := netip.ParseAddrPort(address)
	if err != nil || blockedAddress(addrPort.Addr()) {
		return errors.New("refusing to connect to a loopback, link-local or unspecified address")
	}
	return nil
}

const (
	// notificationSecretLabel must be "true" on the Secret which holds the key of a webhook. It keeps
	// a client from naming a Secret which holds anything else.
	notificationSecretLabel = "cattle.io/oidc-notification"
	// notificationKeyName is the key of the Secret which holds the HMAC key.
	notificationKeyName = "hmac-key"
)

// notifierFactory returns the notifier of a client, or nil if the client has none.
type notifierFactory func(client *v3.OIDCClient) (notifier, error)

// notificationWebhook returns the webhook of a client, or nil if it has none.
func notificationWebhook(client *v3.OIDCClient) *v3.OIDCClientNotificationWebhook {
	if client.Spec.Backchannel == nil || client.Spec.Backchannel.Notification == nil {
		return nil
	}
	if webhook := &client.Spec.Backchannel.Notification.Webhook; webhook.URL != "" {
		return webhook
	}
	return nil
}

// failurePolicyIsFail reports whether a request is refused when the first notification fails. Anything
// but Fail is Continue.
func failurePolicyIsFail(client *v3.OIDCClient) bool {
	return client.Spec.Backchannel != nil && client.Spec.Backchannel.Notification != nil &&
		client.Spec.Backchannel.Notification.FailurePolicy == v3.NotificationFailurePolicyFail
}

// notificationKey returns the HMAC key of a Secret, if it is one for notifications.
func notificationKey(secret *corev1.Secret) ([]byte, error) {
	if secret.Labels[notificationSecretLabel] != "true" {
		return nil, fmt.Errorf("the notification secret doesn't have the label %s=true", notificationSecretLabel)
	}
	key := secret.Data[notificationKeyName]
	if len(key) == 0 {
		return nil, fmt.Errorf("the notification secret has no %s", notificationKeyName)
	}
	return key, nil
}

// webhookNotifierFor returns the default notifierFactory. The Secret of a webhook is in the namespace
// of the secrets of OIDC clients, which the provider reads already. It is read for each delivery, so
// that a key which is rotated is used at once.
func webhookNotifierFor(secrets corecontrollers.SecretCache, client *http.Client, now func() time.Time) notifierFactory {
	return func(c *v3.OIDCClient) (notifier, error) {
		webhook := notificationWebhook(c)
		if webhook == nil {
			return nil, nil
		}
		secret, err := secrets.Get(secretsNamespace, webhook.SecretName)
		if err != nil {
			return nil, fmt.Errorf("the notification secret can't be read: %w", err)
		}
		key, err := notificationKey(secret)
		if err != nil {
			return nil, err
		}
		return &webhookNotifier{url: webhook.URL, key: key, client: client, now: now}, nil
	}
}
