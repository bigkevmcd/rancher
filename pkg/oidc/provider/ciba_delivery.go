package provider

import (
	"context"
	"errors"
	"strings"
	"time"

	v3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	"github.com/rancher/rancher/pkg/oidc/provider/ciba"
	oidcerror "github.com/rancher/rancher/pkg/oidc/provider/error"
	"github.com/sirupsen/logrus"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/labels"
)

// Delivery of notifications. With the failure policy Continue, nothing is sent while the client waits:
// the delivery loop, which a new request wakes, sends the notification and tries again until the request
// expires. With Fail, the first attempt is made while the client waits, for every request, so that a
// refusal doesn't tell if the user exists, and the loop makes the others. Delivery is at
// least once: a replica which dies after sending leaves the request claimed, and another sends it again
// when the claim lapses. The receiver drops repeats by the idempotency key. What is decided is in the
// pure functions of this file, the effects are in the methods of cibaHandler.

const (
	// notificationClaim is how long the replica which sends a request holds it.
	notificationClaim = 30 * time.Second
	// notificationMaxError is the longest LastError.
	notificationMaxError = 200
	// notificationLoopInterval is how often the delivery loop looks for requests which are due.
	notificationLoopInterval = 5 * time.Second
	// notificationFirstAttemptTimeout is how long a request of a client with the Fail policy waits for the
	// first attempt.
	notificationFirstAttemptTimeout = 3 * time.Second
)

// deliveryAction is what is to be done for a request.
type deliveryAction int

const (
	// deliverNothing: not now, or never.
	deliverNothing deliveryAction = iota
	// deliverSend: claim the request and send it.
	deliverSend
	// deliverSkip: the request needs no notification anymore.
	deliverSkip
)

// deliveryDecision says what the delivery loop does with a request. A request which was decided or has
// expired is skipped, as there is nobody to alert, and so is one with no user: it can't be approved, and
// a notification would show that the user the client named is unknown.
func deliveryDecision(req *ciba.Request, now time.Time) deliveryAction {
	state := req.Notification
	if state == nil || state.State != ciba.NotificationPending {
		return deliverNothing
	}
	if req.Status != ciba.Pending || req.Expired(now) || req.UserID == "" {
		return deliverSkip
	}
	if now.Before(state.ClaimedUntil) || now.Before(state.NextAttemptAt) {
		return deliverNothing
	}
	return deliverSend
}

// notificationAfterAttempt returns the state after an attempt which ended with err, or succeeded if it
// is nil. It releases the claim. A failure schedules the next attempt, or ends the delivery if there is
// no time or no attempt left. The state given isn't changed, and may be nil.
func notificationAfterAttempt(state *ciba.NotificationState, err error, now, expiresAt time.Time) *ciba.NotificationState {
	attempts := 1
	if state != nil {
		attempts = state.Attempts + 1
	}
	after := &ciba.NotificationState{Attempts: attempts}
	if err == nil {
		after.State = ciba.NotificationDelivered
		return after
	}
	after.LastError = shorten(err.Error(), notificationMaxError)
	if next, ok := nextAttempt(after, now, expiresAt); ok {
		after.State = ciba.NotificationPending
		after.NextAttemptAt = next
	} else {
		after.State = ciba.NotificationFailed
	}
	return after
}

func shorten(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}

// initialNotificationState is the state of a new request of a client with a webhook. With the policy
// Continue, a request which asks no known user is skipped, and the others are pending and due at once:
// the delivery loop, which is woken, sends them, and nothing is sent while the client waits. With
// the policy Fail, every request is pending and claimed by the request which creates it, which makes the
// first attempt, so that the delivery loop leaves it alone for the while. If the request is lost before
// the attempt is recorded, the claim lapses, and the loop skips one which asks no user.
func initialNotificationState(userID string, now time.Time, fail bool) *ciba.NotificationState {
	if fail {
		return &ciba.NotificationState{State: ciba.NotificationPending, ClaimedUntil: now.Add(notificationClaim)}
	}
	if userID == "" {
		return &ciba.NotificationState{State: ciba.NotificationSkipped}
	}
	return &ciba.NotificationState{State: ciba.NotificationPending}
}

// deliver sends the notification of a request: the notifier of the client is built, and the
// notification, with the username of the approver, is sent. The error is safe to store and log.
func (h *cibaHandler) deliver(ctx context.Context, client *v3.OIDCClient, req *ciba.Request) error {
	n, err := h.notifiers(client)
	if err != nil {
		return err
	}
	if n == nil {
		return errors.New("the client has no webhook")
	}
	var username string
	// There is no user to look up for an unresolved request.
	if h.username != nil && req.UserID != "" {
		if username, err = h.username(req.UserID); err != nil {
			return errors.New("the username of the approver can't be looked up")
		}
	}
	notification := newNotification(req, client, username, h.now())
	if h.contact != nil && req.UserID != "" {
		// Only a convenience, so that a receiver can find the user by email: no contact is no failure.
		if contact, err := h.contact(req.UserID); err == nil {
			notification.Subject.Contact = contact
		}
	}
	if h.serverURL != nil {
		notification.ApprovalURL = approvalURL(h.serverURL(), req.ID)
	}
	return n.Notify(ctx, notification)
}

// notifyFirst makes the first attempt to notify the approver of a request just created, while the client
// waits for the answer. It is only made for clients with the Fail policy, for every request, including one
// whose hint named no user, which is sent as unresolved (see Notification): so that the time taken and
// the outcome depend on the webhook only. If it fails, the client is refused and the request deleted. If
// it succeeds, the notification of a request with no user is over, as nobody can approve it, and the
// others are recorded as delivered.
func (h *cibaHandler) notifyFirst(ctx context.Context, client *v3.OIDCClient, req *ciba.Request) *oidcerror.Error {
	ctx, cancel := context.WithTimeout(ctx, notificationFirstAttemptTimeout)
	defer cancel()
	err := h.deliver(ctx, client, req)
	h.logDelivery(req.ID, client.Name, req.Notification.Attempts+1, err)

	if err != nil && failurePolicyIsFail(client) {
		if delErr := h.store.Delete(req.ID); delErr != nil {
			logrus.Errorf("[OIDC provider] failed to delete backchannel request %s: %v", req.ID, delErr)
		}
		return errApproverNotNotified
	}
	if req.UserID == "" {
		h.skip(req.ID, "it asks no user")
		return nil
	}
	h.recordAttempt(req.ID, err, req.ExpiresAt)
	return nil
}

// recordAttempt stores the state after an attempt, if the request is still waiting for it.
func (h *cibaHandler) recordAttempt(id string, err error, expiresAt time.Time) {
	now := h.now()
	_, updateErr := h.store.Update(id, func(r *ciba.Request) error {
		if r.Notification == nil || r.Notification.State != ciba.NotificationPending {
			return errNotificationNotPending
		}
		r.Notification = notificationAfterAttempt(r.Notification, err, now, expiresAt)
		return nil
	})
	if updateErr != nil && !errors.Is(updateErr, errNotificationNotPending) && !apierrors.IsNotFound(updateErr) {
		logrus.Errorf("[OIDC provider] failed to record notification of backchannel request %s: %v", id, updateErr)
	}
}

var errNotificationNotPending = errors.New("the notification isn't pending")

// logDelivery logs the outcome of an attempt: the request and the client, never the URL, the key, the
// signature or what was sent. The error is safe, see notifier.
func (h *cibaHandler) logDelivery(id, clientName string, attempt int, err error) {
	if err != nil {
		logrus.Warnf("[OIDC provider] notification of backchannel request %s of client %s failed (attempt %d): %v", id, clientName, attempt, err)
		return
	}
	logrus.Infof("[OIDC provider] notification of backchannel request %s of client %s delivered (attempt %d)", id, clientName, attempt)
}

// runDeliveries runs the delivery loop until the context is done. It looks for requests which are due
// at every tick, and when it is woken by a new request. Nothing is done while enabled returns false. Every replica runs it: a request is claimed before it is sent, so that one sends it.
func (h *cibaHandler) runDeliveries(ctx context.Context, every time.Duration, enabled func() bool) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-h.wake:
		}
		if enabled() {
			h.deliverDue(ctx)
		}
	}
}

// deliverDue delivers the notifications which are due. The requests are read from the cache, which may
// be behind: deliverOne reads each again before it acts.
func (h *cibaHandler) deliverDue(ctx context.Context) {
	requests, err := h.store.ListAll()
	if err != nil {
		logrus.Errorf("[OIDC provider] failed to list backchannel requests: %v", err)
		return
	}
	now := h.now()
	for _, req := range requests {
		if ctx.Err() != nil {
			return
		}
		if deliveryDecision(req, now) != deliverNothing {
			h.deliverOne(ctx, req.ID)
		}
	}
}

var errNothingToDeliver = errors.New("nothing to deliver")

// deliverOne skips the request or claims it and sends it, as it is stored now. The claim is an update
// of the stored request, which fails if another replica changed it in between, so of those which claim
// it at once, one sends.
func (h *cibaHandler) deliverOne(ctx context.Context, id string) {
	now := h.now()
	var action deliveryAction
	req, err := h.store.Update(id, func(r *ciba.Request) error {
		action = deliveryDecision(r, now)
		switch action {
		case deliverSkip:
			r.Notification = &ciba.NotificationState{State: ciba.NotificationSkipped, Attempts: r.Notification.Attempts, LastError: r.Notification.LastError}
		case deliverSend:
			r.Notification.ClaimedUntil = now.Add(notificationClaim)
		default:
			return errNothingToDeliver
		}
		return nil
	})
	if err != nil {
		if !errors.Is(err, errNothingToDeliver) && !apierrors.IsNotFound(err) {
			logrus.Errorf("[OIDC provider] failed to claim backchannel request %s for notification: %v", id, err)
		}
		return
	}
	if action == deliverSkip {
		logrus.Infof("[OIDC provider] notification of backchannel request %s skipped", id)
		return
	}

	client, err := h.clientByID(req.ClientID)
	if err != nil {
		// The claim lapses, and the request is tried again.
		logrus.Errorf("[OIDC provider] failed to look up the client of backchannel request %s: %v", id, err)
		return
	}
	if client == nil || notificationWebhook(client) == nil {
		// The client or its webhook was removed since the request was made.
		h.skip(id, "the client has no webhook")
		return
	}
	ctx, cancel := context.WithTimeout(ctx, webhookTimeout)
	defer cancel()
	err = h.deliver(ctx, client, req)
	h.logDelivery(id, client.Name, req.Notification.Attempts+1, err)
	h.recordAttempt(id, err, req.ExpiresAt)
}

// skip ends the notification of a request, for the reason, which is logged.
func (h *cibaHandler) skip(id, reason string) {
	_, err := h.store.Update(id, func(r *ciba.Request) error {
		if r.Notification == nil || r.Notification.State != ciba.NotificationPending {
			return errNotificationNotPending
		}
		r.Notification.State = ciba.NotificationSkipped
		r.Notification.ClaimedUntil = time.Time{}
		r.Notification.NextAttemptAt = time.Time{}
		return nil
	})
	if err != nil && !errors.Is(err, errNotificationNotPending) && !apierrors.IsNotFound(err) {
		logrus.Errorf("[OIDC provider] failed to skip notification of backchannel request %s: %v", id, err)
	}
	logrus.Infof("[OIDC provider] notification of backchannel request %s skipped: %s", id, reason)
}

// clientByID returns the client with the client ID, or nil if there is none.
func (h *cibaHandler) clientByID(clientID string) (*v3.OIDCClient, error) {
	clients, err := h.oidc.List(labels.Everything())
	if err != nil {
		return nil, err
	}
	for _, c := range clients {
		if c.Status.ClientID == clientID {
			return c, nil
		}
	}
	return nil, nil
}
