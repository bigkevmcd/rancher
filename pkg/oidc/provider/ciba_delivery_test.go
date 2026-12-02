package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	v3 "github.com/rancher/rancher/pkg/apis/management.cattle.io/v3"
	"github.com/rancher/rancher/pkg/oidc/provider/ciba"
	oidcerror "github.com/rancher/rancher/pkg/oidc/provider/error"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func pendingNotification(mutate func(r *ciba.Request)) *ciba.Request {
	req := notifiableRequest()
	req.Notification = &ciba.NotificationState{State: ciba.NotificationPending}
	if mutate != nil {
		mutate(req)
	}
	return req
}

func TestDeliveryDecision(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(r *ciba.Request)
		want   deliveryAction
	}{
		{"a fresh pending request is sent", nil, deliverSend},
		{"no notification state: nothing", func(r *ciba.Request) { r.Notification = nil }, deliverNothing},
		{"delivered: nothing", func(r *ciba.Request) { r.Notification.State = ciba.NotificationDelivered }, deliverNothing},
		{"failed: nothing", func(r *ciba.Request) { r.Notification.State = ciba.NotificationFailed }, deliverNothing},
		{"skipped: nothing", func(r *ciba.Request) { r.Notification.State = ciba.NotificationSkipped }, deliverNothing},
		{"approved: skip", func(r *ciba.Request) { r.Status = ciba.Approved }, deliverSkip},
		{"denied: skip", func(r *ciba.Request) { r.Status = ciba.Denied }, deliverSkip},
		{"expired: skip", func(r *ciba.Request) { r.ExpiresAt = notificationNow }, deliverSkip},
		{"no user: skip", func(r *ciba.Request) { r.UserID = "" }, deliverSkip},
		{"claimed: not now", func(r *ciba.Request) { r.Notification.ClaimedUntil = notificationNow.Add(time.Second) }, deliverNothing},
		{"claim lapsed: send", func(r *ciba.Request) { r.Notification.ClaimedUntil = notificationNow }, deliverSend},
		{"not due: not now", func(r *ciba.Request) { r.Notification.NextAttemptAt = notificationNow.Add(time.Second) }, deliverNothing},
		{"due: send", func(r *ciba.Request) { r.Notification.NextAttemptAt = notificationNow }, deliverSend},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, deliveryDecision(pendingNotification(tt.mutate), notificationNow))
		})
	}
}

func TestNotificationAfterSuccess(t *testing.T) {
	state := &ciba.NotificationState{State: ciba.NotificationPending, Attempts: 2, LastError: "boom",
		NextAttemptAt: notificationNow, ClaimedUntil: notificationNow.Add(time.Second)}

	got := notificationAfterAttempt(state, nil, notificationNow, notificationNow.Add(time.Minute))

	assert.Equal(t, &ciba.NotificationState{State: ciba.NotificationDelivered, Attempts: 3}, got)
	assert.Equal(t, 2, state.Attempts, "the state given isn't changed")
}

func TestNotificationAfterFailure(t *testing.T) {
	state := &ciba.NotificationState{State: ciba.NotificationPending, Attempts: 1, ClaimedUntil: notificationNow.Add(time.Second)}

	got := notificationAfterAttempt(state, errors.New("the webhook answered with status 500"), notificationNow, notificationNow.Add(time.Minute))

	assert.Equal(t, &ciba.NotificationState{
		State: ciba.NotificationPending, Attempts: 2, LastError: "the webhook answered with status 500",
		NextAttemptAt: notificationNow.Add(2 * time.Second),
	}, got, "the claim is released and the next attempt is scheduled")
}

func TestNotificationAfterFailureAtExpiry(t *testing.T) {
	state := &ciba.NotificationState{State: ciba.NotificationPending, Attempts: 1}

	got := notificationAfterAttempt(state, errors.New("boom"), notificationNow, notificationNow.Add(time.Second))

	assert.Equal(t, ciba.NotificationFailed, got.State, "no time for another attempt")
	assert.True(t, got.NextAttemptAt.IsZero())
}

func TestNotificationAfterFailureKeepsTheErrorShort(t *testing.T) {
	got := notificationAfterAttempt(nil, errors.New(strings.Repeat("x", 1000)), notificationNow, notificationNow.Add(time.Minute))
	assert.LessOrEqual(t, len(got.LastError), 200)
	assert.Equal(t, 1, got.Attempts)
}

// fakeNotifier records the notifications it is given.
type fakeNotifier struct {
	mu       sync.Mutex
	got      []Notification
	deadline []time.Time
	// fail is the error to return, if any.
	fail error
	// block, if set, is called with the first notification and may wait.
	block func()
}

func (f *fakeNotifier) Notify(ctx context.Context, n Notification) error {
	f.mu.Lock()
	f.got = append(f.got, n)
	first := len(f.got) == 1
	if d, ok := ctx.Deadline(); ok {
		f.deadline = append(f.deadline, d)
	}
	fail, block := f.fail, f.block
	f.mu.Unlock()
	if first && block != nil {
		block()
	}
	return fail
}

func (f *fakeNotifier) notifications() []Notification {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.got)
}

func (f *fakeNotifier) setFail(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = err
}

// newNotifyFixture is a CIBA fixture whose client has a webhook, with the fake notifier in place of
// its adapter, and the user alice is u-1.
func newNotifyFixture(t *testing.T, policy string) (*cibaFixture, *fakeNotifier) {
	t.Helper()
	f := newCIBAFixture(t, func(c *v3.OIDCClient) {
		c.Spec.Backchannel.Notification = &v3.OIDCClientBackchannelNotification{
			Webhook:       v3.OIDCClientNotificationWebhook{URL: "https://hooks.example.com/rancher?secret=q", SecretName: "hook-key"},
			FailurePolicy: policy,
		}
	})
	fn := &fakeNotifier{}
	f.handler.notifiers = func(*v3.OIDCClient) (notifier, error) { return fn, nil }
	f.handler.username = func(id string) (string, error) {
		if id == "u-1" {
			return "alice", nil
		}
		return "", errors.New("unknown user")
	}
	f.handler.serverURL = func() string { return "https://rancher.example.com" }
	return f, fn
}

// startAndDeliver starts a request and lets the delivery loop make the first attempt, which isn't made
// while the client waits.
func (f *cibaFixture) startAndDeliver(t *testing.T, hint string, extra ...string) string {
	t.Helper()
	authReqID := f.start(t, hint, extra...)
	f.handler.deliverDue(context.Background())
	return authReqID
}

func TestCreateRequestNotifiesTheApproverOnce(t *testing.T) {
	f, fn := newNotifyFixture(t, "")

	authReqID := f.startAndDeliver(t, "alice", "binding_message", "Restart the web pods", "scope", "read-pods openid")

	got := fn.notifications()
	require.Len(t, got, 1)
	req := f.request(t, authReqID)
	assert.Equal(t, req.ID, got[0].ID)
	assert.Equal(t, "requested", got[0].Type)
	assert.Equal(t, "ops", got[0].Client)
	assert.Equal(t, "ops-agent", got[0].Agent)
	assert.Equal(t, NotificationSubject{ID: "u-1", Username: "alice"}, got[0].Subject)
	assert.Equal(t, []string{"read-pods", "openid"}, got[0].Scopes)
	assert.Equal(t, "Restart the web pods", got[0].BindingMessage)
	assert.Equal(t, int64(120), got[0].ExpiresInSeconds)
	assert.Equal(t, "https://rancher.example.com/dashboard/auth/ciba/"+req.ID, got[0].ApprovalURL)
	assert.Equal(t, 1, got[0].Attempt)

	data, err := json.Marshal(got[0])
	require.NoError(t, err)
	assert.NotContains(t, string(data), authReqID)
	assert.NotContains(t, string(data), strings.TrimPrefix(authReqID, req.ID+"."), "the secret part of the auth_req_id")
	assert.NotContains(t, string(data), req.SecretHash)

	require.NotNil(t, req.Notification)
	assert.Equal(t, ciba.NotificationDelivered, req.Notification.State)
	assert.Equal(t, 1, req.Notification.Attempts)
	assert.True(t, req.Notification.ClaimedUntil.IsZero(), "the claim is released")
}

func TestCreateRequestFirstAttemptIsShort(t *testing.T) {
	f, fn := newNotifyFixture(t, v3.NotificationFailurePolicyFail)
	before := time.Now()

	f.start(t, "alice")

	require.Len(t, fn.deadline, 1)
	assert.LessOrEqual(t, fn.deadline[0].Sub(before), 3*time.Second+500*time.Millisecond)
}

func TestCreateRequestForUnknownHintIsNotNotified(t *testing.T) {
	f, fn := newNotifyFixture(t, "")

	authReqID := f.start(t, "nobody")

	assert.Empty(t, fn.notifications(), "nobody can approve it, and a notification would tell the hint is unknown")
	req := f.request(t, authReqID)
	require.NotNil(t, req.Notification)
	assert.Equal(t, ciba.NotificationSkipped, req.Notification.State)
}

func TestCreateRequestWithoutWebhookIsNotNotified(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	f.clients.clients[cibaClientID].Spec.Backchannel.Notification = nil

	authReqID := f.start(t, "alice")

	assert.Empty(t, fn.notifications())
	assert.Nil(t, f.request(t, authReqID).Notification)
}

func TestCreateRequestContinuesWhenTheFirstNotificationFails(t *testing.T) {
	for _, policy := range []string{"", v3.NotificationFailurePolicyContinue} {
		t.Run("policy "+policy, func(t *testing.T) {
			f, fn := newNotifyFixture(t, policy)
			fn.setFail(errors.New("the webhook answered with status 500"))

			authReqID := f.startAndDeliver(t, "alice")

			req := f.request(t, authReqID)
			assert.Equal(t, &ciba.NotificationState{
				State: ciba.NotificationPending, Attempts: 1, LastError: "the webhook answered with status 500",
				NextAttemptAt: f.clock.Add(time.Second),
			}, req.Notification)
			assert.Equal(t, ciba.Pending, req.Status)
		})
	}
}

func TestCreateRequestFailsWhenTheFirstNotificationFails(t *testing.T) {
	f, fn := newNotifyFixture(t, v3.NotificationFailurePolicyFail)
	fn.setFail(errors.New("the webhook answered with status 500"))

	w := f.authorize(authForm("alice"))

	assert.Equal(t, http.StatusServiceUnavailable, w.Code)
	var body oidcerror.Error
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	assert.Equal(t, oidcerror.ServerError, body.Error)
	assert.Equal(t, "the approver could not be notified", body.ErrorDescription)
	assert.Empty(t, f.secrets.Items, "the request is deleted, so that the agent doesn't wait for nobody")
}

func TestCreateRequestWithFailPolicyKeepsTheRequestWhenNotified(t *testing.T) {
	f, _ := newNotifyFixture(t, v3.NotificationFailurePolicyFail)

	f.start(t, "alice")

	assert.Len(t, f.secrets.Items, 1)
}

func TestCreateRequestWhenTheNotifierCantBeBuilt(t *testing.T) {
	for policy, wantStatus := range map[string]int{"Continue": http.StatusOK, "Fail": http.StatusServiceUnavailable} {
		t.Run(policy, func(t *testing.T) {
			f, _ := newNotifyFixture(t, policy)
			f.handler.notifiers = func(*v3.OIDCClient) (notifier, error) {
				return nil, errors.New("the notification secret has no hmac-key")
			}

			w := f.authorize(authForm("alice"))

			assert.Equal(t, wantStatus, w.Code)
		})
	}
}

func TestDeliveryLoopRetriesUntilDelivered(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	fn.setFail(errors.New("the webhook answered with status 500"))
	authReqID := f.startAndDeliver(t, "alice")
	require.Len(t, fn.notifications(), 1)

	f.clock = f.clock.Add(time.Second) // due
	f.handler.deliverDue(context.Background())
	got := fn.notifications()
	require.Len(t, got, 2)
	assert.Equal(t, 2, got[1].Attempt)
	assert.Equal(t, ciba.NotificationPending, f.request(t, authReqID).Notification.State)

	fn.setFail(nil)
	f.clock = f.clock.Add(2 * time.Second) // the second wait
	f.handler.deliverDue(context.Background())
	require.Len(t, fn.notifications(), 3)
	state := f.request(t, authReqID).Notification
	assert.Equal(t, ciba.NotificationDelivered, state.State)
	assert.Equal(t, 3, state.Attempts)
	assert.Empty(t, state.LastError)

	f.clock = f.clock.Add(time.Minute)
	f.handler.deliverDue(context.Background())
	assert.Len(t, fn.notifications(), 3, "delivered once, not again")
}

func TestDeliveryLoopWaitsUntilDue(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	fn.setFail(errors.New("boom"))
	f.startAndDeliver(t, "alice")

	f.clock = f.clock.Add(500 * time.Millisecond)
	f.handler.deliverDue(context.Background())

	assert.Len(t, fn.notifications(), 1)
}

func TestDeliveryLoopStopsAtExpiry(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	fn.setFail(errors.New("boom"))
	authReqID := f.startAndDeliver(t, "alice") // expires in 120 seconds
	f.clock = f.clock.Add(121 * time.Second)

	f.handler.deliverDue(context.Background())

	assert.Len(t, fn.notifications(), 1, "no attempt for an expired request")
	assert.Equal(t, ciba.NotificationSkipped, f.request(t, authReqID).Notification.State)
}

func TestDeliveryLoopGivesUpWhenThereIsNoTimeForAnotherAttempt(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	fn.setFail(errors.New("boom"))
	authReqID := f.startAndDeliver(t, "alice")
	f.clock = f.clock.Add(119500 * time.Millisecond) // the next attempt would be after the expiry

	f.handler.deliverDue(context.Background())

	require.Len(t, fn.notifications(), 2)
	assert.Equal(t, ciba.NotificationFailed, f.request(t, authReqID).Notification.State)
	f.clock = f.clock.Add(time.Second)
	f.handler.deliverDue(context.Background())
	assert.Len(t, fn.notifications(), 2)
}

func TestDeliveryLoopSkipsDecidedRequests(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	fn.setFail(errors.New("boom"))
	authReqID := f.startAndDeliver(t, "alice")
	require.Equal(t, http.StatusNoContent, f.approve("user-1", idOf(authReqID)).Code)
	f.clock = f.clock.Add(time.Second)

	f.handler.deliverDue(context.Background())

	assert.Len(t, fn.notifications(), 1, "nobody needs alerting to a decided request")
	assert.Equal(t, ciba.NotificationSkipped, f.request(t, authReqID).Notification.State)
}

func TestDeliveryLoopSkipsRequestsOfAClientWithoutWebhook(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	fn.setFail(errors.New("boom"))
	authReqID := f.startAndDeliver(t, "alice")
	f.clients.clients[cibaClientID].Spec.Backchannel.Notification = nil
	f.clock = f.clock.Add(time.Second)

	f.handler.deliverDue(context.Background())

	assert.Len(t, fn.notifications(), 1)
	assert.Equal(t, ciba.NotificationSkipped, f.request(t, authReqID).Notification.State)
}

func TestTwoDeliveryLoopsSendOnce(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	fn.setFail(errors.New("boom"))
	authReqID := f.startAndDeliver(t, "alice")
	f.clock = f.clock.Add(time.Second)
	fn.setFail(nil)

	// The first loop is in the middle of sending when the second looks.
	sending, release := make(chan struct{}), make(chan struct{})
	fn.mu.Lock()
	fn.got = nil
	fn.block = func() { close(sending); <-release }
	fn.mu.Unlock()
	done := make(chan struct{})
	go func() { defer close(done); f.handler.deliverDue(context.Background()) }()
	<-sending

	f.handler.deliverDue(context.Background())
	close(release)
	<-done

	assert.Len(t, fn.notifications(), 1, "the request was claimed")
	assert.Equal(t, ciba.NotificationDelivered, f.request(t, authReqID).Notification.State)
}

func TestDeliveryLoopSendsAgainWhenTheClaimLapses(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	fn.setFail(errors.New("boom"))
	f.startAndDeliver(t, "alice")
	fn.setFail(nil)
	// A replica claimed the request, and died.
	for _, s := range f.secrets.Items {
		var data ciba.Request
		require.NoError(t, json.Unmarshal(s.Data["request"], &data))
		data.Notification.NextAttemptAt = time.Time{}
		data.Notification.ClaimedUntil = f.clock.Add(30 * time.Second)
		s.Data["request"], _ = json.Marshal(data)
	}

	f.clock = f.clock.Add(29 * time.Second)
	f.handler.deliverDue(context.Background())
	assert.Len(t, fn.notifications(), 1, "still claimed")

	f.clock = f.clock.Add(2 * time.Second)
	f.handler.deliverDue(context.Background())
	assert.Len(t, fn.notifications(), 2)
}

func TestDeliveryLoopOnlyRunsWhileEnabled(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	fn.setFail(errors.New("boom"))
	f.startAndDeliver(t, "alice")
	f.clock = f.clock.Add(time.Second)
	fn.setFail(nil)
	var enabled atomic.Bool
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.handler.runDeliveries(ctx, 5*time.Millisecond, enabled.Load)
	}()

	time.Sleep(60 * time.Millisecond)
	assert.Len(t, fn.notifications(), 1, "disabled")

	enabled.Store(true)
	assert.Eventually(t, func() bool { return len(fn.notifications()) == 2 }, 2*time.Second, 5*time.Millisecond)
	cancel()
	<-done
}

// authorizeWhileBlocked sends a request while the notifier is blocked, and reports whether the
// response came back without waiting for the notifier. The notifier is released afterwards.
func authorizeWhileBlocked(t *testing.T, f *cibaFixture, fn *fakeNotifier, hint string) bool {
	t.Helper()
	release := make(chan struct{})
	fn.block = func() { <-release }
	defer close(release)

	done := make(chan struct{})
	go func() {
		defer close(done)
		f.authorize(authForm(hint))
	}()
	select {
	case <-done:
		return true
	case <-time.After(time.Second):
		return false
	}
}

func TestCreateRequestDoesNotWaitForTheNotifier(t *testing.T) {
	// A known user must not be slower than an unknown hint, or the client could tell them apart.
	for _, hint := range []string{"alice", "nobody"} {
		t.Run(hint, func(t *testing.T) {
			f, fn := newNotifyFixture(t, "")
			assert.True(t, authorizeWhileBlocked(t, f, fn, hint), "the response waited for the notifier")
		})
	}
}

func TestCreateRequestLeavesTheNotificationToTheLoop(t *testing.T) {
	f, fn := newNotifyFixture(t, "")

	authReqID := f.start(t, "alice")

	assert.Empty(t, fn.notifications(), "nothing is sent in the request path")
	assert.Equal(t, &ciba.NotificationState{State: ciba.NotificationPending}, f.request(t, authReqID).Notification,
		"pending, unclaimed and due at once")

	f.handler.deliverDue(context.Background())
	got := fn.notifications()
	require.Len(t, got, 1)
	assert.Equal(t, 1, got[0].Attempt)
	assert.Equal(t, ciba.NotificationDelivered, f.request(t, authReqID).Notification.State)
}

func TestCreateRequestWakesTheDeliveryLoop(t *testing.T) {
	f, fn := newNotifyFixture(t, "")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		// The tick is far off: only the signal can get the request delivered in time.
		f.handler.runDeliveries(ctx, time.Hour, func() bool { return true })
	}()

	f.start(t, "alice")

	assert.Eventually(t, func() bool { return len(fn.notifications()) == 1 }, 2*time.Second, 5*time.Millisecond)
	cancel()
	<-done
}

func TestCreateRequestWakesTheLoopForUnknownHintToo(t *testing.T) {
	f, _ := newNotifyFixture(t, "")
	f.start(t, "nobody")
	assert.Len(t, f.handler.wake, 1, "known and unknown hints are alike: the loop is woken for both")
}

func TestFailPolicyRefusesAnyHintWhenTheWebhookIsUnreachable(t *testing.T) {
	var bodies []string
	for _, hint := range []string{"alice", "nobody"} {
		t.Run(hint, func(t *testing.T) {
			f, fn := newNotifyFixture(t, v3.NotificationFailurePolicyFail)
			fn.setFail(errors.New("the webhook answered with status 500"))

			w := f.authorize(authForm(hint))

			assert.Equal(t, http.StatusServiceUnavailable, w.Code)
			assert.Len(t, fn.notifications(), 1, "the attempt is made for an unknown hint too")
			assert.Empty(t, f.secrets.Items, "the request is deleted")
			bodies = append(bodies, w.Body.String())
		})
	}
	require.Len(t, bodies, 2)
	assert.Equal(t, bodies[0], bodies[1], "the same answer")
}

func TestFailPolicyAcceptsAnyHintWhenTheWebhookIsReachable(t *testing.T) {
	shapes := map[string]string{}
	for _, hint := range []string{"alice", "nobody"} {
		t.Run(hint, func(t *testing.T) {
			f, fn := newNotifyFixture(t, v3.NotificationFailurePolicyFail)

			w := f.authorize(authForm(hint))

			require.Equal(t, http.StatusOK, w.Code, w.Body.String())
			var resp map[string]any
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
			resp["auth_req_id"] = "x"
			shape, _ := json.Marshal(resp)
			shapes[hint] = string(shape)
			require.Len(t, fn.notifications(), 1)
			assert.Len(t, f.secrets.Items, 1)
		})
	}
	assert.Equal(t, shapes["alice"], shapes["nobody"])
}

func TestFailPolicyUnknownHintIsNotifiedAsUnresolvedAndSkipped(t *testing.T) {
	f, fn := newNotifyFixture(t, v3.NotificationFailurePolicyFail)

	authReqID := f.start(t, "nobody")

	got := fn.notifications()
	require.Len(t, got, 1)
	assert.True(t, got[0].Unresolved)
	assert.Equal(t, NotificationSubject{}, got[0].Subject)
	state := f.request(t, authReqID).Notification
	assert.Equal(t, ciba.NotificationSkipped, state.State, "nobody can approve it, it is never delivered again")
	assert.True(t, state.ClaimedUntil.IsZero())
	assert.True(t, state.NextAttemptAt.IsZero())

	f.clock = f.clock.Add(time.Minute)
	f.handler.deliverDue(context.Background())
	assert.Len(t, fn.notifications(), 1, "never retried")
}

func TestFailPolicyKnownUserIsNotifiedAsResolved(t *testing.T) {
	f, fn := newNotifyFixture(t, v3.NotificationFailurePolicyFail)

	authReqID := f.start(t, "alice")

	got := fn.notifications()
	require.Len(t, got, 1)
	assert.False(t, got[0].Unresolved)
	assert.Equal(t, "alice", got[0].Subject.Username)
	assert.Equal(t, ciba.NotificationDelivered, f.request(t, authReqID).Notification.State)
}

func TestContinuePolicyNeverSendsAnUnresolvedNotification(t *testing.T) {
	f, fn := newNotifyFixture(t, v3.NotificationFailurePolicyContinue)

	f.start(t, "nobody")
	f.handler.deliverDue(context.Background())

	assert.Empty(t, fn.notifications())
}
