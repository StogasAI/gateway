package stogas

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
)

// A request whose hold finds its customer credential's check due runs the check beside itself, with
// the secret that it opened, so only credentials that requests use are checked and no gateway polls
// for checks. Members and Control check a credential at once after a change, and the database
// decides when the next check is due (byok_record_check). Its claim lets one gateway check for the
// fleet. A request never waits for a check and never fails because of one.
const (
	// Requests' checks take all of the checker's slots but one, which stays for the checks that
	// someone waits for: a member's and Control's.
	dueCheckLimit = byokCheckLimit - 1
	// A check ends well within its two-minute claim, so no other gateway claims it meanwhile.
	dueCheckTimeout = 90 * time.Second
)

type dueCheckStore interface {
	ClaimByokCheck(context.Context, *billing.ByokCheckTarget) (bool, error)
	RecordByokCheck(context.Context, *billing.ByokCheckTarget, string, *billing.AzureDiscoveryResult) (*billing.ByokCheckRecord, error)
	RecordByokCheckFailure(context.Context, *billing.ByokCheckTarget) (*billing.ByokCheckRecord, error)
}

type dueChecks struct {
	ctx     context.Context
	store   dueCheckStore
	checker *byokChecker
	slots   chan struct{}
	// The credentials whose checks run here.
	running sync.Map
	checks  sync.WaitGroup
}

func newDueChecks(ctx context.Context, store dueCheckStore, checker *byokChecker) *dueChecks {
	return &dueChecks{ctx: ctx, store: store, checker: checker, slots: make(chan struct{}, dueCheckLimit)}
}

// start runs the due check of the customer credential that authorization holds, unless one runs here
// already or every slot for requests' checks is taken. The check stays due until a gateway claims
// it, so a later request starts it.
func (c *dueChecks) start(authorization *billing.Authorization) {
	if c == nil || authorization == nil || !authorization.CheckDue || authorization.UpstreamByok == "" ||
		authorization.UpstreamByok == billing.ManagedUpstreamByok {
		return
	}
	id := authorization.UpstreamByok
	if _, running := c.running.LoadOrStore(id, struct{}{}); running {
		return
	}
	select {
	case c.slots <- struct{}{}:
	default:
		c.running.Delete(id)
		return
	}
	target := &billing.ByokCheckTarget{
		Grant:           billing.ByokCheckGrant{OrganizationID: authorization.OrganizationID, ByokID: id},
		Provider:        authorization.ProviderKey,
		EncryptedSecret: authorization.UpstreamByokEnvelope,
		Target:          authorization.UpstreamByokTarget,
		AzureAccountID:  authorization.AzureAccountID,
	}
	stored, secret := authorization.UpstreamByokStored, authorization.UpstreamByokSecret
	c.checks.Add(1)
	go func() {
		defer c.checks.Done()
		defer c.running.Delete(id)
		defer func() { <-c.slots }()
		c.run(target, stored, secret)
	}()
}

// wait waits for the checks that run, which end once their context ends.
func (c *dueChecks) wait() {
	c.checks.Wait()
}

// run claims and runs the check, and records the result. A check that stops before it records leaves
// the check due again when the claim ends. A stored secret that cannot serve the target stored
// beside it is a failure of ours, which the credential shows and operators are alerted to.
func (c *dueChecks) run(target *billing.ByokCheckTarget, stored bool, secret string) {
	ctx, cancel := context.WithTimeout(c.ctx, dueCheckTimeout)
	defer cancel()
	reason := ""
	switch claimed, err := c.store.ClaimByokCheck(ctx, target); {
	case err != nil:
		reason = "claim_failed"
	case claimed:
		reason = c.check(ctx, target, stored, secret)
	}
	if reason == "" || c.ctx.Err() != nil {
		return
	}
	severity := "warning"
	if reason == "target_mismatch" {
		severity = "error"
	}
	writeOperationalLog(operationalLogEvent{Event: "credential_check_failed", ReasonCode: reason, Severity: severity})
}

// check runs a claimed check and records it, and returns a code-owned reason when it records nothing
// or records our failure.
func (c *dueChecks) check(ctx context.Context, target *billing.ByokCheckTarget, stored bool, secret string) string {
	found, failure, err := c.checker.run(ctx, target.Grant.OrganizationID, target.Provider, secret, target.Target, target.AzureAccountID, target.StartedAt)
	if err != nil || ctx.Err() != nil {
		// A check cut short by this gateway's bound or shutdown cannot tell what the provider says.
		return "check_stopped"
	}
	if stored {
		if failure, err = storedByokFailure(target.Provider, failure); err != nil {
			if _, err := c.store.RecordByokCheckFailure(ctx, target); err != nil {
				return "record_failed"
			}
			return "target_mismatch"
		}
	}
	message, discovery := failure.message, (*billing.AzureDiscoveryResult)(nil)
	if found != nil {
		message, discovery = azureDiscoveryOutcome(found, nil)
	}
	// A newer check, a new secret or a deletion makes the check moot.
	_, err = c.store.RecordByokCheck(ctx, target, message, discovery)
	if err != nil && !errors.Is(err, billing.ErrByokCheckChanged) && !errors.Is(err, billing.ErrByokCheckNotFound) {
		return "record_failed"
	}
	return ""
}
