package httpweb

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	appdiagnostics "postlane/internal/application/diagnostics"
	"postlane/internal/application/operations"
	domaindelivery "postlane/internal/domain/delivery"
	domainidentity "postlane/internal/domain/identity"
)

// accountRow is an account with the addresses it uses.
type accountRow struct {
	domainidentity.Account
	Addresses []string
}

// Application reports a sender that is software, not a person.
func (a accountRow) Application() bool { return a.Kind == domainidentity.KindApplication }

func accountRows(accounts []domainidentity.Account, bindings []domainidentity.AddressBinding) []accountRow {
	addresses := make(map[string][]string)
	for _, binding := range bindings {
		if binding.AccountUsername != "" {
			addresses[binding.AccountUsername] = append(addresses[binding.AccountUsername], binding.Address.LocalPart)
		}
	}
	rows := make([]accountRow, len(accounts))
	for i, account := range accounts {
		rows[i] = accountRow{Account: account, Addresses: addresses[account.Username]}
	}
	return rows
}

// addressRow is an address with everyone who uses it.
type addressRow struct {
	domainidentity.Address
	Users []domainidentity.AddressBinding
}

// addressRows groups bindings, which come sorted by address.
func addressRows(bindings []domainidentity.AddressBinding) []addressRow {
	var rows []addressRow
	for _, binding := range bindings {
		if len(rows) == 0 || rows[len(rows)-1].ID != binding.Address.ID {
			rows = append(rows, addressRow{Address: binding.Address})
		}
		if binding.AccountUsername != "" {
			last := &rows[len(rows)-1]
			last.Users = append(last.Users, binding)
		}
	}
	return rows
}

// submittedForm is what was typed into a form that was refused, so the page
// can open it again as it was. Passwords are never sent back.
type submittedForm struct {
	Name   string
	Values map[string]string
}

func submitted(r *http.Request, name string) submittedForm {
	form := submittedForm{Name: name, Values: make(map[string]string)}
	for key, values := range r.PostForm {
		if key != "password" && key != "csrf_token" && len(values) > 0 {
			form.Values[key] = values[0]
		}
	}
	return form
}

// Value is what the form held, or fallback before it was sent.
func (f submittedForm) Value(name, key, fallback string) string {
	if f.Name != name {
		return fallback
	}
	return f.Values[key]
}

// Checked is a checkbox's state, or fallback before the form was sent.
func (f submittedForm) Checked(name, key string, fallback bool) bool {
	if f.Name != name {
		return fallback
	}
	return f.Values[key] != ""
}

// notice is something on the overview that wants attention.
type notice struct {
	Class string
	Text  string
	URL   string
	Link  string
}

const overdueNotice = 15 * time.Minute

// overviewNotices lists what is wrong now. Failed deliveries are not in it:
// they stay in the history for weeks and most are a recipient's typo.
func overviewNotices(summary operations.Summary, storageLimit int64) []notice {
	var notices []notice
	if overdue := time.Duration(summary.OldestDueSeconds() * float64(time.Second)); overdue >= overdueNotice {
		notices = append(notices, notice{"bad", "Outgoing mail has been waiting for " + formatDuration(overdue) + ".", "/admin/queue?status=pending", "See what is waiting"})
	}
	if summary.QueueDeferred > 0 {
		text := strconv.FormatInt(summary.QueueDeferred, 10) + " messages could not be delivered yet and are being retried."
		if summary.QueueDeferred == 1 {
			text = "1 message could not be delivered yet and is being retried."
		}
		notices = append(notices, notice{"warn", text, "/admin/queue?status=deferred", "See why"})
	}
	if percent := percentOf(summary.LogicalMailStorageBytes, storageLimit); percent >= storageNotice {
		notices = append(notices, notice{"warn", "Mail storage is " + strconv.Itoa(percent) + "% full. At 100% no more mail is accepted.", "/admin/accounts", "See accounts"})
	}
	return notices
}

// storageNotice is how full, in percent, storage is when people are told.
const storageNotice = 80

func percentOf(used, limit int64) int {
	if limit <= 0 || used <= 0 {
		return 0
	}
	return int(min(100, used*100/limit))
}

// queueTab is one status the delivery queue can be narrowed to.
type queueTab struct {
	Status string
	Label  string
	Count  int64
}

func queueTabs(summary operations.Summary) []queueTab {
	total := summary.QueuePending + summary.QueueProcessing + summary.QueueDeferred + summary.QueueDelivered + summary.QueueFailed + summary.QueueExpired
	return []queueTab{
		{"", "All", total},
		{"pending", "Waiting", summary.QueuePending},
		{"processing", "Sending", summary.QueueProcessing},
		{"deferred", "Retrying", summary.QueueDeferred},
		{"failed", "Failed", summary.QueueFailed},
		{"expired", "Expired", summary.QueueExpired},
		{"delivered", "Delivered", summary.QueueDelivered},
	}
}

// jobLabel names a queue status the way the tabs do.
func jobLabel(status string) string {
	for _, tab := range queueTabs(operations.Summary{}) {
		if tab.Status == status && status != "" {
			return tab.Label
		}
	}
	return status
}

// attemptResult is how the result of one delivery attempt reads.
type attemptResult struct{ Label, Class string }

func attemptOutcome(outcome string) attemptResult {
	switch domaindelivery.Outcome(outcome) {
	case domaindelivery.OutcomeDelivered:
		return attemptResult{"Delivered", "good"}
	case domaindelivery.OutcomeTemporary:
		return attemptResult{"Put off", "warn"}
	case domaindelivery.OutcomePermanent:
		return attemptResult{"Refused", "bad"}
	}
	return attemptResult{outcome, ""}
}

// worstFirst sorts checks so that what needs work is on top.
func worstFirst(checks []appdiagnostics.Check) []appdiagnostics.Check {
	rank := map[appdiagnostics.Status]int{appdiagnostics.StatusFail: 0, appdiagnostics.StatusWarn: 1, appdiagnostics.StatusPass: 2}
	sorted := slices.Clone(checks)
	slices.SortStableFunc(sorted, func(a, b appdiagnostics.Check) int { return rank[a.Status] - rank[b.Status] })
	return sorted
}

// problemsOnly keeps warnings and errors.
func problemsOnly(entries []operations.LogEntry) []operations.LogEntry {
	return slices.DeleteFunc(slices.Clone(entries), func(entry operations.LogEntry) bool {
		level := strings.ToUpper(entry.Level)
		return !strings.HasPrefix(level, "WARN") && !strings.HasPrefix(level, "ERROR")
	})
}

func formatDuration(v time.Duration) string {
	switch {
	case v < time.Minute:
		return strconv.Itoa(int(v.Seconds())) + " s"
	case v < time.Hour:
		return strconv.Itoa(int(v.Minutes())) + " min"
	case v < 24*time.Hour:
		if minutes := int(v.Minutes()) % 60; minutes > 0 {
			return strconv.Itoa(int(v.Hours())) + " h " + strconv.Itoa(minutes) + " min"
		}
		return strconv.Itoa(int(v.Hours())) + " h"
	case v < 48*time.Hour:
		return "1 day"
	}
	return strconv.Itoa(int(v.Hours())/24) + " days"
}

// share is a part of a whole, with its bar.
type share struct {
	Label   string
	Count   int64
	Of      int64
	Percent int
}

func newShare(label string, count, of int64) share {
	return share{Label: label, Count: count, Of: of, Percent: percentOf(count, of)}
}

// accessBoxes are the checkboxes for what an account may do with an address.
type accessBoxes struct{ Receive, Send, Default bool }

func newAccessBoxes(form submittedForm, name string) accessBoxes {
	return accessBoxes{Receive: form.Checked(name, "receive", true), Send: form.Checked(name, "send", true), Default: form.Checked(name, "default", false)}
}
