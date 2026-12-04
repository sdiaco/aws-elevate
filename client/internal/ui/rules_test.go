package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/sdiaco/aws-elevate/client/internal/api"
	"github.com/sdiaco/aws-elevate/client/internal/awsx"
)

// fakeAdmin answers the AWS reads of the admin and records publications.
type fakeAdmin struct {
	refreshed bool
	published []string // documents
	latest    []*int
	conflict  bool
	previewed []string // versions
}

func (f *fakeAdmin) PermissionSets(_ context.Context, refresh bool) ([]awsx.Named, error) {
	f.refreshed = f.refreshed || refresh
	return []awsx.Named{{ID: "arn:aws:sso:::permissionSet/ssoins-1/ps-1", Name: "ssm-write"}, {ID: "arn:aws:sso:::permissionSet/ssoins-1/ps-9", Name: "db-admin"}, {ID: "arn:aws:sso:::permissionSet/ssoins-1/ps-7", Name: "JIT-abcde23456"}, {ID: "arn:aws:sso:::permissionSet/ssoins-1/ps-8", Name: "ElevateAdmin"}}, nil
}
func (f *fakeAdmin) Accounts(context.Context) ([]awsx.Named, error) {
	return []awsx.Named{{ID: "111111111111", Name: "dev"}, {ID: "222222222222", Name: "prod"}}, nil
}
func (f *fakeAdmin) Groups(context.Context) ([]awsx.Named, error) {
	return []awsx.Named{{ID: "g-dev", Name: "devs"}, {ID: "g-lead", Name: "leads"}}, nil
}
func (f *fakeAdmin) PublishRules(_ context.Context, latest *int, doc []byte) (int, error) {
	if f.conflict {
		return 0, awsx.ErrVersionConflict
	}
	f.published = append(f.published, string(doc))
	f.latest = append(f.latest, latest)
	return 5, nil
}

func (f *fakeService) Rules(context.Context) (*api.RuleList, error) {
	if f.rulesErr != nil {
		return nil, f.rulesErr
	}
	return &api.RuleList{ConfigVersion: 3, Rules: f.rules}, nil
}

func (f *fakeService) CheckRules(_ context.Context, doc []byte) (*api.CheckResult, error) {
	f.calls = append(f.calls, "check")
	if strings.Contains(string(doc), `"broken"`) {
		id := "broken"
		return &api.CheckResult{Errors: []api.CheckError{{RuleID: &id, Code: "limits", Message: "ssm-write: inline policy too long"}}}, nil
	}
	if strings.Contains(string(doc), `"accounts":[]`) {
		id, field := "no-accounts", "accounts"
		return &api.CheckResult{Errors: []api.CheckError{{RuleID: &id, Field: &field, Code: "invalid", Message: "choose at least one account"}}}, nil
	}
	if strings.Contains(string(doc), `"ElevateAdmin"`) {
		id := "uses-reserved"
		return &api.CheckResult{Errors: []api.CheckError{{RuleID: &id, Code: "reserved", Message: "permission set ElevateAdmin is reserved to aws-elevate"}}}, nil
	}
	return &api.CheckResult{Valid: true}, nil
}

// rulesHarness: an admin with version 3 in use (ssm-prod on a permission set that no
// longer exists, and ssm-dev) and version 4 not valid.
func rulesHarness() (*harness, *fakeAdmin) {
	h := newHarness("admin")
	three := 3
	h.svc.versions = &api.ConfigVersions{Current: &three, Versions: []api.VersionInfo{{Number: 4}, {Number: 3, Valid: true}}}
	h.svc.docs = map[int]string{3: `{"schemaVersion":1,"rules":[` +
		`{"id":"ssm-prod","group":{"id":"g-dev","name":"devs"},"permissionSet":{"arn":"arn:aws:sso:::permissionSet/ssoins-1/ps-gone","name":"old-ps"},"accounts":[{"id":"222222222222","name":"prod"}],"duration":{"defaultSeconds":3600,"maxSeconds":14400},"approval":"manual","approverGroups":[{"id":"g-lead","name":"leads"}],"privileged":true},` +
		`{"id":"ssm-dev","group":{"id":"g-dev","name":"devs"},"permissionSet":{"arn":"arn:aws:sso:::permissionSet/ssoins-1/ps-1","name":"ssm-write"},"accounts":[{"id":"111111111111","name":"dev"}],"duration":{"defaultSeconds":3600,"maxSeconds":7200},"approval":"auto","approverGroups":[],"privileged":false}]}`}
	adm := &fakeAdmin{}
	h.app.Admin = adm
	return h, adm
}

func TestRulesViewIsForAdminsWithAWSAccess(t *testing.T) {
	for _, role := range []string{"requester", "auditor", "approver"} {
		if w := newHarness(role).do(t, "GET", "/rules", nil); w.Code != 404 {
			t.Errorf("%s: %d", role, w.Code)
		}
	}
	h, _ := rulesHarness()
	contains(t, h.get(t, "/requests"), `href="/rules"`)
}

func TestRulesListMarksAPermissionSetNotFound(t *testing.T) {
	h, _ := rulesHarness()
	out := h.get(t, "/rules")
	// Admins choose rules by permission set too, so the list keeps that column.
	contains(t, out, "<th>Permission set</th>", "<span>old-ps</span>")
	contains(t, h.get(t, "/rules/edit?id=ssm-prod"), "old-ps is no longer in Identity Center")
	contains(t, out, "Rules", `href="/rules?open=ssm-prod" data-panel="/rules/panel?id=ssm-prod"`, `<span class="st st-ps_missing">PS not found</span>`,
		`<span class="st st-active">Active</span>`, "<th>Status</th>", "privileged",
		`<span>prod</span><span class="cell-sub">222222222222</span>`, "1h (max 4h)", "manual by leads", "auto",
		`href="/rules/edit"`, "New rule", `href="/rules/import"`,
		// The list is a GET form; deleting changes the rules and is only accepted as POST.
		`formaction="/rules/delete" formmethod="post"`)
	// Edit and Delete sit in one Actions menu; Edit opens the editor of exactly one rule.
	contains(t, out,
		`<button type="button" class="btn" data-menu aria-haspopup="menu" aria-expanded="false">Actions</button>`,
		`role="menuitem" formaction="/rules/edit" disabled data-action="" data-count="1">Edit<`,
		`role="menuitem" formaction="/rules/delete" formmethod="post" disabled data-action="">Delete…<`)
	if strings.Count(out, "PS not found") != 1 {
		t.Errorf("only ssm-prod lost its permission set:\n%s", out)
	}
	lacks(t, out, "data-reload")
}

func TestRulesNotYetInUseShowPublishingAndDeletingAndTheListReadsItselfAgain(t *testing.T) {
	h, _ := rulesHarness()
	five := 5
	h.svc.versions.Versions = []api.VersionInfo{{Number: 5, Valid: true}, {Number: 4}, {Number: 3, Valid: true}}
	// Version 5 changes ssm-prod, adds ssm-new and removes ssm-dev; the service still uses 3.
	h.svc.docs[five] = `{"schemaVersion":1,"rules":[` +
		`{"id":"ssm-prod","group":{"id":"g-dev","name":"devs"},"permissionSet":{"arn":"arn:aws:sso:::permissionSet/ssoins-1/ps-1","name":"ssm-write"},"accounts":[{"id":"222222222222","name":"prod"}],"duration":{"defaultSeconds":3600,"maxSeconds":14400},"approval":"manual","approverGroups":[{"id":"g-lead","name":"leads"}],"privileged":true},` +
		`{"id":"ssm-new","group":{"id":"g-dev","name":"devs"},"permissionSet":{"arn":"arn:aws:sso:::permissionSet/ssoins-1/ps-1","name":"ssm-write"},"accounts":[{"id":"111111111111","name":"dev"}],"duration":{"defaultSeconds":3600,"maxSeconds":7200},"approval":"auto","approverGroups":[],"privileged":false}]}`
	out := h.get(t, "/rules")
	if strings.Count(out, `<span class="st st-publishing">Publishing</span>`) != 2 {
		t.Errorf("ssm-prod and ssm-new are publishing:\n%s", out)
	}
	contains(t, out, `<span class="st st-deleting">Deleting</span>`, "data-reload")
	// A rule on its way out cannot be opened or selected: it is in no version to edit.
	lacks(t, out, `href="/rules?open=ssm-dev"`, `value="ssm-dev"`, `class="st st-active"`)
}

func TestRuleFormIsFilledFromTheRuleAndAWS(t *testing.T) {
	h, adm := rulesHarness()
	out := h.get(t, "/rules/edit?id=ssm-dev")
	contains(t, out,
		`<input type="hidden" name="orig" value="ssm-dev">`,
		`name="id" value="ssm-dev"`,
		`<option value="g-dev" selected>devs</option>`,
		`<select id="ps" name="ps" required data-filter data-error="Choose a permission set.">`,
		`<option value="ssm-write" selected>ssm-write</option>`, `<option value="db-admin">db-admin</option>`,
		`<select id="group" name="group" required data-filter`, `placeholder="Find a group"`,
		`class="cards" data-limit="10"`, `data-more`, `placeholder="Find an account"`, `data-selected-count`,
		`<input type="checkbox" name="account" value="111111111111" checked>`, `<input type="checkbox" name="account" value="222222222222">`,
		`class="copy card-id" data-copy="111111111111"`,
		`name="default" value="1h"`, `name="max" value="2h"`,
		`name="approval" value="auto" checked`,
		`data-load="/rules/ps-permissions?ps=" data-load-from="ps"`,
	)
	lacks(t, out, `name="privileged" checked`, "<datalist")
	h.get(t, "/rules/edit?refresh=1")
	if !adm.refreshed {
		t.Error("refresh did not read AWS again")
	}
}

func TestRuleFormSaysWhichAccountsAreNeverListed(t *testing.T) {
	h, _ := rulesHarness()
	contains(t, h.get(t, "/rules/edit"),
		"The management account and the aws-elevate account are never listed.")
}

func TestNewRuleFormShowsWhatThePermissionSetContains(t *testing.T) {
	h, _ := rulesHarness()
	contains(t, h.get(t, "/rules/edit"), `data-load="/rules/ps-permissions?ps=" data-load-from="ps"`,
		`<dd data-mirror="privileged">No</dd>`) // the summary says no, not "-"
	lacks(t, h.get(t, "/rules/edit"), "shows once the rule is saved")
}

func TestPermissionSetContentsAreReadByTheServiceFromTheChosenName(t *testing.T) {
	h, _ := rulesHarness()
	out := h.get(t, "/rules/ps-permissions?ps=db-admin")
	contains(t, out, "AmazonSSMReadOnlyAccess", "ssm:PutParameter")
	if !slices.Contains(h.svc.calls, "ps permissions arn:aws:sso:::permissionSet/ssoins-1/ps-9") {
		t.Errorf("calls %v", h.svc.calls)
	}
	out = h.get(t, "/rules/ps-permissions?ps=nope")
	contains(t, out, "no permission set nope in Identity Center")
	n := 0
	for _, c := range h.svc.calls {
		if strings.HasPrefix(c, "ps permissions ") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("an unknown name reached the service: %v", h.svc.calls)
	}
}

func TestARulePanelReadsThePermissionSetAtItsARN(t *testing.T) {
	// The rule grants the set at its ARN, whatever name the document gives it.
	h, _ := rulesHarness()
	h.get(t, "/rules/ps-permissions?arn=arn:aws:sso:::permissionSet/ssoins-1/ps-9")
	if !slices.Contains(h.svc.calls, "ps permissions arn:aws:sso:::permissionSet/ssoins-1/ps-9") {
		t.Errorf("calls %v", h.svc.calls)
	}
	out := h.get(t, "/rules/ps-permissions?arn=arn:aws:sso:::permissionSet/ssoins-1/ps-404")
	contains(t, out, "no permission set arn:aws:sso:::permissionSet/ssoins-1/ps-404 in Identity Center")
}

func postedRule(id string) url.Values {
	return url.Values{
		"orig": {""}, "id": {id}, "group": {"g-dev"}, "ps": {"db-admin"},
		"account": {"111111111111", "222222222222"}, "default": {"30m"}, "max": {"2h"},
		"approval": {"manual"}, "approver": {"g-lead"}, "privileged": {"on"},
	}
}

func hidden(out, name string) string {
	i := strings.Index(out, `name="`+name+`" value="`)
	if i < 0 {
		return ""
	}
	rest := out[i+len(`name="`+name+`" value="`):]
	v := rest[:strings.Index(rest, `"`)]
	return strings.NewReplacer("&#34;", `"`, "&lt;", "<", "&gt;", ">", "&amp;", "&", "&#39;", "'", "&#43;", "+").Replace(v)
}

func TestSavingARuleShowsTheChangesThenPublishesFromTheNewestVersion(t *testing.T) {
	h, adm := rulesHarness()
	w := h.do(t, "POST", "/rules/edit", postedRule("db-prod"))
	out := w.Body.String()
	contains(t, out, "Review changes", "Added", "db-prod", `formaction="/rules/publish"`, "Publish",
		"1 added · 0 changed · 0 removed · 2 unchanged")
	if len(adm.published) != 0 || h.svc.calls[len(h.svc.calls)-1] != "check" {
		t.Fatalf("published before confirmation, calls %v", h.svc.calls)
	}
	w = h.do(t, "POST", "/rules/publish", url.Values{"change": {hidden(out, "change")}, "latest": {hidden(out, "latest")}})
	contains(t, followed(t, h, w, "/rules"), `class="flash success"`, "Saving rule db-prod.",
		"New requests can use it within about 30 seconds", "version 5")
	if len(adm.published) != 1 || *adm.latest[0] != 4 {
		t.Fatalf("published %v latest %v", adm.published, adm.latest)
	}
	var doc struct {
		SchemaVersion int        `json:"schemaVersion"`
		Rules         []api.Rule `json:"rules"`
	}
	if err := json.Unmarshal([]byte(adm.published[0]), &doc); err != nil {
		t.Fatal(err)
	}
	r := doc.Rules[2]
	if doc.SchemaVersion != 1 || len(doc.Rules) != 3 || r.ID != "db-prod" ||
		r.PermissionSet != (api.PermissionSet{Arn: "arn:aws:sso:::permissionSet/ssoins-1/ps-9", Name: "db-admin"}) ||
		r.Group != (api.Ref{ID: "g-dev", Name: "devs"}) || len(r.Accounts) != 2 || r.Accounts[1] != (api.Ref{ID: "222222222222", Name: "prod"}) ||
		r.Duration != (api.Duration{DefaultSeconds: 1800, MaxSeconds: 7200}) || r.Approval != "manual" ||
		len(r.ApproverGroups) != 1 || r.ApproverGroups[0] != (api.Ref{ID: "g-lead", Name: "leads"}) || !r.Privileged {
		t.Errorf("rule %+v", doc.Rules)
	}
}

func TestEditingKeepsTheOtherRulesAndRenamesInPlace(t *testing.T) {
	h, adm := rulesHarness()
	form := postedRule("ssm-dev-2")
	form.Set("orig", "ssm-dev")
	form.Set("approval", "auto")
	form.Del("approver")
	form.Del("privileged")
	out := h.do(t, "POST", "/rules/edit", form).Body.String()
	contains(t, out, "Added", "ssm-dev-2", "Removed", "ssm-dev")
	h.do(t, "POST", "/rules/publish", url.Values{"change": {hidden(out, "change")}, "latest": {hidden(out, "latest")}})
	var doc struct{ Rules []api.Rule }
	json.Unmarshal([]byte(adm.published[0]), &doc)
	if len(doc.Rules) != 2 || doc.Rules[0].ID != "ssm-prod" || doc.Rules[1].ID != "ssm-dev-2" || doc.Rules[1].ApproverGroups == nil || len(doc.Rules[1].ApproverGroups) != 0 {
		t.Errorf("rules %+v", doc.Rules)
	}
}

func TestServiceErrorsKeepTheFormFilled(t *testing.T) {
	h, adm := rulesHarness()
	out := h.do(t, "POST", "/rules/edit", postedRule("broken")).Body.String()
	contains(t, out, `class="alert error"`, "ssm-write: inline policy too long", `name="id" value="broken"`, `name="default" value="30m"`)
	form := postedRule("x")
	form.Set("default", "soon")
	form.Set("ps", "nope")
	out = h.do(t, "POST", "/rules/edit", form).Body.String()
	contains(t, out, "No permission set named nope", "Durations look like 45m, 1h or 1h30m")
	if len(adm.published) != 0 {
		t.Error("published")
	}
}

func TestARefusedPermissionSetIsExplainedOnlyByTheService(t *testing.T) {
	// Seen in the UI pass: a reserved set typed by hand got the service's "reserved" alert
	// and, under the field, a false "no longer in Identity Center".
	h, _ := rulesHarness()
	form := postedRule("uses-reserved")
	form.Set("ps", "ElevateAdmin")
	out := h.do(t, "POST", "/rules/edit", form).Body.String()
	contains(t, out, "permission set ElevateAdmin is reserved to aws-elevate")
	lacks(t, out, "no longer in Identity Center")
}

func TestARefusedFieldIsNamedAndMarkedInTheForm(t *testing.T) {
	h, _ := rulesHarness()
	form := postedRule("no-accounts")
	form.Del("account")
	out := h.do(t, "POST", "/rules/edit", form).Body.String()
	contains(t, out,
		"Rule no-accounts · Accounts: choose at least one account",
		`<p class="field-error" id="accounts-error">`,
	)
	lacks(t, out, "rules[0]")
}

func TestConflictReviewsAgainAgainstTheNewVersion(t *testing.T) {
	h, adm := rulesHarness()
	out := h.do(t, "POST", "/rules/edit", url.Values{
		"orig": {"ssm-dev"}, "id": {"ssm-dev"}, "group": {"g-dev"}, "ps": {"ssm-write"}, "account": {"111111111111"},
		"default": {"1h"}, "max": {"3h"}, "approval": {"auto"},
	}).Body.String()
	change := hidden(out, "change")
	// Someone published version 5 meanwhile and changed ssm-dev too.
	author := "other@example.com"
	five := 5
	h.svc.versions = &api.ConfigVersions{Current: &five, Versions: []api.VersionInfo{{Number: 5, Valid: true, Author: &author}, {Number: 4}, {Number: 3, Valid: true}}}
	h.svc.docs[5] = strings.Replace(h.svc.docs[3], `"maxSeconds":7200`, `"maxSeconds":10800,"x":1`, 1)
	adm.conflict = true
	out = h.do(t, "POST", "/rules/publish", url.Values{"change": {change}, "latest": {"4"}}).Body.String()
	contains(t, out, "Review changes",
		"other@example.com published version 5 while you were editing. It also changed ssm-dev. "+
			"The review below now starts from version 5: publishing replaces their change.",
		"Replace and publish")
	if n := strings.Count(out, `class="alert warning"`); n != 1 {
		t.Errorf("%d warnings, want one", n)
	}
	if hidden(out, "latest") != "5" || hidden(out, "replaces") != "ssm-dev" {
		t.Errorf("latest %q, replaces %q", hidden(out, "latest"), hidden(out, "replaces"))
	}
	adm.conflict = false
	// Overwriting another admin's change needs the confirmation, not only the review.
	form := url.Values{"change": {hidden(out, "change")}, "latest": {"5"}, "replaces": {"ssm-dev"}}
	out = h.do(t, "POST", "/rules/publish", form).Body.String()
	contains(t, out, "Review changes", "Replace and publish")
	if len(adm.published) != 0 {
		t.Fatalf("published without confirmation: %v", adm.published)
	}
	form.Set("confirmed", "1")
	h.do(t, "POST", "/rules/publish", form)
	if len(adm.published) != 1 || *adm.latest[0] != 5 {
		t.Errorf("published %v", adm.latest)
	}
}

func TestConflictOnOtherRulesOnlyInforms(t *testing.T) {
	h, adm := rulesHarness()
	out := h.do(t, "POST", "/rules/edit", url.Values{
		"orig": {"ssm-dev"}, "id": {"ssm-dev"}, "group": {"g-dev"}, "ps": {"ssm-write"}, "account": {"111111111111"},
		"default": {"1h"}, "max": {"3h"}, "approval": {"auto"},
	}).Body.String()
	change := hidden(out, "change")
	// Version 5 changed ssm-prod only, and its author is not known yet.
	five := 5
	h.svc.versions = &api.ConfigVersions{Current: &five, Versions: []api.VersionInfo{{Number: 5, Valid: true}, {Number: 4}, {Number: 3, Valid: true}}}
	h.svc.docs[5] = strings.Replace(h.svc.docs[3], `"maxSeconds":14400`, `"maxSeconds":12600`, 1)
	adm.conflict = true
	out = h.do(t, "POST", "/rules/publish", url.Values{"change": {change}, "latest": {"4"}}).Body.String()
	contains(t, out, "Another admin published version 5 while you were editing. "+
		"The review below now starts from version 5.", `formaction="/rules/publish"`)
	lacks(t, out, "Replace and publish", "replaces their change")
	if hidden(out, "replaces") != "" {
		t.Errorf("replaces %q", hidden(out, "replaces"))
	}
}

func TestAChangeBuildsOnTheNewestValidVersionBeforeTheServiceReadsIt(t *testing.T) {
	// For about 30 seconds after a publish the service still uses the older version:
	// building on it would publish over the newer one and drop its changes.
	h, adm := rulesHarness()
	three := 3
	h.svc.versions = &api.ConfigVersions{Current: &three, Versions: []api.VersionInfo{{Number: 5, Valid: true}, {Number: 4}, {Number: 3, Valid: true}}}
	h.svc.docs[5] = strings.Replace(h.svc.docs[3], `"maxSeconds":14400`, `"maxSeconds":12600`, 1)
	out := h.do(t, "POST", "/rules/edit", url.Values{
		"orig": {"ssm-dev"}, "id": {"ssm-dev"}, "group": {"g-dev"}, "ps": {"ssm-write"}, "account": {"111111111111"},
		"default": {"1h"}, "max": {"3h"}, "approval": {"auto"},
	}).Body.String()
	if hidden(out, "latest") != "5" {
		t.Fatalf("latest %q", hidden(out, "latest"))
	}
	h.do(t, "POST", "/rules/publish", url.Values{"change": {hidden(out, "change")}, "latest": {"5"}})
	if len(adm.published) != 1 || !strings.Contains(adm.published[0], `"maxSeconds":12600`) {
		t.Fatalf("version 5's change to ssm-prod lost: %v", adm.published)
	}
}

func TestConflictBeforeTheServiceReadsTheNewVersionComparesWithIt(t *testing.T) {
	h, adm := rulesHarness()
	out := h.do(t, "POST", "/rules/edit", url.Values{
		"orig": {"ssm-dev"}, "id": {"ssm-dev"}, "group": {"g-dev"}, "ps": {"ssm-write"}, "account": {"111111111111"},
		"default": {"1h"}, "max": {"3h"}, "approval": {"auto"},
	}).Body.String()
	change := hidden(out, "change")
	// Version 5 changed ssm-dev too, and the service still uses version 3.
	three := 3
	h.svc.versions = &api.ConfigVersions{Current: &three, Versions: []api.VersionInfo{{Number: 5, Valid: true}, {Number: 4}, {Number: 3, Valid: true}}}
	h.svc.docs[5] = strings.Replace(h.svc.docs[3], `"maxSeconds":7200`, `"maxSeconds":3600`, 1)
	adm.conflict = true
	out = h.do(t, "POST", "/rules/publish", url.Values{"change": {change}, "latest": {"4"}}).Body.String()
	contains(t, out, "It also changed ssm-dev.", "publishing replaces their change", "3600")
	lacks(t, out, "7200")
}

func TestDeletingRules(t *testing.T) {
	h, adm := rulesHarness()
	out := h.do(t, "POST", "/rules/delete", url.Values{"id": {"ssm-prod"}}).Body.String()
	contains(t, out, "Review changes", "Removed", "ssm-prod",
		// Deleting cannot be undone from here: one more confirmation in a dialog.
		`data-dialog="delete">Delete and publish…`, "Delete 1 rule?", `<li><code>ssm-prod</code></li>`)
	lacks(t, out, `>Publish</button>`)
	w := h.do(t, "POST", "/rules/publish", url.Values{"change": {hidden(out, "change")}, "latest": {hidden(out, "latest")}})
	// The notice says what is happening to the rule, not only which version was published.
	contains(t, followed(t, h, w, "/rules"), `class="flash success"`, "Deleting rule ssm-prod.",
		"New requests can no longer use it within about 30 seconds")
	if len(adm.published) != 1 || strings.Contains(adm.published[0], "ssm-prod") || !strings.Contains(adm.published[0], "ssm-dev") {
		t.Errorf("published %v", adm.published)
	}
}

func TestImportingADocumentReplacesTheRules(t *testing.T) {
	h, adm := rulesHarness()
	contains(t, h.get(t, "/rules/import"), `enctype="multipart/form-data"`, `type="file" name="doc"`)
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, _ := mw.CreateFormFile("doc", "rules.json")
	fw.Write([]byte(`{"schemaVersion":1,"rules":[{"id":"only-rule"}]}`))
	mw.Close()
	r := httptest.NewRequest("POST", "/rules/import", &body)
	r.Header.Set("Content-Type", mw.FormDataContentType())
	w := httptest.NewRecorder()
	Pages(h.app).ServeHTTP(w, r)
	out := w.Body.String()
	contains(t, out, "Review changes", "Added", "only-rule", "Removed", "ssm-prod", "ssm-dev")
	w = h.do(t, "POST", "/rules/publish", url.Values{"change": {hidden(out, "change")}, "latest": {hidden(out, "latest")}})
	contains(t, followed(t, h, w, "/rules"), "Publishing the imported rules.")
	if len(adm.published) != 1 || adm.published[0] != `{"schemaVersion":1,"rules":[{"id":"only-rule"}]}` {
		t.Errorf("published %v", adm.published)
	}
}

func TestARuleOpensInThePanelWithItsDecisions(t *testing.T) {
	h, _ := rulesHarness()
	out := h.get(t, "/rules?open=ssm-prod")
	contains(t, out, `class="open"`, "Who can request", "Maximum duration",
		`href="/rules/edit?id=ssm-prod"`, `formaction="/rules/delete"`, `name="id" value="ssm-prod"`,
		"old-ps is no longer in Identity Center")
	lacks(t, out, `data-tab="permissions"`) // its permission set is gone
	part := h.get(t, "/rules/panel?id=ssm-dev")
	contains(t, part, `<section class="split-panel" data-panel-slot`,
		`data-load="/rules/ps-permissions?arn=arn:aws:sso:::permissionSet/ssoins-1/ps-1"`)
	lacks(t, part, `class="nav"`)
	contains(t, h.get(t, "/rules/panel?id=nope"), "no such rule")
	contains(t, h.get(t, "/rules?open=nope"), "No rule nope")
}

func TestTheRuleFormIsLaidOutLikeNewRequest(t *testing.T) {
	h, _ := rulesHarness()
	out := h.get(t, "/rules/edit")
	contains(t, out, `class="launch rule-launch"`, `class="box launch-summary"`, `data-mirror="approval approver"`,
		`data-show-when="approval=manual"`, "Review changes")
}

func TestTheRuleFormDoesNotOfferReservedPermissionSets(t *testing.T) {
	h, _ := rulesHarness()
	out := h.get(t, "/rules/edit")
	contains(t, out, `<option value="ssm-write">`)
	lacks(t, out, `<option value="JIT-abcde23456">`, `<option value="ElevateAdmin">`)
}

func TestManualApprovalNeedsAGroupThatApproves(t *testing.T) {
	h, adm := rulesHarness()
	out := h.get(t, "/rules/edit")
	contains(t, out, `<legend>Who approves</legend>`, `<input type="checkbox" name="approver" value="g-lead">`,
		"Automatic: the access starts at once.")
	form := postedRule("x")
	form.Del("approver")
	out = h.do(t, "POST", "/rules/edit", form).Body.String()
	contains(t, out, "Choose who approves.")
	if len(adm.published) != 0 {
		t.Error("published")
	}
}

func TestARuleCanHaveSeveralApproverGroups(t *testing.T) {
	h, adm := rulesHarness()
	form := postedRule("db-prod")
	form["approver"] = []string{"g-dev", "g-lead"}
	out := h.do(t, "POST", "/rules/edit", form).Body.String()
	h.do(t, "POST", "/rules/publish", url.Values{"change": {hidden(out, "change")}, "latest": {hidden(out, "latest")}})
	var doc struct{ Rules []api.Rule }
	if err := json.Unmarshal([]byte(adm.published[0]), &doc); err != nil {
		t.Fatal(err)
	}
	want := []api.Ref{{ID: "g-dev", Name: "devs"}, {ID: "g-lead", Name: "leads"}}
	if r := doc.Rules[len(doc.Rules)-1]; !slices.Equal(r.ApproverGroups, want) {
		t.Errorf("approver groups %+v", r.ApproverGroups)
	}
	edit := h.get(t, "/rules/edit?id=ssm-prod")
	contains(t, edit, `<input type="checkbox" name="approver" value="g-lead" checked>`, `<input type="checkbox" name="approver" value="g-dev">`)
}

func TestRulesListShortensSeveralApproverGroups(t *testing.T) {
	h, _ := rulesHarness()
	h.svc.docs[3] = strings.Replace(h.svc.docs[3], `"approverGroups":[{"id":"g-lead","name":"leads"}]`,
		`"approverGroups":[{"id":"g-lead","name":"leads"},{"id":"g-sec","name":"security"}]`, 1)
	// The names stay in the page, so the search still finds a rule by any of its groups.
	want := `manual by <span class="hint" tabindex="0">selected groups<span class="hint-tip" role="tooltip"><span>leads</span> <span>security</span></span></span>`
	contains(t, h.get(t, "/rules"), want)
	contains(t, h.get(t, "/rules/panel?id=ssm-prod"), "manual by leads, security")
}

func TestEditingKeepsTheNamesOfUnchangedAccountsAndGroups(t *testing.T) {
	// Organizations and Identity Center may rename an account or a group meanwhile: the
	// review shows only what the admin changed, so the names in use stay.
	base := json.RawMessage(`{"schemaVersion":1,"rules":[{"id":"r1","group":{"id":"g1","name":"old-devs"},` +
		`"permissionSet":{"arn":"arn:ps","name":"ps"},"accounts":[{"id":"111111111111","name":"old-dev"}],` +
		`"duration":{"defaultSeconds":3600,"maxSeconds":7200},"approval":"manual","approverGroups":[{"id":"g2","name":"old-leads"}],"privileged":false}]}`)
	edited := api.Rule{
		ID: "r1", Group: api.Ref{ID: "g1", Name: "devs"}, PermissionSet: api.PermissionSet{Arn: "arn:ps", Name: "ps"},
		Accounts: []api.Ref{{ID: "111111111111", Name: "dev"}, {ID: "222222222222", Name: "prod"}},
		Duration: api.Duration{DefaultSeconds: 3600, MaxSeconds: 3600}, Approval: "manual",
		ApproverGroups: []api.Ref{{ID: "g2", Name: "leads"}, {ID: "g3", Name: "security"}},
	}
	raw, _ := json.Marshal(edited)
	out, err := change{Kind: "put", Orig: "r1", Rule: raw}.apply(base)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{`"name":"old-devs"`, `"name":"old-dev"`, `"name":"old-leads"`, `"name":"security"`, `"name":"prod"`, `"maxSeconds":3600`} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %s in %s", want, s)
		}
	}
}

// Before the first version is in use the service has no rules at all, so none of the
// newest version's rules can be in use yet.
func TestFirstRulesArePublishingUntilTheServiceUsesThem(t *testing.T) {
	h, _ := rulesHarness()
	h.svc.versions = &api.ConfigVersions{Versions: []api.VersionInfo{{Number: 3, Valid: true}}}
	out := h.get(t, "/rules")
	if strings.Count(out, `<span class="st st-publishing">Publishing</span>`) != 2 {
		t.Errorf("both rules are publishing:\n%s", out)
	}
	contains(t, out, "data-reload")
	lacks(t, out, `class="st st-active"`)
}

func TestRulesListSaysWhenRulesTakeEffect(t *testing.T) {
	h, _ := rulesHarness()
	lacks(t, h.get(t, "/rules"), "Rules take effect in about 30 seconds")

	h.svc.versions = &api.ConfigVersions{Versions: []api.VersionInfo{{Number: 3, Valid: true}}}
	contains(t, h.get(t, "/rules"), "Rules take effect in about 30 seconds")
}
