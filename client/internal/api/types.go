package api

import (
	"encoding/json"
	"strings"
	"time"
)

// Types of the api responses, one per shape of contract/api. A pointer marks a field the
// service may send as null.

type User struct {
	UserID   string `json:"userId"`
	UserName string `json:"userName"`
}

type Ref struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Names joins the names of refs with commas, in their order.
func Names(refs []Ref) string {
	names := make([]string, len(refs))
	for i, r := range refs {
		names[i] = r.Name
	}
	return strings.Join(names, ", ")
}

type PermissionSet struct {
	Arn  string `json:"arn"`
	Name string `json:"name"`
}

type Me struct {
	User         User     `json:"user"`
	Roles        []string `json:"roles"`
	InfraVersion string   `json:"infraVersion"`
	MinClient    string   `json:"minClient"`
	// The stack parameter OrganizationName; empty when not set.
	OrganizationName string `json:"organizationName,omitempty"`
	// Zero when the service is older than this field: no limit known.
	Limits Limits `json:"limits"`
	// Only for admins: the resources the admin commands use with their own credentials.
	Installation *Installation `json:"installation"`
}

// HistoryMonths is how long the service keeps closed grants. An infrastructure older
// than the field does not send it; it kept 13 months.
func HistoryMonths(me Me) int {
	if me.Limits.HistoryMonths == 0 {
		return 13
	}
	return me.Limits.HistoryMonths
}

type Limits struct {
	ReasonChars   int `json:"reasonChars"`
	HistoryMonths int `json:"historyMonths"`
}

type Installation struct {
	StackID            string `json:"stackId"`
	RulesApplicationID string `json:"rulesApplicationId"`
	RulesProfileID     string `json:"rulesProfileId"`
	AlertsTopicARN     string `json:"alertsTopicArn"`
	ApprovalsTopicARN  string `json:"approvalsTopicArn"`
}

type Grant struct {
	ID              string        `json:"id"`
	State           string        `json:"state"`
	CloseReason     *string       `json:"closeReason"`
	RuleID          string        `json:"ruleId"`
	Approval        string        `json:"approval"`
	ConfigVersion   int           `json:"configVersion"`
	Requester       User          `json:"requester"`
	Approver        *User         `json:"approver"`
	ApproverGroups  []Ref         `json:"approverGroups"`
	SourcePs        PermissionSet `json:"sourcePs"`
	Account         string        `json:"account"`
	AccountName     string        `json:"accountName"` // the name when requested; empty for older grants
	DurationSeconds int           `json:"durationSeconds"`
	Reason          string        `json:"reason"`
	Privileged      bool          `json:"privileged"`
	CreatedAt       time.Time     `json:"createdAt"`
	ActivatedAt     *time.Time    `json:"activatedAt"`
	ExpiresAt       *time.Time    `json:"expiresAt"`
	ClosedAt        *time.Time    `json:"closedAt"`
	RevokedBy       *User         `json:"revokedBy"`
	RevokeReason    *string       `json:"revokeReason"`
	RejectReason    *string       `json:"rejectReason"`
	Error           *string       `json:"error"`
	RuleRemoved     bool          `json:"ruleRemoved"`
	Starting        bool          `json:"starting"`
	// Actions the caller may take on this grant, decided by the service.
	Actions []string `json:"actions"`
	// When a pending request times out; null in every other state.
	ApprovalExpiresAt *time.Time `json:"approvalExpiresAt"`
}

type GrantResponse struct {
	Grant Grant `json:"grant"`
}

type TimelineEntry struct {
	At     time.Time `json:"at"`
	State  string    `json:"state"`
	Reason *string   `json:"reason"`
}

type GrantDetail struct {
	Grant    Grant           `json:"grant"`
	Timeline []TimelineEntry `json:"timeline"`
}

type GrantList struct {
	Items  []Grant `json:"items"`
	Cursor *string `json:"cursor"`
}

type CreateRequest struct {
	RuleID  string `json:"ruleId"`
	Account string `json:"account"`
	// Zero leaves the duration to the service, which applies the rule default.
	DurationSeconds int    `json:"durationSeconds,omitempty"`
	Reason          string `json:"reason"`
}

// reasonRequest is the body of revoke and reject.
type reasonRequest struct {
	Reason string `json:"reason"`
}

// ListQuery filters GET /grants; empty fields are not sent.
type ListQuery struct {
	Scope  string
	Open   bool
	Closed bool
	User   string
	From   string
	To     string
	Cursor string
}

type Duration struct {
	DefaultSeconds int `json:"defaultSeconds"`
	MaxSeconds     int `json:"maxSeconds"`
}

type Rule struct {
	ID             string        `json:"id"`
	Group          Ref           `json:"group"`
	PermissionSet  PermissionSet `json:"permissionSet"`
	Accounts       []Ref         `json:"accounts"`
	Duration       Duration      `json:"duration"`
	Approval       string        `json:"approval"`
	ApproverGroups []Ref         `json:"approverGroups"`
	Privileged     bool          `json:"privileged"`
}

type RuleList struct {
	ConfigVersion int         `json:"configVersion"`
	Rules         []Rule      `json:"rules"`
	OpenGrants    []OpenGrant `json:"openGrants"`
}

// OpenGrant is a rule and account where the caller already has an open grant on the
// same permission set: a request there would be refused as duplicate.
type OpenGrant struct {
	RuleID  string `json:"ruleId"`
	Account string `json:"account"`
	GrantID string `json:"grantId"`
	State   string `json:"state"`
}

type PolicyRef struct {
	Name string `json:"name"`
	Path string `json:"path"`
}

type Boundary struct {
	ManagedPolicyArn      *string    `json:"managedPolicyArn,omitempty"`
	CustomerManagedPolicy *PolicyRef `json:"customerManagedPolicy,omitempty"`
}

type StatementSummary struct {
	Effect     string          `json:"effect"`
	Actions    []string        `json:"actions"`
	Resources  []string        `json:"resources"`
	Conditions json.RawMessage `json:"conditions"`
}

// Permissions is "what you will get" for a rule.
type Permissions struct {
	Managed         []string           `json:"managed"`
	CustomerManaged []PolicyRef        `json:"customerManaged"`
	Boundary        *Boundary          `json:"boundary"`
	Inline          json.RawMessage    `json:"inline"`
	InlineSummary   []StatementSummary `json:"inlineSummary"`
}

type CheckError struct {
	RuleID  *string `json:"ruleId"`
	Field   *string `json:"field"`
	Code    string  `json:"code"`
	Message string  `json:"message"`
}

type CheckResult struct {
	Valid  bool         `json:"valid"`
	Errors []CheckError `json:"errors"`
}

type VersionInfo struct {
	Number    int        `json:"number"`
	Valid     bool       `json:"valid"`
	Errors    []string   `json:"errors"`
	Author    *string    `json:"author"`
	CreatedAt *time.Time `json:"createdAt"`
	Verified  bool       `json:"verified"`
}

type ConfigVersions struct {
	// The version in use, the latest valid one; nil when none is valid.
	Current  *int          `json:"current"`
	Versions []VersionInfo `json:"versions"`
}

type ConfigVersion struct {
	Version VersionInfo `json:"version"`
	// The rules document as published; the client shows it, it does not interpret it.
	Doc json.RawMessage `json:"doc"`
}

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}
