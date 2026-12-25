package authz

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"iamsim/internal/audit"
	"iamsim/internal/domain"
	"iamsim/internal/store"
)

// EvalRequest describes an authorization check scoped to a single tenant.
type EvalRequest struct {
	TenantID           string         `json:"tenant_id"`
	SubjectID          string         `json:"subject_id"`
	SubjectType        string         `json:"subject_type,omitempty"` // "user" (default) | "client"
	Action             string         `json:"action"`
	Resource           string         `json:"resource"`
	ResourceAttributes map[string]any `json:"resource_attributes,omitempty"`
	Context            map[string]any `json:"context,omitempty"`
	SkipAudit          bool           `json:"skip_audit,omitempty"`
}

// RoleMatch records a role permission pattern that matched the requested action.
type RoleMatch struct {
	RoleID     string `json:"role_id"`
	RoleName   string `json:"role_name"`
	Permission string `json:"permission"`
}

// ConditionTrace records the evaluation result of a single ABAC condition.
type ConditionTrace struct {
	Attribute string `json:"attribute"`
	Operator  string `json:"operator"`
	Expected  any    `json:"expected"`
	Actual    any    `json:"actual"`
	Passed    bool   `json:"passed"`
}

// PolicyTrace explains why a policy did or did not apply to the request.
type PolicyTrace struct {
	PolicyID         string           `json:"policy_id"`
	PolicyName       string           `json:"policy_name"`
	Effect           domain.Effect    `json:"effect"`
	Matched          bool             `json:"matched"`
	Reason           string           `json:"reason"`
	ConditionResults []ConditionTrace `json:"condition_results,omitempty"`
}

// EvalResult is the complete, auditable decision output of the policy engine.
type EvalResult struct {
	Allowed                bool          `json:"allowed"`
	Effect                 string        `json:"effect"` // "allow" | "deny"
	Reason                 string        `json:"reason"`
	TenantID               string        `json:"tenant_id"`
	SubjectID              string        `json:"subject_id"`
	SubjectType            string        `json:"subject_type"`
	ResolvedRoles          []string      `json:"resolved_roles"`
	ResolvedGroups         []string      `json:"resolved_groups"`
	MatchedRolePermissions []RoleMatch   `json:"matched_role_permissions,omitempty"`
	MatchedPolicies        []PolicyTrace `json:"matched_policies,omitempty"`
	Trace                  []PolicyTrace `json:"trace,omitempty"`
}

// Engine evaluates multi-tenant RBAC + ABAC rules with deny-by-default semantics.
// Explicit deny policies always override allow policies and role permissions.
type Engine struct {
	store store.Store
	audit *audit.Logger
}

func NewEngine(s store.Store, aud *audit.Logger) *Engine {
	return &Engine{store: s, audit: aud}
}

func (e *Engine) Evaluate(ctx context.Context, req EvalRequest) (EvalResult, error) {
	subType := strings.ToLower(strings.TrimSpace(req.SubjectType))
	if subType == "" {
		subType = "user"
	}
	res := EvalResult{
		Allowed:     false,
		Effect:      string(domain.EffectDeny),
		TenantID:    req.TenantID,
		SubjectID:   req.SubjectID,
		SubjectType: subType,
	}

	if strings.TrimSpace(req.TenantID) == "" || strings.TrimSpace(req.SubjectID) == "" || strings.TrimSpace(req.Action) == "" {
		res.Reason = "tenant_id, subject_id, and action are required"
		return res, domain.ErrInvalidInput
	}
	if req.Resource == "" {
		req.Resource = "*"
	}

	finalize := func(r EvalResult) (EvalResult, error) {
		if !req.SkipAudit {
			e.audit.Record(ctx, domain.AuditEvent{
				TenantID:  req.TenantID,
				Category:  "authz",
				Action:    "authz.evaluate",
				ActorID:   req.SubjectID,
				ActorType: subType,
				Resource:  req.Resource,
				Outcome:   r.Effect,
				Details: map[string]any{
					"requested_action": req.Action,
					"reason":           r.Reason,
					"roles":            r.ResolvedRoles,
				},
			})
		}
		return r, nil
	}

	tenant, err := e.store.GetTenant(ctx, req.TenantID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			res.Reason = "tenant not found"
			return finalize(res)
		}
		return res, err
	}
	if tenant.Status != "active" {
		res.Reason = fmt.Sprintf("tenant status is %q", tenant.Status)
		return finalize(res)
	}

	subjectAttrs := map[string]any{
		"id":        req.SubjectID,
		"type":      subType,
		"tenant_id": req.TenantID,
	}
	roleSet := make(map[string]struct{})
	groupSet := make(map[string]struct{})

	switch subType {
	case "user":
		u, err := e.store.GetUser(ctx, req.TenantID, req.SubjectID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				res.Reason = "user not found in tenant"
				return finalize(res)
			}
			return res, err
		}
		if u.Status != "active" {
			res.Reason = fmt.Sprintf("user status is %q", u.Status)
			return finalize(res)
		}
		maps.Copy(subjectAttrs, u.Attributes)
		subjectAttrs["id"] = u.ID
		subjectAttrs["email"] = u.Email
		subjectAttrs["display_name"] = u.DisplayName
		subjectAttrs["tenant_id"] = u.TenantID
		subjectAttrs["type"] = "user"

		for _, rID := range u.Roles {
			roleSet[rID] = struct{}{}
		}
		for _, gID := range u.Groups {
			groupSet[gID] = struct{}{}
			if g, err := e.store.GetGroup(ctx, req.TenantID, gID); err == nil {
				for _, rID := range g.Roles {
					roleSet[rID] = struct{}{}
				}
			}
		}

	case "client":
		c, err := e.store.GetClient(ctx, req.SubjectID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				res.Reason = "client not found"
				return finalize(res)
			}
			return res, err
		}
		if c.TenantID != "" && c.TenantID != req.TenantID {
			res.Reason = "client is scoped to a different tenant"
			return finalize(res)
		}
		maps.Copy(subjectAttrs, c.Attributes)
		subjectAttrs["id"] = c.ID
		subjectAttrs["client_type"] = c.Type
		subjectAttrs["tenant_id"] = req.TenantID
		subjectAttrs["type"] = "client"
		for _, rID := range c.Roles {
			roleSet[rID] = struct{}{}
		}

	default:
		res.Reason = fmt.Sprintf("unsupported subject_type %q", subType)
		return finalize(res)
	}

	resolvedRoles := sortedKeys(roleSet)
	resolvedGroups := sortedKeys(groupSet)
	res.ResolvedRoles = resolvedRoles
	res.ResolvedGroups = resolvedGroups
	subjectAttrs["roles"] = resolvedRoles
	subjectAttrs["groups"] = resolvedGroups

	// 1. Evaluate RBAC role permissions in this tenant.
	for _, rID := range resolvedRoles {
		role, err := e.store.GetRole(ctx, req.TenantID, rID)
		if err != nil {
			continue
		}
		for _, perm := range role.Permissions {
			if matchGlob(perm, req.Action) {
				res.MatchedRolePermissions = append(res.MatchedRolePermissions, RoleMatch{
					RoleID:     role.ID,
					RoleName:   role.Name,
					Permission: perm,
				})
			}
		}
	}

	// 2. Build ABAC evaluation bag.
	tenantAttrs := map[string]any{}
	maps.Copy(tenantAttrs, tenant.Attributes)
	tenantAttrs["id"] = tenant.ID
	tenantAttrs["slug"] = tenant.Slug
	tenantAttrs["status"] = tenant.Status

	resourceAttrs := map[string]any{}
	maps.Copy(resourceAttrs, req.ResourceAttributes)
	resourceAttrs["id"] = req.Resource

	ctxAttrs := map[string]any{}
	maps.Copy(ctxAttrs, req.Context)

	env := map[string]any{
		"subject":  subjectAttrs,
		"tenant":   tenantAttrs,
		"resource": resourceAttrs,
		"context":  ctxAttrs,
	}

	// 3. Evaluate tenant-scoped policies.
	policies, err := e.store.ListPolicies(ctx, req.TenantID)
	if err != nil {
		return res, err
	}

	var explicitDeny []PolicyTrace
	var explicitAllow []PolicyTrace

	for _, pol := range policies {
		tr := evaluatePolicy(pol, subType, req.SubjectID, resolvedRoles, resolvedGroups, req.Action, req.Resource, env)
		res.Trace = append(res.Trace, tr)
		if tr.Matched {
			res.MatchedPolicies = append(res.MatchedPolicies, tr)
			if pol.Effect == domain.EffectDeny {
				explicitDeny = append(explicitDeny, tr)
			} else {
				explicitAllow = append(explicitAllow, tr)
			}
		}
	}

	// 4. Combine: Explicit Deny > Policy Allow or Role Allow > Default Deny.
	if len(explicitDeny) > 0 {
		res.Allowed = false
		res.Effect = string(domain.EffectDeny)
		res.Reason = fmt.Sprintf("explicit deny by policy %q", explicitDeny[0].PolicyID)
		return finalize(res)
	}
	if len(explicitAllow) > 0 {
		res.Allowed = true
		res.Effect = string(domain.EffectAllow)
		res.Reason = fmt.Sprintf("allowed by policy %q", explicitAllow[0].PolicyID)
		return finalize(res)
	}
	if len(res.MatchedRolePermissions) > 0 {
		res.Allowed = true
		res.Effect = string(domain.EffectAllow)
		res.Reason = fmt.Sprintf("allowed by role %q (%s)", res.MatchedRolePermissions[0].RoleID, res.MatchedRolePermissions[0].Permission)
		return finalize(res)
	}

	res.Allowed = false
	res.Effect = string(domain.EffectDeny)
	res.Reason = "default deny: no matching allow policy or role permission"
	return finalize(res)
}

func evaluatePolicy(
	pol domain.Policy,
	subType, subID string,
	roles, groups []string,
	action, resource string,
	env map[string]any,
) PolicyTrace {
	tr := PolicyTrace{
		PolicyID:   pol.ID,
		PolicyName: pol.Name,
		Effect:     pol.Effect,
	}

	if !matchesPrincipal(pol.Principals, subType, subID, roles, groups) {
		tr.Reason = "principal did not match"
		return tr
	}
	if !matchesAnyGlob(pol.Actions, action) {
		tr.Reason = "action did not match"
		return tr
	}
	if !matchesAnyGlob(pol.Resources, resource) {
		tr.Reason = "resource did not match"
		return tr
	}

	allPassed := true
	for _, cond := range pol.Conditions {
		actual, found := lookupPath(env, cond.Attribute)
		expected := resolveDynamicValue(cond.Value, env)
		passed := evalCondition(cond.Operator, actual, found, expected)
		tr.ConditionResults = append(tr.ConditionResults, ConditionTrace{
			Attribute: cond.Attribute,
			Operator:  cond.Operator,
			Expected:  expected,
			Actual:    actual,
			Passed:    passed,
		})
		if !passed {
			allPassed = false
		}
	}

	if !allPassed {
		tr.Reason = "one or more conditions failed"
		return tr
	}

	tr.Matched = true
	tr.Reason = fmt.Sprintf("matched (%s)", pol.Effect)
	return tr
}

func matchesPrincipal(patterns []string, subType, subID string, roles, groups []string) bool {
	candidates := []string{
		subType + ":" + subID,
	}
	for _, r := range roles {
		candidates = append(candidates, "role:"+r)
	}
	for _, g := range groups {
		candidates = append(candidates, "group:"+g)
	}
	for _, pat := range patterns {
		if pat == "*" {
			return true
		}
		for _, c := range candidates {
			if matchGlob(pat, c) {
				return true
			}
		}
	}
	return false
}

func matchesAnyGlob(patterns []string, value string) bool {
	for _, p := range patterns {
		if matchGlob(p, value) {
			return true
		}
	}
	return false
}

// matchGlob supports '*' wildcard matching any sequence of characters.
func matchGlob(pattern, value string) bool {
	if pattern == "*" {
		return true
	}
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == value
	}
	if !strings.HasPrefix(value, parts[0]) {
		return false
	}
	rest := value[len(parts[0]):]
	for i := 1; i < len(parts)-1; i++ {
		idx := strings.Index(rest, parts[i])
		if idx < 0 {
			return false
		}
		rest = rest[idx+len(parts[i]):]
	}
	last := parts[len(parts)-1]
	return strings.HasSuffix(rest, last)
}

func lookupPath(env map[string]any, dotted string) (any, bool) {
	parts := strings.Split(dotted, ".")
	var cur any = env
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		v, exists := m[p]
		if !exists {
			return nil, false
		}
		cur = v
	}
	return cur, true
}

func resolveDynamicValue(val any, env map[string]any) any {
	s, ok := val.(string)
	if !ok {
		return val
	}
	if strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}") {
		refPath := strings.TrimSpace(s[2 : len(s)-1])
		if resolved, found := lookupPath(env, refPath); found {
			return resolved
		}
		return nil
	}
	return val
}

func evalCondition(op string, actual any, found bool, expected any) bool {
	switch strings.ToLower(strings.TrimSpace(op)) {
	case "exists":
		wantBool, ok := expected.(bool)
		if !ok {
			wantBool = true
		}
		return found == wantBool
	case "eq":
		if !found {
			return false
		}
		return valuesEqual(actual, expected)
	case "neq":
		if !found {
			return true
		}
		return !valuesEqual(actual, expected)
	case "in":
		if !found {
			return false
		}
		return valueInSlice(actual, expected)
	case "not_in":
		if !found {
			return true
		}
		return !valueInSlice(actual, expected)
	case "contains":
		if !found {
			return false
		}
		switch av := actual.(type) {
		case string:
			return strings.Contains(av, fmt.Sprint(expected))
		case []string:
			return slices.Contains(av, fmt.Sprint(expected))
		case []any:
			return valueInSlice(expected, av)
		default:
			return false
		}
	case "prefix":
		if !found {
			return false
		}
		return strings.HasPrefix(fmt.Sprint(actual), fmt.Sprint(expected))
	case "gt", "gte", "lt", "lte":
		if !found {
			return false
		}
		af, aok := toFloat(actual)
		ef, eok := toFloat(expected)
		if !aok || !eok {
			return false
		}
		switch op {
		case "gt":
			return af > ef
		case "gte":
			return af >= ef
		case "lt":
			return af < ef
		case "lte":
			return af <= ef
		}
	}
	return false
}

func valuesEqual(a, b any) bool {
	if af, aok := toFloat(a); aok {
		if bf, bok := toFloat(b); bok {
			return af == bf
		}
	}
	if reflect.DeepEqual(a, b) {
		return true
	}
	return fmt.Sprint(a) == fmt.Sprint(b)
}

func valueInSlice(needle any, haystack any) bool {
	switch hs := haystack.(type) {
	case []any:
		for _, item := range hs {
			if valuesEqual(needle, item) {
				return true
			}
		}
	case []string:
		for _, item := range hs {
			if valuesEqual(needle, item) {
				return true
			}
		}
	}
	return false
}

func toFloat(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int64:
		return float64(n), true
	case float64:
		return n, true
	case float32:
		return float64(n), true
	case string:
		f, err := strconv.ParseFloat(n, 64)
		return f, err == nil
	default:
		return 0, false
	}
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
