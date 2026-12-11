package remediation

import "strings"

// rollbackEligibleStatuses are the statuses Status.RollbackEligible accepts.
var rollbackEligibleStatuses = []Status{StatusExecuted, StatusStaged}

// ProtectedRollbackTargetRow is the condition a remediation_transactions row
// "j" meets to be a rollback target of the remediation_requests row aliased
// alias: a committed or staged step of the request's rule that a protected
// apply recorded (mutation_action_id is set). A step journaled before
// protected remediation has no mutation action and never qualifies; OpenWatch
// holds no protected record it could roll it back from.
//
// The protected rollback target lookup, the rollback_unavailable refusal and
// the rollback_available value all use this one condition.
func ProtectedRollbackTargetRow(alias string) string {
	return "j.request_id=" + alias + ".id AND j.rule_id=" + alias + ".rule_id AND j.mutation_action_id IS NOT NULL AND j.phase_result IN ('committed','staged')"
}

// RollbackEligibleSQL is a boolean SQL expression for the remediation_requests
// row aliased alias: its status is one Status.RollbackEligible accepts.
func RollbackEligibleSQL(alias string) string {
	statuses := make([]string, len(rollbackEligibleStatuses))
	for i, s := range rollbackEligibleStatuses {
		statuses[i] = "'" + string(s) + "'"
	}
	return alias + ".status IN (" + strings.Join(statuses, ",") + ")"
}

// RollbackAvailableSQL is a boolean SQL expression for the remediation_requests
// row aliased alias: its status is rollback-eligible and it holds a protected
// rollback target. It states a permanent property of the request's record,
// not whether the reviewed mutation catalog is open now.
func RollbackAvailableSQL(alias string) string {
	return "(" + RollbackEligibleSQL(alias) + " AND EXISTS(SELECT 1 FROM remediation_transactions j WHERE " + ProtectedRollbackTargetRow(alias) + "))"
}
