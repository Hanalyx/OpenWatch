package mutationresult

// RollbackDisposition preserves partial restoration independently of Success.
// Neither partial restoration nor failure establishes a completed rollback.
func RollbackDisposition(success, partial bool) string {
	if partial {
		return "partially_restored"
	}
	if success {
		return "rolled_back"
	}
	return "failed"
}
