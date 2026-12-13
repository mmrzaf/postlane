package postgres

// threadKeySQL resolves a new message's thread_key from the named arguments
// @thread_key and @thread_parent (see domainmail.ThreadAnchor). A message that
// names only its parent joins the parent's conversation when the parent is
// stored, and otherwise is anchored on the parent's id, which the parent will
// carry as its own key when it arrives as a root.
const threadKeySQL = `COALESCE(
	NULLIF(@thread_key, ''),
	(SELECT p.thread_key FROM messages p
	 WHERE p.internet_message_id = NULLIF(@thread_parent, '') AND p.thread_key <> ''
	 LIMIT 1),
	@thread_parent
)`
