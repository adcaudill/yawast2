package httpx

import (
	"bytes"
	"net/http"
	"regexp"
	"time"
)

// conflictTries is how many times a request the database rolled back is
// sent again.
const conflictTries = 2

// rolledBack matches an error page about a transaction lost to another
// one: an optimistic lock (JPA and Hibernate, Rails, Entity Framework,
// Django), a deadlock's victim, a serialization failure, or a locked
// SQLite file.
var rolledBack = regexp.MustCompile(`ObjectOptimisticLockingFailure|OptimisticLockException|StaleObjectState|StaleStateException|StaleObjectError|` +
	`DbUpdateConcurrencyException|Deadlock found when trying to get lock|deadlock detected|could not serialize access due to|` +
	`was deadlocked on lock|ORA-00060|ORA-08177|SQLITE_BUSY|database (?:table )?is locked`)

// conflicted reports whether the answer says the request's work was
// undone because another request got there first. Checks run at once, on
// one session, so the scan causes these itself; what the server would
// have answered shows when the request is sent again, as the databases'
// documentation asks.
//
// Requests sent together on purpose (Together: a race is what's tested)
// keep the answer they got.
func conflicted(ex *Exchange) bool {
	return ex != nil && ex.Response != nil && ex.Response.StatusCode >= http.StatusInternalServerError &&
		ex.Request.Context().Value(prepaidKey{}) == nil && rolledBack.Match(ex.Body) && !rolledBack.Match(ex.RequestBody)
}

// Conflicts counts the requests another one undid in the site's database.
func (c *Client) Conflicts() int64 { return c.conflicts.Load() }

// settle sends a request that lost to another again, after a short pause,
// and returns the last answer.
func (c *Client) settle(ex *Exchange, limit int64) *Exchange {
	if conflicted(ex) {
		c.conflicts.Add(1)
	}
	for try := 1; try <= conflictTries && conflicted(ex); try++ {
		select {
		case <-ex.Request.Context().Done():
			return ex
		case <-time.After(time.Duration(try) * 60 * time.Millisecond):
		}
		next, err := c.send(retryRequest(ex.Request, ex.Request.Header, bytes.Clone(ex.RequestBody)), limit)
		if err != nil {
			return ex
		}
		ex = next
	}
	return ex
}
