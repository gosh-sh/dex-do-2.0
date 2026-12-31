# Book: local provider-admission feature

The default contract retains the existing Root eligibility list and its
sync/page methods. The opt-in `provider-eligibility-prototype` build is
for **fresh local qualification only**, not a live upgrade or migration.
It has not selected a production package or released the old Root registry.

In that feature, sale and order no longer apply global eligibility deltas.
A paid `market.closed` report checks only the latest authenticated native
admission ring of its exact canonical provider, at the receiver's current
chain time. The ring must be complete, contiguous and well-formed; stable
last status requires no time-based refresh. Missing or invalid evidence
omits the mining benchmark, not payment, sale, request output or closure.
The retired `book.eligibility_sync` and authenticated
`book.eligibility_page` return controlled NOT_READY. Existing legacy
replica rows are neither a fallback proof nor automatically modified.
No migration, cleanup or production cutover is implied.
