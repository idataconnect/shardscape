# Plan: S3 lifecycle rules

Status: proposed. Nothing in this document is implemented yet.

## Goal

Support the lifecycle rules that make sense for a single-storage-class,
multi-site store:

| Rule | Supported | Notes |
|---|---|---|
| `Expiration` with `Days` or `Date` | Yes | Phase 2. |
| `AbortIncompleteMultipartUpload` | Yes | Phase 3. |
| `Filter` by `Prefix` | Yes | Phase 2. |
| `Filter` by `ObjectSizeGreaterThan` / `ObjectSizeLessThan` | Yes | Phase 2. The size is already stored. |
| `Filter` by tag, `And` with tags | Later | Needs object tagging, which does not exist yet. |
| `NoncurrentVersionExpiration`, `ExpiredObjectDeleteMarker` | After versioning | See [VERSIONING.md](VERSIONING.md). |
| `Transition`, `NoncurrentVersionTransition` | No | There is one storage class. |

**Decided:** For rules that contain a `Transition`, Shardscape will
reject the whole configuration with `InvalidRequest` and a message naming the
unsupported action. Accepting and ignoring transitions would let a client
believe data had moved when it had not. Terraform and similar tools will then
fail on such configs, which is the visible outcome we want.

## Prerequisites

These are shared with the versioning plan and described there:

1. The `bucket_settings` table and `Fact::BucketSetting` (done). Lifecycle
   stores its rules as JSON under the setting name `lifecycle`.
2. Real `LastModified` from the stored `updated_at` (done).
3. Tombstone purge (done). Expiration turns objects into tombstones, so without a
   purge the `objects` table grows with every expired object.

One extra column is needed for multipart aborts:

```sql
ALTER TABLE multipart_uploads ADD COLUMN initiated_at INTEGER NOT NULL DEFAULT 0;
```

Existing rows get 0, which means "unknown". The abort rule skips them, and they
can be cleaned up by hand.

## API

- `PutBucketLifecycleConfiguration`: validate the rules, store the JSON, write
  a `BucketSetting` fact. Rule IDs must be unique, at most 1000 rules, and every
  rule needs at least one supported action.
- `GetBucketLifecycleConfiguration`: return the stored rules, or
  `NoSuchLifecycleConfiguration` when there are none.
- `DeleteBucketLifecycle`: store `NULL` with a new timestamp, so the delete
  replicates like any other setting change.

The s3s crate already parses and serialises these requests. Shardscape stores
its own JSON form, so a later s3s change does not change the stored format.

## The lifecycle worker

A background task, in the same style as the GC sweep:

1. Every hour, load the buckets that have lifecycle rules.
2. For each rule, page through the bucket's objects that match the prefix,
   using the existing `list_objects` query, 1000 keys at a time.
3. For each object, compute its expiry time from `updated_at` and the rule.
   S3 rounds `Days` expirations up to the next midnight UTC, and Shardscape does
   the same.
4. If the expiry time has passed, expire the object as described below.
5. Pause briefly between pages so a large bucket does not hold the store mutex
   for long stretches.

### Expiring without conflicts between sites

Every site runs the worker. This keeps expiry working while sites are
partitioned, and it is safe because of how the expiration is written:

- The tombstone's LWW timestamp is the computed expiry time, not the current
  clock. Two sites that expire the same object write the same row with the same
  timestamp, so the second write changes nothing.
- If a client overwrote the key after the old object's expiry time, the new put
  has a higher timestamp than the expiry tombstone, so the put stays.
- If a client overwrote the key before the expiry time, the old object is no
  longer current. The worker only sees the current row, so it computes a new
  expiry from the new `updated_at`.

The tombstone timestamp is a time in the past, which is allowed. The clock's
monotonic floor applies only to timestamps the clock issues, and these
timestamps are not issued by the clock.

Once versioning exists, an expiration in an enabled bucket writes a delete
marker. Its version ID is derived from the expired version
(`blake3(bucket, key, version_id)`), so two sites write the same marker
instead of two different ones.

### Multipart aborts

Multipart upload state is local to the site where the upload started and is
not replicated. Each site aborts its own stale uploads by comparing
`initiated_at` with `DaysAfterInitiation`. This involves no other site.

### Visibility

Add counters to `shardscape status`: objects expired, uploads aborted, and the
time of the last completed pass for each bucket.

## Phases

1. **Prerequisites** listed above.
2. **Configuration API and `Expiration`** with prefix and size filters. Tests:
   rule validation, the midnight rounding, two stores that both expire the
   same object and converge to one tombstone, and an overwrite after the expiry
   time that is not lost.
3. **`AbortIncompleteMultipartUpload`**, including the `initiated_at` migration.
4. **Versioned rules** (`NoncurrentVersionExpiration` with
   `NewerNoncurrentVersions`, `ExpiredObjectDeleteMarker`), once versioning
   lands.
5. **Tag filters**, once object tagging exists.

## Suggested order across both plans

1. Shared prerequisites (bucket table, real `LastModified`, tombstone purge,
   feature negotiation).
2. Lifecycle phases 2 and 3.
3. Versioning phases 2 to 5.
4. Lifecycle phase 4, so versioned buckets have a way to reclaim space.

Lifecycle goes first because it is smaller and adds no new replication
semantics. Versioning then has noncurrent-version expiry soon after it ships.
