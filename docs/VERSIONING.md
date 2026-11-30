# Plan: S3 object versioning

Status: proposed. Nothing in this document is implemented yet, except that
`ListObjectVersions` already returns each object as a single `null` version.

## Goal

Support S3 bucket versioning: `PutBucketVersioning` / `GetBucketVersioning`,
version IDs on writes, reads and deletes of specific versions, delete markers,
full `ListObjectVersions`, and the `Suspended` state. Object Lock and MFA delete
are out of scope.

## Why it fits the design

Shardscape replicates metadata as an LWW fact log. An object version is an
immutable record with a unique ID, so the set of versions of a key is a
grow-only set, which replicates without conflicts. Today two sites that write
the same key at the same time keep only the write with the higher timestamp.
With versioning enabled, both writes survive as versions, and the one with the
higher timestamp is current.

The parts that need care are listed under "Risks and decisions".

## Shared prerequisites (also needed by lifecycle)

These land first, in this order. Each is useful by itself.

1. **Bucket configuration table and fact.** Buckets are implicit today. Add a
   `buckets` table with one row per configured bucket and one LWW timestamp per
   setting, so that a versioning change at one site and a lifecycle change at
   another site do not overwrite each other:

   ```sql
   CREATE TABLE buckets (
       bucket            TEXT PRIMARY KEY,
       versioning        TEXT NOT NULL DEFAULT 'unversioned', -- unversioned | enabled | suspended
       versioning_ts     INTEGER NOT NULL DEFAULT 0,
       lifecycle         TEXT,                                 -- JSON, NULL = no rules
       lifecycle_ts      INTEGER NOT NULL DEFAULT 0
   );
   ```

   Add `Fact::BucketSetting { bucket, setting, value }`. Applying it updates one
   column pair only if the incoming timestamp is newer.

2. **Real LastModified.** Every response currently reports the current time as
   `LastModified`. Return the stored `updated_at` instead. Clients use this
   value to order versions, and lifecycle uses it to compute object age.

3. **Feature negotiation.** Add a `features` list to the cluster config response
   (for example `["versioning-v1"]`). An older node that receives a versioned
   fact would ignore the version ID and overwrite its current object, so
   `PutBucketVersioning Enabled` is refused until every known peer reports the
   feature.

4. **Tombstone purge.** Delete tombstone rows older than a configurable horizon.
   The current code never purges them. Versioning adds many more removed
   rows, so this has to exist before versioning ships. See the decision below on
   the horizon length.

## Data model

Add an `object_versions` table and keep `objects` as the current version of
each key, updated in the same transaction. Every existing read and list path
keeps working against `objects`, so they don't all change at once.

```sql
CREATE TABLE object_versions (
    bucket            TEXT NOT NULL,
    key               TEXT NOT NULL,
    version_id        TEXT NOT NULL,     -- 'null' for unversioned writes
    ts                INTEGER NOT NULL,  -- LWW timestamp; orders versions
    blocks            BLOB NOT NULL,
    size              INTEGER NOT NULL,
    etag              TEXT NOT NULL,
    is_delete_marker  INTEGER NOT NULL DEFAULT 0,
    removed           INTEGER NOT NULL DEFAULT 0,  -- tombstone for a permanently deleted version
    PRIMARY KEY (bucket, key, version_id)
);
CREATE INDEX object_versions_by_age ON object_versions (bucket, key, ts DESC);
```

The current version of a key is the non-removed row with the highest
`(ts, version_id)`. If that row is a delete marker, the key reads as missing.
`objects` holds a copy of that row and is updated whenever an applied fact
changes which row is current.

### Version IDs

Each site generates version IDs locally, with no coordination:

```
<ts as 16 hex digits><first 8 hex digits of blake3(location_id)>
```

Sorting by ID gives the same order as sorting by timestamp, and the site
suffix breaks ties between sites. IDs are opaque to clients, so the format can
change later.

### The `null` version

Unversioned and suspended buckets write version ID `null`. That row is replaced
in place by the next unversioned write. It is an LWW register inside the version
set, and the existing LWW rule applies to it unchanged, because the primary key
includes the version ID.

## Facts

- `ObjectPut` gains `version_id` (serde default `"null"`) and
  `is_delete_marker` (default `false`). Facts from older nodes decode as `null`
  version puts, which matches what they meant.
- `ObjectDelete` keeps its meaning for unversioned buckets: it writes a
  tombstone on the `null` version.
- New `VersionRemove { bucket, key, version_id }` for `DeleteObject` with a
  `versionId`. It sets `removed = 1` on that one row with LWW.

A delete in an enabled bucket without a version ID is an `ObjectPut` with
`is_delete_marker = true` and a fresh version ID.

## API changes

| Operation | Change |
|---|---|
| `PutBucketVersioning` / `GetBucketVersioning` | New, backed by the `buckets` table. |
| `PutObject`, `CompleteMultipartUpload`, `CopyObject` | Return `x-amz-version-id`. |
| `GetObject`, `HeadObject` | Accept `versionId`. Return `x-amz-version-id`. A current delete marker returns 404 with `x-amz-delete-marker: true`. |
| `DeleteObject` | Without `versionId`: delete marker in enabled buckets. With `versionId`: remove that version. |
| `DeleteObjects` | Same as `DeleteObject`, per entry. |
| `ListObjectVersions` | List from `object_versions`, newest first per key, paged with `key_marker` + `version_id_marker`. Delete markers go in `DeleteMarkers`. |
| `CopyObject` / `UploadPartCopy` | Honour `versionId` in the copy source. |

## GC

The live block set becomes the blocks of every non-removed row in
`object_versions`, plus in-progress multipart parts. Noncurrent versions keep
their blocks alive. Space is reclaimed only by removing versions, either by
hand or with the lifecycle rule `NoncurrentVersionExpiration`.

## Phases

1. **Prerequisites** 1 to 4 above.
2. **Schema with `null` versions only.** Add `object_versions` and backfill one
   `null` row per existing object. Writes go to both tables. No behavior
   change. Tests check that both tables stay consistent after multi-site fact
   exchange.
3. **Enabled versioning.** Version IDs on put, versioned get/head, delete
   markers, `VersionRemove`, the versioning API, and feature gating.
4. **Full `ListObjectVersions`** with pagination and delete markers.
5. **Suspended state**, including the S3 rule that a write in a suspended bucket
   replaces the `null` version but keeps other versions.

Each phase adds store-level convergence tests in the style of the existing
`lww_*` tests: two stores, writes on both, fact exchange in both orders, and a
check that both stores end with the same rows.

## Risks and decisions

- **Clock quality decides which version is current.** Versions are ordered by
  LWW timestamp. The clock reference fix keeps sites within tens of
  milliseconds, so two puts closer together than that at different sites may
  rank differently than wall-clock order. Both versions are kept either way.
- **Tombstone purge horizon.** A removed-version tombstone that is purged
  before an offline site has sent its copy of that version would let the
  version come back. The architecture expects sites to be offline for weeks.
  Proposal: default horizon 90 days, configurable, and a warning in
  `shardscape status` when a peer has been unreachable for longer than half the
  horizon. This needs your decision.
- **Mixed-version clusters.** Covered by feature negotiation. Until every peer
  reports the feature, versioning cannot be enabled.
- **Storage growth.** Enabled buckets grow without limit until lifecycle
  noncurrent rules exist. Lifecycle is planned to land before versioning, and
  noncurrent rules right after versioning.
