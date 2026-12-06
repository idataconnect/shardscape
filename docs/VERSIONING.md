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

1. **Bucket configuration table and fact.** Done. Buckets are still implicit,
   but settings live in a `bucket_settings` table with one row per
   (bucket, setting). Each row is its own LWW register, so a versioning change
   at one site and a lifecycle change at another site do not overwrite each
   other:

   ```sql
   CREATE TABLE bucket_settings (
       bucket     TEXT NOT NULL,
       setting    TEXT NOT NULL,   -- 'versioning', 'lifecycle', ...
       value      TEXT,            -- NULL = cleared
       updated_at INTEGER NOT NULL,
       PRIMARY KEY (bucket, setting)
   );
   ```

   `Fact::BucketSetting { bucket, setting, value }` replicates changes. Equal
   timestamps keep the larger value. A node that receives a fact kind it cannot
   decode stops at that fact and retries it on later passes instead of
   skipping it.

2. **Real LastModified.** Done. GET, HEAD and listings return the stored
   `updated_at`. Clients use this
   value to order versions, and lifecycle uses it to compute object age.

3. **Feature negotiation.** Done. The cluster config response carries a
   `features` list (`store::FEATURES`, currently `["bucket-settings-v1"]`).
   During membership gossip each node fetches every peer's features at most
   every five minutes and stores them in `nodes.features`.
   `peers_missing_feature` lists peers that have not reported a feature,
   including peers whose features are not known yet. The lifecycle API will
   refuse to write bucket settings until every peer reports
   `bucket-settings-v1`, and `PutBucketVersioning Enabled` will do the same
   with `versioning-v1`.

4. **Tombstone purge.** Done. An hourly task deletes object tombstones and
   cleared bucket settings once every known peer has caught up past them.
   After each fact pull that leaves this node holding all of a peer's facts,
   the node records the time of that pull. The purge cutoff is the earliest
   such time across all peers, minus one hour for clock skew. A peer this node
   has never caught up with blocks the purge. There is no fixed age horizon,
   so a site that is offline for months does not bring deleted objects back.
   The cost is that a peer that is gone for good blocks purging until it is
   removed from the `nodes` table.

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
- **Tombstone purge.** Decided: purge only after every peer has caught up
  (see prerequisite 4). Removed-version tombstones should use the same rule.
- **Mixed-version clusters.** Covered by feature negotiation. Until every peer
  reports the feature, versioning cannot be enabled.
- **Storage growth.** Enabled buckets grow without limit until lifecycle
  noncurrent rules exist. Lifecycle is planned to land before versioning, and
  noncurrent rules right after versioning.
