# Design Hive backend

## Automatic schema migrations

`npm start` applies the dated forward scripts under `migrations/` before opening the HTTP listener or starting either background worker. Keep those files alongside `server.js` when deploying. The MySQL account used on startup needs schema permissions for the tables and indexes in the scripts. This is an upgrade path for the existing Design Hive schema, with its core users, orders and catalog tables already present.

One process at a time applies migrations. The `designhive_schema_migrations` table records each completed file and its checksum. Existing tables, columns and matching indexes can be adopted from prior manual runs. A partially applied additive migration can resume on the next start. Fix duplicate payment IDs or other migration errors before restarting. Add a new migration for further schema changes so recorded migration files keep their original checksums.

Startup skips the preflight and rollback files. The older filesystem photo migration is a separate, reviewed operation. If performing a manual rollback, stop the newer release first. After the corresponding schema rollback has succeeded, remove that file's ledger entry before a future forward upgrade.

## Payment security rollout

1. Back up the database. Run the [read-only payment preflight](migrations/20261201_payment_checkout_preflight.sql) first. Both duplicate result sets must be empty. Confirm the two payment columns are indexable and the checkout tables use InnoDB on MySQL 8. Inspect any empty-string identifiers or duplicates and reconcile them before adding the indexes.
2. Start the backend in staging so it applies [the payment migration](migrations/20261201_payment_checkout.sql). Deploy the backend and storefront together after settling legacy Razorpay orders that are already in flight. Initiation now accepts the cart, address, coupon selection and payment method, and returns the existing Razorpay order shape. It calculates the amount on the server. Existing paid orders can still return their saved receipt on browser retry.
3. In the Razorpay **Test Mode** dashboard, add a webhook at the API host using `POST /api/payments/razorpay/webhook`. Set its secret to the same distinct value as `RAZORPAY_WEBHOOK_SECRET` and subscribe to `payment.captured`, `order.paid`, `payment.failed` and `refund.processed`. Preserve the raw JSON body and the two Razorpay headers through the proxy.
4. Check that a signed delivery is acknowledged promptly. Verify repeated delivery, capture after closing the browser, and webhook delivery on either side of browser completion. Check that both paths return or create the same order, with one stock change, one coupon increment and one OTP use.

The webhook inbox contains normalized payment fields and a body hash. The worker processes durable events after acknowledgement. A stale or unfulfillable capture needs operations review. Inspect receipt and reconciliation state without printing personal data.

```sql
SELECT event_type, status, COUNT(*) AS event_count
FROM payment_events
GROUP BY event_type, status;
```

Refund events are recorded for reconciliation. They do not issue refunds or change fulfillment and inventory automatically. Before using the [rollback](migrations/20261201_payment_checkout_rollback.sql), stop the newer services, export and reconcile open checkout and inbox rows, and coordinate the previous storefront release. The rollback drops the new tables and uniqueness constraints.

## Session expiry and revocation

Inspect `SHOW CREATE TABLE users` and back up the database before the startup that applies the [session migration](migrations/20261201_session_revocation.sql) in staging. Customer tokens expire after seven days by default. Set `JWT_EXPIRES_IN` to a duration such as `7d` or to a positive integer number of seconds. Admin tokens expire after eight hours, including admin accounts signing in through the customer or Google route.

Existing signed tokens without `tv` are treated as version 0 and are subject to the new lifetime from their original issue time. Sign-in issues the current version. Protected requests read the live user row. A password update, role change or account disable invalidates the previous version immediately for new requests. An admin can set account state with `PATCH /api/admin/users/:id/disabled` and a boolean `disabled`.

For an approved force-logout of every account, run the following only after the session migration and a verified backup. This affects all active customers and staff.

```sql
UPDATE users SET token_version = token_version + 1;
```

The [session rollback](migrations/20261201_session_revocation_rollback.sql) removes the stored version and disable state. If reverting the old application, rotate the JWT signing secret through the approved secrets process so revoked tokens cannot become valid again.

## Private customer photos and catalog cutover

1. Set a strong, separate `CUSTOMER_PHOTO_SIGNING_SECRET` and the public `PUBLIC_API_ORIGIN`. Set `CUSTOMER_PHOTO_DIR` and `PHOTO_LEGACY_ARCHIVE_DIR` outside every Nginx alias, document root, and CDN origin path. Restrict permissions to the API user. Back up orders, uploads, and configuration before the startup that applies the [photo metadata migration](migrations/20261201_private_customer_photos.sql).
2. Identify public catalog files from the product, banner and other storefront asset records. Identify customer files from reviewed order item customization references. Quarantine unclassified customer or guest uploads. A copy of a personalized image must never be classed as a public catalog asset. Create the manifest privately and keep it out of Git. Replace the sample names and IDs with the reviewed inventory.

```json
{
  "catalogFiles": ["catalog-sample.webp"],
  "customerFiles": [
    { "file": "legacy-design.png", "orderItems": [{ "id": "reviewed-order-item-id", "field": "imageUrl" }] }
  ],
  "quarantineFiles": ["unlinked-legacy-photo.png"]
}
```

3. From the backend directory, first run the manifest check. Once the manifest, staging database and storage destinations have been reviewed, repeat with `--apply` to copy catalog originals into `uploads/catalog`, link migrated order photos to their owners, and archive the named legacy customer originals. Keep the original backup and reconcile any interruption before rerunning. The script's dry run only checks source files and manifest structure.

```powershell
node scripts/migrate-photo-files.mjs reviewed-photo-manifest.json
node scripts/migrate-photo-files.mjs reviewed-photo-manifest.json --apply
```

4. Serve public product originals from `uploads/catalog` at the existing `/uploads/` URLs. Generated product variants still use `/uploads/product-variants/`. Remove any reverse-proxy mapping to the old mixed directory, invalidate cached legacy customer URLs, and verify old direct URLs are inaccessible. Deploy the updated storefront together with the backend. Check guest customization, order history downloads, admin fulfillment and catalog pages. Re-upload legacy guest cart photos that have no order mapping.

Guest previews expire after 24 hours. An order linkage ends access through the guest signature. The owner and current admins can then use an authenticated request. Treat signed preview query parameters as credentials and omit them from access logs.

Retain unlinked guest photos for 30 days, except photos still referenced by an unresolved pending checkout. Reconcile pending records before purging related photos. Keep ordered photos under the business's order retention policy and purge the private legacy archive after reconciliation and the approved backup window. A read-only candidate count for guest cleanup is below.

```sql
SELECT COUNT(*) AS cleanup_candidates
FROM customer_photos AS photo
WHERE photo.order_id IS NULL
  AND photo.created_at < CURRENT_TIMESTAMP - INTERVAL 30 DAY
  AND NOT EXISTS (
    SELECT 1 FROM pending_checkouts AS checkout
    WHERE checkout.completed_order_id IS NULL
      AND JSON_CONTAINS(checkout.quote, JSON_QUOTE(photo.filename), '$.photoIds')
  );
```

Before the [photo rollback](migrations/20261201_private_customer_photos_rollback.sql), archive the access mappings and keep private files outside all public mounts. Restore fulfillment access through a reviewed private recovery path.
