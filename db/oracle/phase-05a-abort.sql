-- Maintenance only. Stop the job first. Bind the reviewed batch ID and the
-- approved manifest digest (hex) in the same session. Inspect the row count
-- before committing. A deliberate abort never deletes committed identities.
UPDATE DEZHBAN.KC_IMPORT_BATCH
SET STATUS = 'ABORTED', COMPLETED_AT = SYSTIMESTAMP AT TIME ZONE 'UTC'
WHERE ID = :batch_id AND MANIFEST_DIGEST = HEXTORAW(:manifest_sha256) AND STATUS = 'OPEN';
