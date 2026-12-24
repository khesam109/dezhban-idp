-- Phase 09 could only express delegated access. Backfill existing rows before removing the default.
ALTER TABLE DEZHBAN.OAUTH_SCOPE ADD ACCESS_MODE VARCHAR2(12 CHAR) DEFAULT 'DELEGATED' NOT NULL;
