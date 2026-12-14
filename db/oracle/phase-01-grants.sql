-- DBA bootstrap in the target PDB, outside Liquibase. Provision both accounts
-- and a bounded tablespace quota for DEZHBAN beforehand. No privileges on
-- the Liquibase ledger are needed by the application.
GRANT CREATE SESSION, CREATE TABLE TO DEZHBAN;
GRANT CREATE SESSION TO DEZHBAN_APP;
