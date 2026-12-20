DECLARE
    has_batches NUMBER;
BEGIN
    SELECT COUNT(*) INTO has_batches FROM DEZHBAN.KC_IMPORT_BATCH WHERE ROWNUM = 1;
    IF has_batches > 0 THEN
        RAISE_APPLICATION_ERROR(-20051, 'Import history exists. Destructive rollback refused.');
    END IF;
END;
