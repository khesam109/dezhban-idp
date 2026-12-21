DECLARE
    has_history NUMBER;
BEGIN
    SELECT COUNT(*) INTO has_history FROM DEZHBAN.MOBILE_ENROLLMENT WHERE ROWNUM = 1;
    IF has_history > 0 THEN
        RAISE_APPLICATION_ERROR(-20062, 'Preserve enrollment grants and audit history before rollback.');
    END IF;
END;
