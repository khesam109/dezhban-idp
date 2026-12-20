DECLARE
    has_history NUMBER;
BEGIN
    SELECT COUNT(*) INTO has_history FROM DEZHBAN.LOGIN_SESSION_RESULT WHERE ROWNUM = 1;
    IF has_history > 0 THEN
        RAISE_APPLICATION_ERROR(-20061, 'Preserve browser login evidence before rollback.');
    END IF;
END;
