DECLARE
    retained NUMBER;
BEGIN
    SELECT COUNT(*) INTO retained FROM DEZHBAN.ADMIN_CLIENT_REQUEST WHERE ROWNUM = 1;
    IF retained > 0 THEN
        RAISE_APPLICATION_ERROR(-20174, 'Retained client requests prevent rollback');
    END IF;
END;
