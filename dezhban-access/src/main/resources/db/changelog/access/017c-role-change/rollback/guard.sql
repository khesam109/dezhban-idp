DECLARE
    retained NUMBER;
BEGIN
    SELECT (SELECT COUNT(*) FROM DEZHBAN.ADMIN_ROLE_CHANGE WHERE ROWNUM = 1)
         + (SELECT COUNT(*) FROM DEZHBAN.ADMIN_ROLE_POLICY WHERE ROWNUM = 1) INTO retained FROM DUAL;
    IF retained > 0 THEN
        RAISE_APPLICATION_ERROR(-20172, 'Retained role decisions or policies prevent rollback');
    END IF;
END;
