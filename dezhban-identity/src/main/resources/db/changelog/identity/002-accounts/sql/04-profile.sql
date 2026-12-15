CREATE TABLE DEZHBAN.USER_PROFILE (
    USER_ID                NUMBER(19,0)                 NOT NULL,
    CREATED_AT             TIMESTAMP(6) WITH TIME ZONE NOT NULL,
    MODIFIED_AT            TIMESTAMP(6) WITH TIME ZONE,
    VERSION                NUMBER(19,0) DEFAULT 0       NOT NULL,
    USER_TYPE              VARCHAR2(30 CHAR)            NOT NULL,
    NATIONAL_ID            VARCHAR2(10 CHAR)            NOT NULL,
    FIRST_NAME             VARCHAR2(100 CHAR)           NOT NULL,
    LAST_NAME              VARCHAR2(150 CHAR)           NOT NULL,
    BIRTH_DATE             DATE                         NOT NULL,
    IDENTITY_VERIFIED_AT   TIMESTAMP(6) WITH TIME ZONE
);
