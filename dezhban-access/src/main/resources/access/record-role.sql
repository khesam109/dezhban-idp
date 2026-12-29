INSERT INTO DEZHBAN.ADMIN_ROLE_CHANGE
    (ID, COMMAND_ID, ACTOR_SUBJECT, ACTOR_AUTHENTICATED_AT, CLIENT_REGISTRATION_ID,
     CLIENT_ID, CLIENT_VERSION, GRANT_ID, ACCESS_JTI, TARGET_SUBJECT, ROLE_CODE, ACTION_CODE, REASON_CODE,
     EXPECTED_VERSION, EXPECTED_ASSIGNMENT_ID, OUTCOME, ASSIGNMENT_ID, APPROVED_ROLE_VERSION, MODE_CODE,
     RESULT_VERSION, RESULT_NOT_BEFORE)
VALUES (:id, :command, :actor, :authenticated, :registration, :client, :revision,
        :grant, :jti, :target, :role, :action, :reason, :expected, :previous, :outcome, :assignment,
        :approved, :mode, :version, :cutoff)
