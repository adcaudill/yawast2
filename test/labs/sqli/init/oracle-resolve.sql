-- For out-of-band SQL injection: let the application's account (LAB) look
-- names up (UTL_INADDR), as an ACL granting it the resolve privilege does.
ALTER SESSION SET CONTAINER = FREEPDB1;
BEGIN
  DBMS_NETWORK_ACL_ADMIN.APPEND_HOST_ACE(
    host => '*',
    ace  => xs$ace_type(privilege_list => xs$name_list('resolve'), principal_name => 'LAB', principal_type => xs_acl.ptype_db));
END;
/
