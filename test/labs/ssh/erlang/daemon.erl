%% An Erlang/OTP SSH daemon, as an application embeds it: password sign-in
%% for one user, with a made-up password.
-module(daemon).
-export([main/0]).
main() ->
    ok = ssh:start(),
    file:make_dir("/tmp/keys"),
    os:cmd("ssh-keygen -q -t ed25519 -N '' -f /tmp/keys/ssh_host_ed25519_key"),
    {ok, _} = ssh:daemon(22, [{system_dir, "/tmp/keys"}, {user_passwords, [{"lab", "made-up-password"}]}]),
    timer:sleep(infinity).
