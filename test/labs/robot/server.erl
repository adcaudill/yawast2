%% A TLS server on Erlang/OTP's ssl application, with RSA key exchange
%% alone: OTP before 20.1.7 (CVE-2017-1000385) answers a ClientKeyExchange
%% differently by whether its premaster secret is correctly PKCS#1 padded,
%% the Bleichenbacher oracle ROBOT finds.
-module(server).
-export([main/0]).

main() ->
    ok = ssl:start(),
    {ok, L} = ssl:listen(8443, [binary, {reuseaddr, true}, {active, false},
                                {certfile, "/lab/cert.pem"}, {keyfile, "/lab/key.pem"},
                                {versions, ['tlsv1.2', 'tlsv1.1', tlsv1]},
                                {ciphers, [{rsa, aes_128_cbc, sha}, {rsa, aes_256_cbc, sha}, {rsa, aes_128_cbc, sha256}]}]),
    io:format("listening on 8443 (OTP ~s)~n", [erlang:system_info(otp_release)]),
    accept(L).

accept(L) ->
    {ok, S} = ssl:transport_accept(L),
    spawn(fun() -> serve(S) end),
    accept(L).

serve(S) ->
    case ssl:ssl_accept(S, 10000) of
        ok ->
            _ = ssl:recv(S, 0, 5000),
            ssl:send(S, <<"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\nok\n">>),
            ssl:close(S);
        _ ->
            ok
    end.
