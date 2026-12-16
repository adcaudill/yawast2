## Next

The ❌ controls, and the 🟡 ones with a clear next step:

1. **AC-8 System Use Notification:** look for a use notification on
   sign-in pages; an observation, since only some systems (federal ones)
   must show one.
2. **SC-13 Cryptographic Protection:** report TLS and SSH algorithms that
   aren't FIPS-approved (Camellia, ARIA, SEED, ChaCha20-Poly1305, and
   others), for systems that must use approved cryptography; whether the
   modules are FIPS 140 validated stays out of reach.
3. **AC-12 and SC-10 Session Termination and Network Disconnect:** an
   opt-in test that waits out an idle period and checks the session ended
   (slow by nature, so off by default).

