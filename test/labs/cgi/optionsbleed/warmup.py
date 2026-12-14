"""Traffic for the Optionsbleed lab: requests of varied sizes across the
directories, whose .htaccess files each register a method httpd doesn't
know. A busy server gets there on its own; a fresh one needs this first.
Usage: python3 warmup.py PORT [ROUNDS]"""
import http.client
import os
import random
import sys

port, rounds = int(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 400
for _ in range(rounds):
    for d in random.sample(["/a/", "/b/", "/c/", "/d/", "/"], 5):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c.request(random.choice(["GET", "OPTIONS"]), d + "?" + os.urandom(random.randint(1, 80)).hex(),
                  headers={"X-Traffic": os.urandom(random.randint(1, 300)).hex()})
        c.getresponse().read()
        c.close()
