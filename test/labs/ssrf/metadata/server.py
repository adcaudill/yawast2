# A fake cloud metadata service: the index AWS's IMDSv1 serves, with
# made-up values, and nothing under iam/.
from http.server import BaseHTTPRequestHandler, HTTPServer

INDEX = "ami-id\nami-launch-index\nami-manifest-path\nblock-device-mapping/\nhostname\ninstance-id\nlocal-ipv4\nplacement/\n"
VALUES = {"/latest/meta-data/": INDEX, "/latest/meta-data/instance-id": "i-0lab0000000000000",
          "/latest/meta-data/hostname": "ip-10-0-0-1.lab.internal"}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = VALUES.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write((body or "Not Found").encode())


HTTPServer(("0.0.0.0", 80), Handler).serve_forever()
