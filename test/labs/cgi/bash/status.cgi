#!/opt/bash43/bin/bash
# A server status page, as many appliances and old sites had.
echo "Content-Type: text/html"
echo
echo "<html><head><title>Status</title></head><body><h1>Status</h1><p>Up since $(date -u +%Y-%m-%d).</p></body></html>"
