---
impact: >-
  An attacker can claim the resource your DNS still points at and serve any
  content under your host name: convincing phishing pages, malware, scripts
  that read cookies scoped to your domain, and certificates issued for the
  name.
---
A host name is a CNAME to a cloud resource that no longer exists (an app,
bucket, or site that was deleted), or to a domain that isn't registered.
Many services let anyone create a resource with that name, and then answer
for your host. The finding shows the CNAME chain, the service, and why it is
claimable.

## How to fix it

Remove the DNS record, or point it at a resource you own. Make removing DNS
records part of decommissioning cloud resources, and review records pointing
at third-party services regularly.
