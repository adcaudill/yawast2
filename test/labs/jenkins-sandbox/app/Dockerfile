# vulhub's Jenkins 2.138 (MIT; its plugins installed, security off) with
# the Script Security and Pipeline: Groovy plugins at the versions given:
# script-security 1.48 (CVE-2019-1003000, CVE-2019-1003029), 1.53
# (CVE-2019-1003029) or 1.54 (fixed); workflow-cps 2.56 (CVE-2019-1003030)
# or 2.64 (fixed). The plugins are fetched in a current image (the old
# one's certificates can't verify the update site).
FROM curlimages/curl:latest AS plugins
ARG SCRIPT_SECURITY=1.48
ARG WORKFLOW_CPS=2.56
WORKDIR /tmp/p
RUN curl -fsSL -o script-security.jpi https://updates.jenkins.io/download/plugins/script-security/${SCRIPT_SECURITY}/script-security.hpi \
 && curl -fsSL -o workflow-cps.jpi https://updates.jenkins.io/download/plugins/workflow-cps/${WORKFLOW_CPS}/workflow-cps.hpi

FROM vulhub/jenkins:2.138
COPY --from=plugins --chown=jenkins:jenkins /tmp/p/script-security.jpi /tmp/p/workflow-cps.jpi /usr/share/jenkins/ref/plugins/
