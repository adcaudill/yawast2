# Node-RED with node-red-dashboard at the release given.
FROM nodered/node-red:2.2.2
ARG DASHBOARD=2.26.1
RUN npm install --no-audit --no-fund "node-red-dashboard@${DASHBOARD}"
COPY flows.json /data/flows.json
