// An Express app serving static files: on Node.js 8.5.0, path.normalize
// mishandles "foo/../" after leading "..", so express.static's check lets
// /static/../../../a/../../../../etc/passwd out (CVE-2017-14849).
const express = require('express')
const path = require('path')
const app = express()
app.get('/', (req, res) => res.send('<html><body>yawast node lab<script src="/static/main.js"></script></body></html>'))
app.use('/static', express.static(path.join(__dirname, 'static')))
app.listen(3000, () => console.log('listening on 3000 with node ' + process.version))
