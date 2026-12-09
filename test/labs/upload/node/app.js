// Express with multer, keeping the original name, as multer's README's
// diskStorage example does; express.static serves the uploads.
const express = require("express");
const multer = require("multer");
const path = require("path");
const app = express();
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, path.join(__dirname, "public/uploads")),
  filename: (req, file, cb) => cb(null, path.basename(file.originalname)),
});
const upload = multer({ storage });
const form = '<form method="post" action="/avatar" enctype="multipart/form-data"><input type="file" name="avatar"><button>Upload</button></form>';
app.use(express.static(path.join(__dirname, "public")));
app.get("/", (req, res) => res.send('<a href="/avatar">Avatar</a>'));
app.get("/avatar", (req, res) => res.send(form));
app.post("/avatar", upload.single("avatar"), (req, res) => {
  const url = "/uploads/" + encodeURIComponent(req.file.filename);
  res.send('<p>Uploaded: <a href="' + url + '">your avatar</a></p>');
});
app.listen(3000);
