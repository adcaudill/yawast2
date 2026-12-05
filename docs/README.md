# yawast.com

The project's website, published with GitHub Pages from this folder (Jekyll,
no theme: `_layouts`, `_includes`, and `assets` hold everything).

```sh
cd docs
bundle install
bundle exec jekyll serve --livereload   # http://127.0.0.1:4000
```

`_data/checks.json`, `_data/rules.json`, `_data/release.yml`, and
`changelog.md` are generated from the code and `CHANGELOG.md` by
`scripts/update-site-data.sh`; CI fails when they are out of date.

Design notes:

- Light and dark themes come from CSS custom properties in
  `assets/css/site.css`. The theme follows the system unless the visitor
  picks one (stored in `localStorage`), and is set before first paint by an
  inline script in `_includes/head.html`.
- The terminal demos on the home page (`assets/js/terminal.js`) replay real
  yawast output, shortened; with `prefers-reduced-motion`, they show the
  finished output without animation.
- No web fonts, analytics, or third-party requests.
