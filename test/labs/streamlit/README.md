# Streamlit lab

A Streamlit app with a custom component (`app/frontend/`, declared with
`components.declare_component(path=...)`, as components built in-house
are), for the generic `http.static-traversal` (CVE-2022-35918).

| Port | Streamlit | Expected |
|---|---|---|
| 10752 | 1.11.0 | `http.static-traversal` through `/component/app.lab/` |
| 10753 | 1.11.1 | nothing |

```sh
docker compose -f test/labs/streamlit/compose.yaml up -d --build
python3 test/labs/streamlit/validate.py
docker compose -f test/labs/streamlit/compose.yaml down
```

Streamlit serves a component's files at `/component/<module>.<name>/`,
joined to its directory without checking `../`. The component exists only
once a session runs the script, and its URL shows only in the frame the
page's script adds, so two things were needed:

- The render records the files rendered pages load by GET (frames'
  documents, scripts, stylesheets: `facts.LoadedFiles`), and the
  traversal check climbs from their directories too.
- A directory that holds an HTML file (the component's `index.html`)
  counts as one serving files, beside those holding scripts and styles;
  before, Streamlit's script directories (`/static/js`, `/vendor/bokeh`)
  filled the directories tried.
