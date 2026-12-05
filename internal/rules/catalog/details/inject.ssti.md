---
impact: >-
  Template engines give templates access to the application's objects, and
  usually a way from there to the runtime, so server-side template injection
  typically becomes remote code execution on the server.
---
The application builds a template from user input (for example, rendering
`"Hello " + name` as a template) instead of passing the input to a fixed
template as data. yawast sends expressions that multiply two random numbers in
the syntax of common engines and finds their product in the response; the
finding names the syntax that worked and the engines that use it.

## How to fix it

Keep templates fixed and pass input as context:

```python
# Jinja2: vulnerable
render_template_string("Hello " + name)
# safe
render_template_string("Hello {{ name }}", name=name)
```

If users must author templates (email designers, CMS themes), use a
logic-less format (Mustache) or the engine's sandbox, and treat sandbox
escapes as a known risk: keep the engine updated.
