"""A Flask app with Flask-WTF: /protected uses CSRFProtect; /unchecked
renders the token (form.hidden_tag()) but is exempted from the check."""
from flask import Flask, render_template_string, request
from flask_wtf import FlaskForm
from flask_wtf.csrf import CSRFProtect
from wtforms import StringField

app = Flask(__name__)
app.config["SECRET_KEY"] = "lab-only-not-secret"
csrf = CSRFProtect(app)

class EmailForm(FlaskForm):
    email = StringField("email")

PAGE = '<form method="post" action="{{ action }}">{{ form.hidden_tag() }}{{ form.email() }}<input type="submit" value="Save"></form>'

def handle(action):
    form = EmailForm(meta={"csrf": True})
    if request.method == "POST":
        return "<p>Saved " + (request.form.get("email") or "") + "</p>"
    return render_template_string(PAGE, form=form, action=action)

@app.route("/protected", methods=["GET", "POST"])
def protected():
    return handle("/protected")

@app.route("/unchecked", methods=["GET", "POST"])
@csrf.exempt
def unchecked():
    return handle("/unchecked")

@app.route("/")
def index():
    return '<a href="/protected">protected</a> <a href="/unchecked">unchecked</a>'
