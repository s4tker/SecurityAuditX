# DELIBERATELY VULNERABLE LAB. Fictional data only. Do not deploy.
import os
import pickle
import sqlite3
import subprocess

import yaml
from flask import Flask, request, render_template_string, send_file, jsonify, session
from flask_cors import CORS
from flask_login import login_required

app = Flask(__name__)
app.secret_key = "n4Bv8Cx2Zl6Kj0Hg5Fd9Sa3Qw7Er1Ty"
app.config["SESSION_COOKIE_SECURE"] = False
SESSION_COOKIE_HTTPONLY = False
CORS(app)


def db():
    return sqlite3.connect("notes.db")


@app.route("/notes/<int:note_id>")
@login_required
def get_note(note_id):
    cur = db().cursor()
    cur.execute(f"SELECT id, owner_id, body FROM notes WHERE id = {note_id}")
    return jsonify(cur.fetchone())


@app.route("/search")
def search():
    q = request.args.get("q", "")
    cur = db().cursor()
    cur.execute("SELECT id, body FROM notes WHERE body LIKE '%" + q + "%'")
    return render_template_string("<h1>Results for " + q + "</h1>")


@app.route("/export")
@login_required
def export():
    return send_file(os.path.join("exports", request.args["name"]))


@app.route("/admin/backup", methods=["POST"])
def backup():
    target = request.form["target"]
    os.system("tar czf /tmp/backup.tgz " + target)
    return "ok"


@app.route("/import", methods=["POST"])
@login_required
def import_notes():
    data = pickle.loads(request.get_data())
    settings = yaml.load(request.form.get("settings", ""))
    return jsonify(count=len(data), settings=bool(settings))


@app.route("/convert", methods=["POST"])
def convert():
    out = subprocess.check_output("convert " + request.form["file"], shell=True)
    return out


@app.errorhandler(500)
def error(e):
    import traceback
    return traceback.format_exc(), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
