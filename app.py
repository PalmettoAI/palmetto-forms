#!/usr/bin/env python3
import os
import json
import resend
import spam_filter
import seo_check
from flask import Flask, request, redirect, jsonify
from flask_cors import CORS
from waitress import serve

app = Flask(__name__)
CORS(app)

resend.api_key = os.environ.get("RESEND_API_KEY", "")
FROM_EMAIL = os.environ.get("FROM_EMAIL", "forms@palmettoaiautomation.com")
CLIENTS_FILE = os.path.join(os.path.dirname(__file__), "clients.json")

SKIP_FIELDS = {"client_id", "_redirect", "_honeypot", "_t"}


def client_ip():
    return (
        request.headers.get("CF-Connecting-IP")
        or request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
        or request.remote_addr
        or ""
    )


def load_clients():
    with open(CLIENTS_FILE) as f:
        entries = json.load(f)
    return {c["id"]: c for c in entries}


def build_email_html(client_name, fields):
    rows = "".join(
        f"<tr><td style='padding:6px 12px;font-weight:600;color:#555;white-space:nowrap'>"
        f"{k.replace('_', ' ').replace('-', ' ').title()}</td>"
        f"<td style='padding:6px 12px;color:#222'>{v}</td></tr>"
        for k, v in fields.items()
    )
    return f"""
<!DOCTYPE html>
<html>
<body style="font-family:Arial,sans-serif;background:#f5f5f5;padding:20px">
  <div style="max-width:600px;margin:0 auto;background:#fff;border-radius:8px;overflow:hidden;box-shadow:0 2px 8px rgba(0,0,0,0.1)">
    <div style="background:#CC0000;padding:20px 24px">
      <h2 style="margin:0;color:#fff;font-size:1.2rem">New Estimate Request</h2>
      <p style="margin:4px 0 0;color:rgba(255,255,255,0.85);font-size:0.9rem">{client_name}</p>
    </div>
    <div style="padding:24px">
      <table style="width:100%;border-collapse:collapse">
        {rows}
      </table>
    </div>
    <div style="padding:12px 24px;background:#f9f9f9;border-top:1px solid #eee">
      <p style="margin:0;font-size:0.75rem;color:#999">Sent by PalmettoAI Forms — palmettoaiautomation.com</p>
    </div>
  </div>
</body>
</html>"""


@app.route("/submit", methods=["POST"])
def submit():
    data = request.form.to_dict()
    redirect_url = data.get("_redirect", "/").strip() or "/"
    client_id = data.get("client_id", "").strip()

    fields = {k: v for k, v in data.items() if k not in SKIP_FIELDS and v.strip()}

    try:
        clients = load_clients()
    except Exception as e:
        app.logger.error(f"Failed to load clients.json: {e}")
        return jsonify({"error": "Service configuration error"}), 500

    client = clients.get(client_id)
    if not client:
        return jsonify({"error": f"Unknown client: {client_id}"}), 400

    reasons = spam_filter.base_reasons(data, fields)
    if client.get("strict"):
        if client.get("require_token"):
            why = spam_filter.token_problem(data.get("_t", ""))
            if why:
                reasons.append(why)
        reasons += spam_filter.strict_reasons(data, fields, client)
    limited = spam_filter.rate_limited(client_ip())
    maxx_action = "deliver"
    if client.get("guard") == "maxx-estimate":
        maxx_action, reasons = spam_filter.maxx_decision(
            data, fields, base=reasons, rate_limited=limited
        )
    elif limited:
        reasons.append("rate limit (>3 per 10 min from one IP)")

    if client.get("guard") == "maxx-estimate":
        if maxx_action == "block":
            preview = " ".join(fields.get("message", "").split())[:160]
            who = spam_filter.maxx_display_name(data, fields) or "?"
            recover = json.dumps(spam_filter.maxx_recover_fields(data), ensure_ascii=False)
            app.logger.warning(
                f"Spam blocked [{client_id}] from {who!r} <{data.get('email', '?')}>"
                f" ip={client_ip()}: {'; '.join(reasons)} | msg={preview!r} recover={recover}"
            )
            return redirect(redirect_url, 302)
    elif reasons:
        # Pretend success so bots don't learn what tripped the filter
        preview = " ".join(fields.get("message", "").split())[:160]
        app.logger.warning(
            f"Spam blocked [{client_id}] from {fields.get('name', '?')!r} <{data.get('email', '?')}>"
            f" ip={client_ip()}: {'; '.join(reasons)} | msg={preview!r}"
        )
        return redirect(redirect_url, 302)

    subject = f"New Estimate Request — {client['name']}"
    html = build_email_html(client["name"], fields)
    if client.get("guard") == "maxx-estimate" and maxx_action == "flag":
        subject = f"Possible spam — {subject}"
        html = html.replace(
            "<h2 style=\"margin:0;color:#fff;font-size:1.2rem\">New Estimate Request</h2>",
            "<h2 style=\"margin:0;color:#fff;font-size:1.2rem\">Possible spam — New Estimate Request</h2>",
        )
        preview = " ".join(fields.get("message", "").split())[:160]
        who = spam_filter.maxx_display_name(data, fields) or "?"
        recover = json.dumps(spam_filter.maxx_recover_fields(data), ensure_ascii=False)
        app.logger.warning(
            f"Spam flagged [{client_id}] from {who!r} <{data.get('email', '?')}>"
            f" ip={client_ip()}: {'; '.join(reasons)} | msg={preview!r} recover={recover}"
        )

    message = {
        "from": FROM_EMAIL,
        "to": client["email"],
        "subject": subject,
        "html": html,
    }
    # Optional. Other clients omit this and stay a single To address.
    if client.get("cc"):
        message["cc"] = client["cc"]

    try:
        resend.Emails.send(message)
    except Exception as e:
        app.logger.error(f"Resend error: {e}")
        return jsonify({"error": "Failed to send email"}), 500

    return redirect(redirect_url, 302)


@app.route("/token", methods=["GET"])
def token():
    """Signed page-load timestamp. form-guard.js puts it in the form's _t field;
    bots that POST straight to /submit never have one."""
    resp = jsonify({"t": spam_filter.make_token()})
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/seo-check", methods=["GET"])
def seo_check_route():
    """Free on-page SEO snapshot for palmettoaiautomation.com/free-seo-check.html."""
    if not seo_check.allow(client_ip()):
        resp = jsonify({"error": "You've run several checks in a row. Try again in about 10 minutes."})
        resp.status_code = 429
    else:
        try:
            resp = jsonify(seo_check.run_limited(request.args.get("url", "")))
        except seo_check.CheckError as e:
            resp = jsonify({"error": str(e)})
            resp.status_code = 400
        except Exception as e:
            app.logger.error(f"seo-check failed: {e!r}")
            resp = jsonify({"error": "Something went wrong checking that site. Try again or book a free audit."})
            resp.status_code = 500
    resp.headers["Cache-Control"] = "no-store"
    return resp


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "clients": len(load_clients())}), 200


@app.route("/", methods=["GET"])
def index():
    return jsonify({"service": "palmetto-forms", "status": "running"}), 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    print(f"Starting palmetto-forms on port {port}")
    serve(app, host="0.0.0.0", port=port, threads=4)
