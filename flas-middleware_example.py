from flask import Flask, request, jsonify
from werkzeug.middleware.proxy_fix import ProxyFix
from ip_guard import assess_ip

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)

@app.route("/")
def home():
    ip = request.headers.get("X-Forwarded-For", request.remote_addr)
    result = assess_ip(ip)
    return jsonify(result.to_dict())

@app.route("/check/<ip>")
def check(ip):
    result = assess_ip(ip)
    return jsonify(result.to_dict())

if __name__ == "__main__":
    app.run(debug=True)
