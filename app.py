from flask import Flask, render_template, request, redirect, url_for, jsonify
import json

app = Flask(__name__)

users = {
    "admin@gmail.com": "1234"
}

@app.route('/')
def home():
    return render_template('index1.html')


@app.route('/login', methods=['GET', 'POST'])
def login():

    if request.method == 'GET':
        return render_template('login.html')

    email = request.form['email']
    password = request.form['password']

    if email in users and users[email] == password:
        return redirect(url_for('dashboard'))

    return "Invalid Email or Password"


@app.route('/signup', methods=['GET', 'POST'])
def signup():
    if request.method == 'GET':
        return render_template('signup.html')
    return redirect(url_for('login'))


@app.route('/dashboard')
def dashboard():
    return render_template('index.html')


@app.route('/user')
def user():
    return render_template('user.html')


@app.route('/reports')
def reports():
    return render_template('reports.html')


@app.route('/map')
def map_page():
    return render_template('map.html')


@app.route('/alerts')
def alerts():
    with open('data/logs.json', 'r') as file:
        data = json.load(file)
    return jsonify(data)


if __name__ == "__main__":
    app.run(debug=True)