#imports
import os
import random
import string
from datetime import datetime, timedelta, date
from functools import wraps
from flask import (Flask, render_template, request, redirect, url_for, flash, session, make_response)
from flask_login import current_user, login_required, LoginManager, UserMixin, login_user, logout_user
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text, bindparam
from flask_mail import Mail, Message
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from flask_wtf.csrf import CSRFProtect
from itsdangerous import URLSafeTimedSerializer, SignatureExpired
import pdfkit

load_dotenv()

pdf_config = pdfkit.configuration(
    wkhtmltopdf=r"C:\Program Files\wkhtmltopdf\bin\wkhtmltopdf.exe"
)
app = Flask(__name__)
app.config['SECRET_KEY'] = os.getenv('SECRET_KEY', 'devkey')
app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('SQLALCHEMY_DATABASE_URI')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USE_SSL'] = False
app.config['MAIL_USERNAME'] = os.getenv('MAIL_USERNAME')
app.config['MAIL_PASSWORD'] = os.getenv('MAIL_PASSWORD')

mail = Mail(app)
csrf = CSRFProtect(app)

class User(db.Model):
    __tablename__ = "users"
    uid = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    userFName = db.Column(db.String(50), nullable=False)
    userMI = db.Column(db.String(1))
    userLName = db.Column(db.String(50), nullable=False)
    userEmail = db.Column(db.String(100), nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)

    def get_id(self):
        return str(self.uid)
    
class Owner(db.Model):
    __tablename__ = "owners"
    oid = db.Column(db.Integer, primary_key=True, autoincrement=True)
    fname = db.Column(db.String(50), nullable=False)
    lname = db.Column(db.String(50), nullable=False)
    telephone = db.Column(db.String(20))
    dob = db.Column(db.Date)
    street = db.Column(db.String(100))
    township = db.Column(db.String(100))
    city = db.Column(db.String(100))
    state = db.Column(db.String(2))
    zip = db.Column(db.String(10))
    email = db.Column(db.String(100))
    dogs = db.relationship("DogInfo", secondary="ownerDog", backref="owners")

class DogInfo(db.Model):
    __tablename__ = "doginfo"
    did = db.Column(db.Integer, primary_key=True)
    entrydate = db.Column(db.Date, nullable=False)
    dname = db.Column(db.String(100), nullable=False)
    age = db.Column(db.Integer, nullable=False)
    breed = db.Column(db.String(100), nullable=False)
    color = db.Column(db.String(50), nullable=False)
    gender = db.Column(db.String(6), nullable=False)
    createdBy = db.Column(db.Integer)
    createdAt = db.Column(db.DateTime, default=datetime.utcnow)
    updatedBy = db.Column(db.Integer)
    updatedAt = db.Column(db.DateTime, onupdate=datetime.utcnow)

class OwnerDog(db.Model):
    __tablename__ = "ownerDog"
    odid = db.Column(db.Integer, primary_key=True)
    oid = db.Column(db.Integer, db.ForeignKey("owners.oid"), nullable=False)
    did = db.Column(db.Integer, db.ForeignKey("doginfo.did"), nullable=False)

def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "username" not in session:
            flash("Please log in first.", "danger")
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return wrapper

# Make session permanent
@app.before_request
def make_session_permanent():
    session.permanent = True
    app.permanent_session_lifetime = timedelta(minutes=30)

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username").strip()
        password = request.form.get("password").strip()

        # Use text() to wrap raw SQL
        user = db.session.execute(
            text("SELECT * FROM users WHERE username=:username"),
            {"username": username}
        ).fetchone()

        if user and check_password_hash(user.password_hash, password):
            session["uid"] = user.uid
            session["username"] = user.username
            flash("Logged in successfully!", "success")
            return redirect(url_for("dashboard"))
        else:
            flash("Invalid username or password.", "danger")
            return redirect(url_for("login"))

    return render_template("login.html")

@app.route("/logout")
@login_required
def logout():
    # Clear session completely
    keys_to_clear = ['cart', 'selected_owners', 'new_owners', 'selected_licenses', 'current_dog_ids']
    for key in keys_to_clear:
        session.pop(key, None)

    # Finally clear the rest
    session.clear()
    flash("Logged out successfully.", "success")
    return redirect(url_for("login"))

# Example protected route
@app.route("/dashboard")
def dashboard():
    if "uid" not in session:
        flash("Please log in first.", "warning")
        return redirect(url_for("login"))
    return render_template("dashboard.html", username=session["username"])

@app.route("/registerUser", methods=["GET", "POST"])
def registerUser():
    if request.method == "POST":
        username = request.form.get("username").strip()
        password = request.form.get("password").strip()
        fname = request.form.get("userFName").strip()
        mi = request.form.get("userMI").strip()
        lname = request.form.get("userLName").strip()
        email = request.form.get("userEmail").strip()

        # Hash the password
        password_hash = generate_password_hash(password)

        # Insert into DB
        try:
            db.session.execute(
                text("INSERT INTO users (username, userFName, userMI, userLName, userEmail, password_hash) "
                     "VALUES (:username, :userFName, :userMI, :userLName, :userEmail, :password_hash)"),
                {"username": username, "userFName": fname, "userMI": mi, "userLName": lname, "userEmail": email, "password_hash": password_hash}
            )
            db.session.commit()
            flash("Registration successful! Please log in.", "success")
            return redirect(url_for("login"))
        except Exception as e:
            flash(f"Error: {str(e)}", "danger")
            return redirect(url_for("registerUser"))

    return render_template("registerUser.html")

@app.route('/existingOwner', methods=['GET', 'POST'])
@login_required
def existingOwner():
    # Ensure session key exists
    if 'new_owners' not in session:
        session['new_owners'] = []
    new_owners = session['new_owners']

    selected_owners = session.get('selected_owners', [])
    owners = []

    if request.method == 'POST':
        # SEARCH OWNER
        if 'search' in request.form:
            fname = request.form.get('fname', '').strip()
            lname = request.form.get('lname', '').strip()
            street = request.form.get('street', '').strip()
            telephone = request.form.get('telephone', '').strip()
            email = request.form.get('email', '').strip()

            query = "SELECT * FROM owners WHERE 1=1"
            params = []

            if fname:
                query += " AND fname LIKE %s"
                params.append(f"%{fname}%")
            if lname:
                query += " AND lname LIKE %s"
                params.append(f"%{lname}%")
            if street:
                query += " AND street LIKE %s"
                params.append(f"%{street}%")
            if telephone:
                query += " AND telephone LIKE %s"
                params.append(f"%{telephone}%")
            if email:
                query += " AND email LIKE %s"
                params.append(f"%{email}%")

            conn = db.engine.raw_connection()
            cursor = conn.cursor(dictionary=True)
            cursor.execute(query, params)
            owners = cursor.fetchall()
            cursor.close()
            conn.close()

        # ADD NEW OWNER
        elif 'add_owner' in request.form:
            fname = request.form['fname']
            lname = request.form['lname']
            telephone = request.form['telephone']
            dob = request.form['dob']
            street = request.form['street']
            township = request.form['township']
            city = request.form['city']
            state = request.form['state']
            zip_code = request.form['zip']
            email = request.form['email']

            conn = db.engine.raw_connection()
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO owners (fname, lname, telephone, dob, street, township, city, state, zip, email)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            """, (fname, lname, telephone, dob, street, township, city, state, zip_code, email))
            conn.commit()
            cursor.close()
            conn.close()

            flash('Owner added successfully!', 'success')
            return redirect(url_for('existingOwner'))

        # ADD SELECTED OWNER TO SESSION
        elif 'select_owner' in request.form:
            oid = int(request.form.get('oid'))
            owner = Owner.query.get(oid)
            if owner and all(o['oid'] != oid for o in selected_owners):
                selected_owners.append({
                    'oid': owner.oid,
                    'fname': owner.fname,
                    'lname': owner.lname,
                    'telephone': owner.telephone,
                    'dob': owner.dob.strftime('%Y-%m-%d') if owner.dob else '',
                    'street': owner.street,
                    'township': owner.township,
                    'city': owner.city,
                    'state': owner.state,
                    'zip': owner.zip,
                    'email': owner.email
                })
                session['selected_owners'] = selected_owners
                session.modified = True
                flash(f"Owner {owner.fname} {owner.lname} added to selected list.", "success")

        # CONTINUE TO DOG INFO
        elif 'continue_to_doginfo' in request.form:
            if not selected_owners:
                flash("Please select at least one owner before continuing.", "warning")
                return redirect(url_for('existingOwner'))

            # Save selected owners for next step
            session['selected_owners'] = selected_owners
            session.modified = True
            return redirect(url_for('dogInfo'))

    return render_template('existingowner.html', owners=owners, selected_owners=selected_owners, new_owners=new_owners)

@app.route('/select_owner', methods=['POST'])
@login_required
def select_owner():
    oid = request.form.get('oid')

    if not oid:
        flash("No owner selected.", "warning")
        return redirect(url_for('existingOwner'))

    # Get owner from database
    result = db.session.execute(text("SELECT * FROM owners WHERE oid = :oid"), {"oid": oid})
    owner = result.mappings().first()

    if not owner:
        flash("Owner not found.", "danger")
        return redirect(url_for('existingOwner'))

    # Initialize selected owners list in session if needed
    if 'selected_owners' not in session:
        session['selected_owners'] = []

    # Avoid duplicates
    existing = [o['oid'] for o in session['selected_owners']]
    if owner['oid'] not in existing:
        session['selected_owners'].append(dict(owner))
        session.modified = True  # <-- Important so Flask knows the session changed

    flash("Owner added successfully!", "success")
    return redirect(url_for('existingOwner'))

# Helper function to ensure session keys exist
def init_session_keys():
    session.setdefault("selected_licenses", [])
    session.setdefault("added_owners", [])
    session.setdefault("current_dog_ids", [])
    session.setdefault("cart", [])
    session.modified = True
 
def generate_token(email):
    s = URLSafeTimedSerializer(app.secret_key)
    return s.dumps(email, salt="password-reset")

def confirm_token(token, expiration=3600):
    s = URLSafeTimedSerializer(app.secret_key)
    try:
        email = s.loads(token, salt="password-reset", max_age=expiration)
    except SignatureExpired:
        return None
    return email

@app.route("/forgotPassword", methods=["GET", "POST"])
def forgotPassword():
    if request.method == "POST":
        email = request.form["email"]
        user = User.query.filter_by(userEmail=email).first()
        if not user:
            flash("Email not found.", "danger")
            return redirect(url_for("forgotPassword"))

        token = generate_token(email)
        reset_url = url_for("resetPassword", token=token, _external=True)
        msg = Message(
            "Reset Your Password - Dog Licensing System",
            sender=app.config["MAIL_USERNAME"],
            recipients=[email],
        )
        msg.body = f"Click the link to reset your password: {reset_url}"
        mail.send(msg)
        flash("A reset link has been sent to your email.", "info")
        return redirect(url_for("login"))
    return render_template("forgotPassword.html")

@app.route("/resetPassword/<token>", methods=["GET", "POST"])
def resetPassword(token):
    email = confirm_token(token)
    if not email:
        flash("Invalid or expired token.", "danger")
        return redirect(url_for("forgotPassword"))

    if request.method == "POST":
        new_password = request.form["new_password"]
        confirm = request.form["confirm_password"]
        if new_password != confirm:
            flash("Passwords do not match.", "danger")
            return redirect(request.url)
        user = User.query.filter_by(userEmail=email).first()
        user.password_hash = generate_password_hash(new_password)
        db.session.commit()
        flash("Password updated successfully.", "success")
        return redirect(url_for("login"))

    return render_template("resetPassword.html", token=token)

@app.route('/forgotUsername', methods=['GET', 'POST'])
def forgotUsername():
    if request.method == 'POST':
        email = request.form['email'].strip()

        # Query your database for username by userEmail
        user = User.query.filter_by(userEmail=email).first()

        if user:
            # Send the username to the user's email
            msg = Message("Your Username", sender=app.config['MAIL_USERNAME'], recipients=[email])
            msg.body = f"Hello,\n\nYour username is: {user.username}\n\nThank you."
            mail.send(msg)

            flash("Your username has been sent to your email address.", "success")
        else:
            flash("No account found with that email address.", "danger")

        return redirect(url_for('login'))

    return render_template('forgotUsername.html')

@app.route('/sellOptions')
@login_required
def sellOptions():
    username = session.get('username')
    return render_template('sellOptions.html', username=username)

@app.route('/newOptions')
@login_required
def newOptions():
    username = session.get('username')
    return render_template('newOptions.html', username=username)

@app.route('/addNewOwner', methods=['POST'])
@login_required
def addNewOwner():
    # Get form data
    fname = request.form.get('fname')
    lname = request.form.get('lname')
    telephone = request.form.get('telephone')
    dob_str = request.form.get('dob')
    street = request.form.get('street')
    township = request.form.get('township')
    city = request.form.get('city')
    state = request.form.get('state')
    zip_code = request.form.get('zip')
    email = request.form.get('email')

    # Convert DOB string to date
    dob = None
    if dob_str:
        try:
            dob = datetime.strptime(dob_str, '%m/%d/%Y')
        except ValueError:
            dob = None  # or handle error

    # Create new Owner object
    new_owner = Owner(
        fname=fname,
        lname=lname,
        telephone=telephone,
        dob=dob,
        street=street,
        township=township,
        city=city,
        state=state,
        zip=zip_code,
        email=email
    )

    # Save to DB
    db.session.add(new_owner)
    db.session.commit()

    # Add to session['new_owners'] as a dict
    owner_dict = {
        'oid': new_owner.oid,
        'fname': new_owner.fname,
        'lname': new_owner.lname,
        'telephone': new_owner.telephone,
        'dob': new_owner.dob.strftime('%Y-%m-%d') if new_owner.dob else '',
        'street': new_owner.street,
        'township': new_owner.township,
        'city': new_owner.city,
        'state': new_owner.state,
        'zip': new_owner.zip,
        'email': new_owner.email
    }

    if 'new_owners' not in session or not isinstance(session['new_owners'], list):
        session['new_owners'] = []

    session['new_owners'].append(owner_dict)
    session.modified = True

    return redirect(url_for('existingOwner'))

@app.route('/sell', methods=['GET', 'POST'])
@login_required
def sell():
    if request.method == 'POST':
        # Fetch form fields
        fname = request.form['fname']
        lname = request.form['lname']
        telephone = request.form['telephone'].replace("-", "")  # Remove dashes for DB storage
        dob_input = request.form['ownerdob']  # Expecting MM/DD/YYYY format
        street = request.form['street']
        township = request.form['township']
        city = request.form['city']
        state = request.form['state']
        zip_code = request.form['zip']
        email = request.form['email']
        uid = session.get('uid')

        # Determine which button was pressed by checking the name attribute in the form
        action = request.form.get('action')  # Could be 'add' or 'next'

        # Convert date format for SQL
        try:
            # Convert to date object
            dob = datetime.strptime(dob_input, "%m/%d/%Y").date()
        except ValueError:
            flash("Invalid date format for date of birth. Please use MM/DD/YYYY.", "danger")
            return redirect(url_for('sell'))


        # Save owner info to database
        # For now, let's assume owners are saved via addNewOwner route separately

        if action == 'add':
            # Here, you might want to redirect to add new owner or handle adding
            flash("Add new owner functionality coming soon.", "info")
            return redirect(url_for('sell'))
        elif action == 'next':
            # Move to dog info page
            # You might want to save owner info in session or DB here
            flash("Proceeding to dog info page.", "info")
            return redirect(url_for('dogInfo'))
        else:
            flash("Invalid action.", "danger")
            return redirect(url_for('sell'))

    return render_template('sell.html')

@app.route("/renew", methods=["GET"])
@login_required
def renew():
    selected_odids = session.get("selected_licenses", [])
    selected_licenses = []
    licenses = None

    filters = session.get("renew_filters", {})

    conn = db.engine.raw_connection()
    cursor = conn.cursor(dictionary=True)

    if filters:
        query_str = """
            SELECT od.odid, o.fname, o.lname, d.dname, o.street, o.township, o.city, o.state, o.zip
            FROM ownerDog od
            JOIN owners o ON od.oid = o.oid
            JOIN doginfo d ON od.did = d.did
            WHERE 1=1
        """
        params = []

        # Search by first name
        if filters.get("fname"):
            query_str += " AND LOWER(TRIM(o.fname)) LIKE %s"
            params.append(f"%{filters['fname'].strip().lower()}%")
        # Search by last name
        if filters.get("lname"):
            query_str += " AND LOWER(TRIM(o.lname)) LIKE LOWER(%s)"
            params.append(f"%{filters['lname'].strip()}%")
        # Search by address (street, township, city)
        if filters.get("address"):
            addr = f"%{filters['address'].strip()}%"
            query_str += " AND (LOWER(TRIM(o.street)) LIKE LOWER(%s) OR LOWER(TRIM(o.township)) LIKE LOWER(%s) OR LOWER(TRIM(o.city)) LIKE LOWER(%s))"
            params.extend([addr, addr, addr])
        # Search by dog name
        if filters.get("dog_name"):
            query_str += " AND LOWER(TRIM(d.dname)) LIKE LOWER(%s)"
            params.append(f"%{filters['dog_name'].strip()}%")

        cursor.execute(query_str, tuple(params))
        licenses = cursor.fetchall()

        # Exclude already selected licenses
        if selected_odids:
            licenses = [l for l in licenses if l["odid"] not in selected_odids]

    # Fetch details of selected licenses
    if selected_odids:
        placeholders = ", ".join(["%s"] * len(selected_odids))
        selected_query = f"""
            SELECT od.odid, o.fname, o.lname, d.dname, o.street, o.township, o.city, o.state, o.zip
            FROM ownerDog od
            JOIN owners o ON od.oid = o.oid
            JOIN doginfo d ON od.did = d.did
            WHERE od.odid IN ({placeholders})
        """
        cursor.execute(selected_query, tuple(selected_odids))
        selected_licenses = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template("renew.html", licenses=licenses, selected_licenses=selected_licenses)

@app.route("/renew/search", methods=["POST"])
@login_required
def renew_search():
    fname = request.form.get("owner_fname", "").strip()
    lname = request.form.get("owner_lname", "").strip()
    address = request.form.get("address", "").strip()
    dog_name = request.form.get("dog_name", "").strip()

    # Require at least one field
    if not any([fname, lname, address, dog_name]):
        flash("Please fill in at least one field to search.", "warning")
        return redirect(url_for("renew"))

    # Store search filters in session
    session["renew_filters"] = {
        "fname": fname,
        "lname": lname,
        "address": address,
        "dog_name": dog_name,
    }

    return redirect(url_for("renew"))

@app.route("/renew/view_selected", methods=["GET", "POST"])
@login_required
def view_selected_licenses():
    selected_odids = session.get("selected_licenses", [])

    if not selected_odids:
        flash("No licenses selected.", "warning")
        return redirect(url_for("renew"))

    conn = db.engine.raw_connection()
    cursor = conn.cursor(dictionary=True)

    # Fetch selected dog + owner info
    placeholders = ", ".join(["%s"] * len(selected_odids))
    query = f"""
        SELECT d.*, od.odid, o.oid, o.fname, o.lname, o.street, o.township,
               o.city, o.state, o.zip
        FROM ownerDog od
        JOIN owners o ON od.oid = o.oid
        JOIN doginfo d ON od.did = d.did
        WHERE od.odid IN ({placeholders})
    """
    cursor.execute(query, tuple(selected_odids))
    licenses = cursor.fetchall()
    cursor.close()
    conn.close()

    if request.method == "POST":
        action = request.form.get("action")

        if action == "back":
            return redirect(url_for("renew"))

        elif action == "continue":
            conn = db.engine.raw_connection()
            cursor = conn.cursor()

            new_cart = []

            for lic in licenses:
                # Insert renewed dog record (no OID here)
                cursor.execute(
                    """
                    INSERT INTO doginfo 
                    (dname, breed, color, gender, age, entrydate)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        lic['dname'],
                        lic['breed'],
                        lic['color'],
                        lic['gender'],
                        lic['age'] + 1,          # increment age
                        date.today(),
                    )
                )

                new_did = cursor.lastrowid

                # Link dog to same owner
                cursor.execute(
                    "INSERT INTO ownerDog (oid, did) VALUES (%s, %s)",
                    (lic["oid"], new_did)
                )

                new_cart.append({"oid": lic["oid"], "did": new_did})

            conn.commit()
            cursor.close()
            conn.close()

            session["cart"] = new_cart
            session.pop("selected_licenses", None)

            return redirect(url_for("viewCart"))

    return render_template("renewSelected.html", licenses=licenses)

@app.route("/edit/select", methods=["POST"])
@login_required
def edit_select_license():
    odid = int(request.form.get("odid"))
    selected = session.get("edit_selected_licenses", [])
    if odid not in selected:
        selected.append(odid)
        session["edit_selected_licenses"] = selected
    return redirect(url_for("editLicense"))

@app.route("/renew/select", methods=["POST"])
@login_required
def select_license():
    odid = int(request.form.get("odid"))
    selected = session.get("selected_licenses", [])
    if odid not in selected:
        selected.append(odid)
        session["selected_licenses"] = selected
    return redirect(url_for("renew"))

@app.route("/renew/selected", methods=["GET"])
@login_required
def renew_selected():
    selected_odids = session.get("selected_licenses", [])
    if not selected_odids:
        flash("No licenses selected.", "warning")
        return redirect(url_for("renew"))

    conn = db.engine.raw_connection()
    cursor = conn.cursor(dictionary=True)

    placeholders = ", ".join(["%s"] * len(selected_odids))
    query = f"""
        SELECT od.odid, o.fname, o.lname, d.dname, o.street, o.township, o.city, o.state, o.zip
        FROM ownerDog od
        JOIN owners o ON od.oid = o.oid
        JOIN doginfo d ON od.did = d.did
        WHERE od.odid IN ({placeholders})
    """
    cursor.execute(query, tuple(selected_odids))
    licenses = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template("renewSelected.html", licenses=licenses)

@app.route("/renew/selected/action", methods=["POST"])
@login_required
def renew_selected_action():
    action = request.form.get("action")
    if action == "back":
        return redirect(url_for("renew"))
    elif action == "continue":
        selected_odids = session.get("selected_licenses", [])
        if not selected_odids:
            flash("No licenses selected.", "warning")
            return redirect(url_for("renew"))

        # Price = $5 per license
        total_price = len(selected_odids) * 5
        session["cart_total"] = total_price
        return redirect(url_for("viewCart"))

@app.route("/renew/remove", methods=["POST"])
@login_required
def remove_license():
    odid = int(request.form.get("odid"))
    selected = session.get("selected_licenses", [])
    if odid in selected:
        selected.remove(odid)
        session["selected_licenses"] = selected
    return redirect(url_for("renew"))

@app.route("/renewLicense", methods=["GET"])
@login_required
def renewLicense():
    # Pull selected licenses from session
    selected_odids = session.get("renew_selected_licenses", [])
    if not selected_odids:
        flash("No licenses selected for renewal.", "warning")
        return redirect(url_for("renew"))

    conn = db.engine.raw_connection()
    cursor = conn.cursor(dictionary=True)

    placeholders = ", ".join(["%s"] * len(selected_odids))
    query = f"""
        SELECT od.odid, o.fname, o.lname, d.dname, o.street, o.township, o.city, o.state, o.zip
        FROM ownerDog od
        JOIN owners o ON od.oid = o.oid
        JOIN doginfo d ON od.did = d.did
        WHERE od.odid IN ({placeholders})
    """
    cursor.execute(query, tuple(selected_odids))
    licenses = cursor.fetchall()
    cursor.close()
    conn.close()

    return render_template("renewLicense.html", licenses=licenses)

@app.route("/renewLicense/checkout", methods=["POST"])
@login_required
def renew_licenses_checkout():
    selected_odids = session.get("renew_selected_licenses", [])
    if not selected_odids:
        flash("No licenses selected for renewal.", "warning")
        return redirect(url_for("renew"))

    conn = db.engine.raw_connection()
    cursor = conn.cursor(dictionary=True)
    new_cart = []

    for odid in selected_odids:
        # Fetch original license info
        cursor.execute("""
            SELECT od.odid, od.oid, od.did, o.fname, o.lname, d.dname, o.street, o.township, o.city, o.state, o.zip
            FROM ownerDog od
            JOIN owners o ON od.oid = o.oid
            JOIN doginfo d ON od.did = d.did
            WHERE od.odid = %s
        """, (odid,))
        original = cursor.fetchone()
        if original:
            # Insert a new license with current date
            cursor.execute("""
                INSERT INTO ownerDog (oid, did)
                VALUES (%s, %s)
            """, (original['oid'], original['did']))
            new_odid = cursor.lastrowid

            # Add to session cart for checkout
            new_cart.append({
                'odid': new_odid,
                'oid': original['oid'],
                'did': original['did'],
                'fname': original['fname'],
                'lname': original['lname'],
                'dname': original['dname'],
                'street': original['street'],
                'township': original['township'],
                'city': original['city'],
                'state': original['state'],
                'zip': original['zip']
            })

    conn.commit()
    cursor.close()
    conn.close()

    # Store renewed licenses in cart for checkout
    session['cart'] = new_cart

    # Clear renew session
    session.pop("renew_selected_licenses", None)
    session.pop("renew_filters", None)

    return redirect(url_for("viewCart"))

@app.route("/editLicense", methods=["GET"])
@login_required
def editLicense():
    selected_odids = session.get("edit_selected_licenses", [])
    if not selected_odids:
        flash("No licenses selected to edit.", "warning")
        return redirect(url_for("searchEdit"))  # Or redirect somewhere else?

    conn = db.engine.raw_connection()
    cursor = conn.cursor(dictionary=True)

    placeholders = ", ".join(["%s"] * len(selected_odids))
    query = f"""
        SELECT od.odid, o.fname, o.lname, d.dname, o.street, o.city, o.township, o.state, o.zip
        FROM ownerDog od
        JOIN owners o ON od.oid = o.oid
        JOIN doginfo d ON od.did = d.did
        WHERE od.odid IN ({placeholders})
    """
    cursor.execute(query, tuple(selected_odids))
    licenses = cursor.fetchall()

    cursor.close()
    conn.close()

    return render_template("editLicense.html", licenses=licenses)

@app.route("/editLicense/update", methods=["POST"])
@login_required
def update_renewed_licenses():
    selected_odids = session.get("edit_selected_licenses", [])

    if not selected_odids:
        flash("No licenses selected to update.", "warning")
        return redirect(url_for("dashboard"))

    conn = db.engine.raw_connection()
    cursor = conn.cursor()

    for odid in selected_odids:
        dname = request.form.get(f"dname_{odid}")
        street = request.form.get(f"street_{odid}")
        township = request.form.get(f"township_{odid}")
        city = request.form.get(f"city_{odid}")
        state = request.form.get(f"state_{odid}")
        zip_code = request.form.get(f"zip_{odid}")

        cursor.execute(
            "UPDATE doginfo d JOIN ownerDog od ON d.did = od.did "
            "SET d.dname = %s WHERE od.odid = %s",
            (dname, odid)
        )

        cursor.execute(
            "UPDATE owners o JOIN ownerDog od ON o.oid = od.oid "
            "SET o.street = %s, o.township = %s, o.city = %s, o.state = %s, o.zip = %s "
            "WHERE od.odid = %s",
            (street, township, city, state, zip_code, odid)
        )

    conn.commit()
    cursor.close()
    conn.close()

    # Clear JUST the edit session
    session.pop("edit_selected_licenses", None)

    flash("Selected licenses updated successfully!", "success")
    return redirect(url_for("dashboard"))

@app.route('/remove_owner', methods=['POST'])
@login_required
def remove_owner():
    oid_to_remove = request.form.get('oid')
    
    if not oid_to_remove:
        flash("No owner selected to remove.")
        return redirect(url_for('existingOwner'))

    # Get current new owners from session
    new_owners = session.get('new_owners', [])

    # Filter out the owner to remove
    new_owners = [owner for owner in new_owners if str(owner.get('oid')) != str(oid_to_remove)]

    # Update session
    session['new_owners'] = new_owners
    flash("Owner removed successfully!")

    return redirect(url_for('existingOwner'))

@app.route('/edit/search', methods=['GET', 'POST'])
@login_required
def searchEdit():
    username = session.get('username')
    licenses = None

    if request.method == 'POST':
        fname = request.form.get("owner_fname", "").strip()
        lname = request.form.get("owner_lname", "").strip()
        address = request.form.get("address", "").strip()
        dog_name = request.form.get("dog_name", "").strip()

        if not any([fname, lname, address, dog_name]):
            flash("Please fill in at least one field to search.", "warning")
        else:
            # Connect to DB and run query
            conn = db.engine.raw_connection()
            cursor = conn.cursor(dictionary=True)

            query = """
                SELECT od.odid, o.fname, o.lname, d.dname, o.street, o.city, o.state, o.zip
                FROM ownerDog od
                JOIN owners o ON od.oid = o.oid
                JOIN doginfo d ON od.did = d.did
                WHERE 1=1
            """
            params = []

            if fname:
                query += " AND o.fname LIKE %s"
                params.append(f"%{fname}%")
            if lname:
                query += " AND o.lname LIKE %s"
                params.append(f"%{lname}%")
            if address:
                query += " AND (o.street LIKE %s OR o.city LIKE %s OR o.township LIKE %s)"
                params.extend([f"%{address}%", f"%{address}%", f"%{address}%"])
            if dog_name:
                query += " AND d.dname LIKE %s"
                params.append(f"%{dog_name}%")

            cursor.execute(query, tuple(params))
            licenses = cursor.fetchall()
            cursor.close()
            conn.close()

    return render_template("searchEdit.html", username=username, licenses=licenses)

@app.route('/renew/search', methods=['GET', 'POST'])
@login_required
def searchRenew():
    username = session.get('username')
    licenses = None

    if request.method == 'POST':
        fname = request.form.get("owner_fname", "").strip()
        lname = request.form.get("owner_lname", "").strip()
        address = request.form.get("address", "").strip()
        dog_name = request.form.get("dog_name", "").strip()

        if not any([fname, lname, address, dog_name]):
            flash("Please fill in at least one field to search.", "warning")
        else:
            # Connect to DB and run query
            conn = db.engine.raw_connection()
            cursor = conn.cursor(dictionary=True)

            query = """
                SELECT od.odid, o.fname, o.lname, d.dname, o.street, o.city, o.state, o.zip
                FROM ownerDog od
                JOIN owners o ON od.oid = o.oid
                JOIN doginfo d ON od.did = d.did
                WHERE 1=1
            """
            params = []

            if fname:
                query += " AND o.fname LIKE %s"
                params.append(f"%{fname}%")
            if lname:
                query += " AND o.lname LIKE %s"
                params.append(f"%{lname}%")
            if address:
                query += " AND (o.street LIKE %s OR o.city LIKE %s OR o.township LIKE %s)"
                params.extend([f"%{address}%", f"%{address}%", f"%{address}%"])
            if dog_name:
                query += " AND d.dname LIKE %s"
                params.append(f"%{dog_name}%")

            cursor.execute(query, tuple(params))
            licenses = cursor.fetchall()
            cursor.close()
            conn.close()

    return render_template("searchRenew.html", username=username, licenses=licenses)

@app.route("/renewLicense/view", methods=["GET"])
@login_required
def view_renewed_licenses():
    selected_odids = session.get("selected_licenses", [])
    if not selected_odids:
        flash("No licenses selected to renew.", "warning")
        return redirect(url_for("renew"))

    conn = db.engine.raw_connection()
    cursor = conn.cursor(dictionary=True)

    placeholders = ", ".join(["%s"] * len(selected_odids))
    query = f"""
        SELECT od.odid, o.fname, o.lname, d.dname, o.street, o.township, o.city, o.state, o.zip
        FROM ownerDog od
        JOIN owners o ON od.oid = o.oid
        JOIN doginfo d ON od.did = d.did
        WHERE od.odid IN ({placeholders})
    """
    cursor.execute(query, tuple(selected_odids))
    licenses = cursor.fetchall()
    cursor.close()
    conn.close()

    return render_template("renewLicense.html", licenses=licenses)

@app.route('/doginfo', methods=['GET', 'POST'])
@login_required
def dogInfo():
    selected_owners = session.get('selected_owners', [])

    if request.method == 'POST':
        action = request.form.get('action')

        dname = request.form.get('dname')
        age = request.form.get('age')
        breed = request.form.get('breed')
        color = request.form.get('color')
        gender = request.form.get('gender')
        entrydate = request.form.get('date_of_sale')

        if not entrydate:
            flash("Date of Sale is required.", "danger")
            return redirect(url_for('dogInfo'))

        try:
            entrydate = datetime.strptime(entrydate, "%Y-%m-%d").date()
        except ValueError:
            flash("Invalid date format. Use YYYY-MM-DD.", "danger")
            return redirect(url_for('dogInfo'))

        # Insert dog in DB
        new_dog = DogInfo(
            entrydate=entrydate,
            dname=dname,
            age=int(age),
            breed=breed,
            color=color,
            gender=gender,
            createdBy=session.get('uid', 1)
        )
        db.session.add(new_dog)
        db.session.flush()  # get new_dog.did

        # Link owners in DB
        for owner in selected_owners:
            oid = int(owner['oid'])
            if not db.session.query(OwnerDog).filter_by(oid=oid, did=new_dog.did).first():
                db.session.add(OwnerDog(oid=oid, did=new_dog.did))

        db.session.commit()

        # --- CART LOGIC ---
        cart = session.get('cart', [])

        # Ensure single dog entry per did
        dog_in_cart = next((d for d in cart if d['did'] == new_dog.did), None)
        if dog_in_cart:
            # Merge owners safely without duplicates
            existing_oids = {o['oid'] for o in dog_in_cart['owners']}
            for owner in selected_owners:
                oid = int(owner['oid'])
                if oid not in existing_oids:
                    owner_obj = Owner.query.get(oid)
                    dog_in_cart['owners'].append({
                        'oid': owner_obj.oid,
                        'owner_name': f"{owner_obj.fname} {owner_obj.lname}"
                    })
        else:
            cart.append({
                'did': new_dog.did,
                'dog_name': new_dog.dname,
                'breed': new_dog.breed,
                'color': new_dog.color,
                'gender': new_dog.gender,
                'entrydate': str(new_dog.entrydate),
                'owners': [
                    {
                        'oid': int(owner['oid']),
                        'owner_name': f"{Owner.query.get(int(owner['oid'])).fname} {Owner.query.get(int(owner['oid'])).lname}"
                    } for owner in selected_owners
                ],
                'price': 5
            })

        session['cart'] = cart
        session.modified = True
        flash(f"Dog {dname} added successfully!", "success")
        return redirect(url_for('viewCart') if action != 'add' else url_for('dogInfo'))

    owners = Owner.query.all()
    return render_template('doginfo.html', owners=owners, selected_owners=selected_owners)

@app.route('/viewCart')
@login_required
def viewCart():
    cart = session.get('cart', [])
    cart_items = []
    price_per_license = 5
    total_price = 0

    for dog in cart:
        cart_items.append({
            'did': dog.get('did'),
            'dog_name': dog.get('dog_name', 'Unnamed Dog'),
            'breed': dog.get('breed', ''),
            'color': dog.get('color', ''),
            'gender': dog.get('gender', ''),
            'entrydate': dog.get('entrydate', ''),
            'owners': dog.get('owners', []),
            'price': price_per_license
        })
        total_price += price_per_license  # one license per dog

    session['cart_total'] = total_price
    return render_template('viewCart.html', cart=cart_items, total_price=total_price)

@app.route('/certificate', methods=['GET', 'POST'])
@login_required
def certificate():
    cart = session.get('cart', [])
    if not cart:
        flash("No dogs found in your cart. Please add a dog first.", "warning")
        return redirect(url_for('dogInfo'))

    # Collect all dog IDs and owner IDs from cart safely
    dog_ids = [item.get('did') for item in cart if 'did' in item]
    owner_ids = [o.get('oid') for item in cart for o in item.get('owners', []) if 'oid' in o]

    # Fetch dog info
    if dog_ids:
        dogs_query = text("""
            SELECT * FROM doginfo
            WHERE did IN :dids
        """).bindparams(bindparam("dids", expanding=True))
        dogs = db.session.execute(dogs_query, {"dids": dog_ids}).fetchall()
    else:
        dogs = []

    # Fetch owners info
    if owner_ids:
        owners_query = text("""
            SELECT * FROM owners
            WHERE oid IN :oids
        """).bindparams(bindparam("oids", expanding=True))
        owners = db.session.execute(owners_query, {"oids": owner_ids}).fetchall()
    else:
        owners = []

    # Fetch owner-dog links
    if dog_ids and owner_ids:
        owner_dog_query = text("""
            SELECT * FROM ownerDog
            WHERE oid IN :oids AND did IN :dids
        """).bindparams(
            bindparam("oids", expanding=True),
            bindparam("dids", expanding=True)
        )
        owner_dogs = db.session.execute(owner_dog_query, {"oids": owner_ids, "dids": dog_ids}).fetchall()
    else:
        owner_dogs = []

    # Pass data to template
    return render_template('certificate.html', owners=owners, dogs=dogs, owner_dogs=owner_dogs)

@app.route('/reports', methods=['GET', 'POST'])
@login_required
def reports():
    report_data = None

    if request.method == 'POST':
        report_type = request.form.get('report_type')

        query = """
            SELECT o.fname, o.lname, d.dname, od.odid, o.city, o.state, d.entrydate
            FROM ownerDog od
            JOIN owners o ON od.oid = o.oid
            JOIN doginfo d ON od.did = d.did
            WHERE 1=1
        """
        params = []

        if report_type == 'daily':
            date_str = request.form.get('daily_date')
            if date_str:
                date_obj = datetime.strptime(date_str, "%Y-%m-%d").date()
                query += " AND d.entrydate = %s"
                params.append(date_obj)

        elif report_type == 'monthly':
            month = int(request.form.get('month'))
            year = int(request.form.get('month_year'))
            query += " AND MONTH(d.entrydate) = %s AND YEAR(d.entrydate) = %s"
            params.extend([month, year])

        elif report_type == 'annual':
            year = int(request.form.get('year'))
            query += " AND YEAR(d.entrydate) = %s"
            params.append(year)

        conn = db.engine.raw_connection()
        cursor = conn.cursor(dictionary=True)
        cursor.execute(query, tuple(params))
        report_data = cursor.fetchall()
        cursor.close()
        conn.close()

    return render_template('reports.html', report_data=report_data)

@app.route('/reports/pdf', methods=['POST'])
@login_required
def reports_pdf():
    report_type = request.form.get('report_type')

    if not report_type:
        flash("Invalid report type selected.", "danger")
        return redirect(url_for('reports'))

    conn = db.engine.raw_connection()
    cursor = conn.cursor(dictionary=True)

    query = """
        SELECT o.fname, o.lname, d.dname, od.odid, o.city, o.state, d.entrydate
        FROM ownerDog od
        JOIN owners o ON od.oid = o.oid
        JOIN doginfo d ON od.did = d.did
        WHERE 1=1
    """
    params = []

    # Filter based on report type
    if report_type == 'daily':
        daily_date = request.form.get('daily_date')
        if daily_date:
            query += " AND d.entrydate = %s"
            params.append(daily_date)
    elif report_type == 'monthly':
        month = int(request.form.get('month'))
        year = int(request.form.get('month_year'))
        query += " AND MONTH(d.entrydate) = %s AND YEAR(d.entrydate) = %s"
        params.extend([month, year])
    elif report_type == 'annual':
        year = int(request.form.get('year'))
        query += " AND YEAR(d.entrydate) = %s"
        params.append(year)
    else:
        flash("Invalid report type selected.", "danger")
        return redirect(url_for('reports'))

    cursor.execute(query, tuple(params))
    report_data = cursor.fetchall()
    cursor.close()
    conn.close()

    # Render the same HTML table into PDF
    rendered = render_template('reportsPDF.html', report_data=report_data)
    
    pdf = pdfkit.from_string(rendered, False, configuration=pdf_config)

    response = make_response(pdf)
    response.headers['Content-Type'] = 'application/pdf'
    response.headers['Content-Disposition'] = 'attachment; filename=report.pdf'

    return response

@app.route('/addToCart/<int:dog_id>', methods=['POST'])
@login_required
def addToCart(dog_id):
    cart = session.get('cart', [])

    # Fetch dog info
    dog = db.session.execute(
        text("SELECT * FROM doginfo WHERE did = :did"),
        {'did': dog_id}
    ).fetchone()

    if not dog:
        flash("Dog not found.", "danger")
        return redirect(url_for('dashboard'))

    # Fetch owners
    owners = db.session.execute(
        text("""
            SELECT o.oid, o.fname, o.lname, o.email
            FROM owners o
            JOIN ownerDog od ON o.oid = od.oid
            WHERE od.did = :did
        """), {'did': dog_id}
    ).fetchall()

    owner_list = [
        {'oid': o.oid, 'owner_name': f"{o.fname} {o.lname}", 'email': o.email}
        for o in owners
    ]

    # Check if dog already in cart
    existing = next((d for d in cart if d.get('did') == dog.did), None)
    if existing:
        # Merge owners safely
        existing_owner_ids = {o['oid'] for o in existing.get('owners', [])}
        for o in owner_list:
            if o['oid'] not in existing_owner_ids:
                existing.setdefault('owners', []).append(o)
        flash(f"{dog.dname} updated with new owners in your cart.", "success")
    else:
        # Add dog with full info
        cart.append({
            'did': dog.did,
            'dog_name': dog.dname,
            'breed': dog.breed,
            'color': dog.color,
            'gender': dog.gender,
            'entrydate': str(dog.entrydate),
            'owners': owner_list
        })
        flash(f"{dog.dname} added to your cart.", "success")

    session['cart'] = cart
    session.modified = True
    return redirect(url_for('viewCart'))

@app.route('/remove_from_cart', methods=['POST'])
@login_required
def remove_from_cart():
    did = request.form.get('did', type=int)
    oid = request.form.get('oid', type=int)  # Optional: owner to remove

    cart = session.get('cart', [])

    for dog in cart:
        if dog['did'] == did:
            if oid:
                # Remove only this owner
                dog['owners'] = [o for o in dog['owners'] if o['oid'] != oid]
            if not dog['owners']:
                # Remove dog entirely if no owners remain
                cart = [d for d in cart if d['did'] != did]
            break

    session['cart'] = cart
    session.modified = True
    flash("Cart updated successfully.", "success")
    return redirect(url_for('viewCart'))

@app.route('/checkout', methods=['GET'])
@login_required
def checkout():
    cart = session.get('cart', [])
    total = len(cart) * 5  # $5 per license (one per dog)
    return render_template('checkout.html', cart=cart, total=total)

@app.route('/confirmCheckout', methods=['POST'])
@login_required
def confirmCheckout():
    cart = session.get('cart', [])
    if not cart:
        flash("Your cart is empty.", "danger")
        return redirect(url_for('viewCart'))

    # Process licenses per dog and owner
    for dog in cart:
        for owner in dog['owners']:
            # Insert license into DB or handle business logic here
            pass  # your logic

    # Clear the cart after purchase
    session['cart'] = []
    flash("Purchase confirmed! Thank you!", "success")
    return redirect(url_for('viewCart'))

@app.route('/cardPayment', methods=['GET'])
@login_required
def cardPayment():
    cart = session.get('cart', [])
    return render_template('cardPayment.html', cart=cart)

@app.route('/processCardPayment', methods=['POST'])
@login_required
def processCardPayment():
    # Grab form info (for real app, validate/process payment here)
    card_name = request.form.get('cardName')
    card_number = request.form.get('cardNumber')
    exp_date = request.form.get('expDate')
    cvv = request.form.get('cvv')
    billing_zip = request.form.get('billingZip')

    # Simulate successful payment
    flash(f'Payment successful! Thank you, {card_name}.', 'success')

    # Keep cart in session — do not clear yet
    return redirect(url_for('certificate'))

    # Redirect to certificate page with owner IDs as query string
    # owner_ids_str = ",".join(map(str, owner_ids))
    # return redirect(url_for('certificate', oids=owner_ids_str))

@app.route('/sendCertificates', methods=['POST'])
@login_required
def sendCertificates():
    cart = session.get('cart', [])
    if not cart:
        flash("No certificates to send.", "warning")
        return redirect(url_for('certificate'))

    for item in cart:
        for owner in item['owners']:
            # Get owner's email
            owner_email = db.session.execute(
                text("SELECT email FROM owners WHERE oid = :oid"),
                {'oid': owner['oid']}
            ).fetchone()

            if owner_email and owner_email.email:
                msg = Message(
                    subject=f"Certificate for {item['dog_name']}",
                    sender=app.config['MAIL_USERNAME'],
                    recipients=[owner_email.email]
                )
                msg.html = f"""
                    <h2>Dog License Certificate</h2>
                    <p>Owner: {owner['owner_name']}</p>
                    <p>Dog Name: {item['dog_name']}</p>
                    <p>Breed: {item['breed']}</p>
                    <p>Color: {item['color']}</p>
                    <p>Gender: {item['gender']}</p>
                    <p>Date of Sale: {item['entrydate']}</p>
                """
                try:
                    mail.send(msg)
                except Exception as e:
                    print(f"Error sending email to {owner_email.email}: {e}")
                    flash(f"Failed to send email to {owner_email.email}", "danger")
                    continue

    flash("Certificates sent successfully!", "success")
    return redirect(url_for('certificate'))

@app.route('/clear_session_and_return', methods=['GET'])
@login_required
def clear_session_and_return():
    # Clear session keys related to the workflow
    keys_to_clear = ['cart', 'selected_owners', 'new_owners', 'renew_filters', 'selected_licenses']
    for key in keys_to_clear:
        session.pop(key, None)
    
    flash("Session cleared successfully.", "info")
    return redirect(url_for('dashboard'))

if __name__ == '__main__':
    app.run(debug=True)
