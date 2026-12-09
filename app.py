
import os, secrets, datetime
from functools import wraps
from flask import Flask, render_template, render_template_string, request, redirect, url_for, session, flash, abort
from flask_sqlalchemy import SQLAlchemy
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError

BASE = os.path.abspath(os.path.dirname(__file__))
app = Flask(__name__)

database_url = os.environ.get('DATABASE_URL')
secret_key = os.environ.get('SECRET_KEY')

if database_url:
    if not secret_key:
        raise RuntimeError("SECRET_KEY must be configured in production.")

    if database_url.startswith('postgres://'):
        database_url = database_url.replace(
            'postgres://', 'postgresql://', 1
        )

    app.config['SQLALCHEMY_DATABASE_URI'] = database_url
else:
    app.config['SQLALCHEMY_DATABASE_URI'] = (
        'sqlite:///' + os.path.join(BASE, 'building.db')
    )

app.config['SECRET_KEY'] = (
    secret_key or 'local-development-' + secrets.token_hex(16)
)
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
ph = PasswordHasher()
_schema_checked = False


@app.before_request
def ensure_password_schema():
    global _schema_checked

    if _schema_checked:
        return

    with app.app_context():
        db.create_all()
        from sqlalchemy import inspect

        if (
            'user' in inspect(db.engine).get_table_names()
            and 'must_change_password'
            not in [
                c['name']
                for c in inspect(db.engine).get_columns('user')
            ]
        ):
            db.session.execute(
                db.text(
                    'ALTER TABLE user ADD COLUMN '
                    'must_change_password BOOLEAN NOT NULL DEFAULT 1'
                )
            )
            db.session.commit()

    _schema_checked = True


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False)
    display_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(160))
    flat_ids = db.Column(db.String(200), default='')
    must_change_password = db.Column(
        db.Boolean, nullable=False, default=True
    )


class Flat(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(10), unique=True)
    owner_id = db.Column(db.Integer, db.ForeignKey('user.id'))
    occupancy = db.Column(db.String(20), default='Tenant')
    monthly_charge = db.Column(db.Integer, default=2500)


class Tenant(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120))
    phone = db.Column(db.String(40))
    flat_id = db.Column(db.Integer, db.ForeignKey('flat.id'))
    rent = db.Column(db.Integer, default=0)
    notes = db.Column(db.Text, default='')


class Charge(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    flat_id = db.Column(db.Integer, db.ForeignKey('flat.id'))
    month = db.Column(db.String(7))
    status = db.Column(db.String(12), default='Unpaid')
    paid_at = db.Column(db.DateTime)
    updated_by = db.Column(db.Integer, db.ForeignKey('user.id'))


class Notice(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(180))
    body = db.Column(db.Text)
    created_by = db.Column(db.Integer, db.ForeignKey('user.id'))
    created_at = db.Column(
        db.DateTime, default=datetime.datetime.utcnow
    )


class Entry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    kind = db.Column(db.String(12))
    category = db.Column(db.String(80))
    amount = db.Column(db.Integer)
    description = db.Column(db.Text)
    entry_date = db.Column(db.Date)
    created_by = db.Column(db.Integer, db.ForeignKey('user.id'))


class Complaint(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(180))
    body = db.Column(db.Text)
    status = db.Column(db.String(30), default='Pending')
    created_by = db.Column(db.Integer, db.ForeignKey('user.id'))
    created_at = db.Column(
        db.DateTime, default=datetime.datetime.utcnow
    )


class Audit(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor = db.Column(db.String(80))
    action = db.Column(db.String(250))
    at = db.Column(db.DateTime, default=datetime.datetime.utcnow)


def log(action):
    db.session.add(
        Audit(
            actor=session.get('username', 'system'),
            action=action
        )
    )
    db.session.commit()


def current():
    return User.query.filter_by(id=session.get('uid')).first()


def login_required(f):
    @wraps(f)
    def w(*a, **k):
        u = current()

        if not u:
            return redirect(url_for('login'))

        if (
            u.must_change_password
            and request.endpoint not in (
                'change_password', 'logout', 'static'
            )
        ):
            return redirect(url_for('change_password'))

        return f(*a, **k)

    return w


def roles(*rs):
    def dec(f):
        @wraps(f)
        def w(*a, **k):
            u = current()

            if not u:
                return redirect(url_for('login'))

            if (
                u.must_change_password
                and request.endpoint not in (
                    'change_password', 'logout', 'static'
                )
            ):
                return redirect(url_for('change_password'))

            if u.role not in rs:
                abort(403)

            return f(*a, **k)

        return w

    return dec


def is_admin():
    return current() and current().role == 'admin'


def owned_flat_ids(u):
    if u.role == 'admin':
        return [x.id for x in Flat.query.all()]

    return [
        int(x)
        for x in u.flat_ids.split(',')
        if x.isdigit()
    ]


def money(n):
    return f'৳{int(n or 0):,}'


app.jinja_env.filters['money'] = money


@app.context_processor
def inject_layout_context():
    u = current()

    return {
        'current_user_role': u.role if u else None,
        'current_flat_ids': owned_flat_ids(u) if u else [],
        'current_display_name': u.display_name if u else None
    }


@app.route('/')
@login_required
def dashboard():
    u = current()
    today = datetime.date.today()
    month = today.strftime('%Y-%m')
    year = today.year

    allowed = owned_flat_ids(u)

    if u.role == 'tenant':
        flats = (
            Flat.query.filter(Flat.id.in_(allowed))
            .order_by(Flat.code).all()
            if allowed else []
        )

        charges = (
            Charge.query.filter(
                Charge.flat_id.in_(allowed),
                Charge.month == month
            ).all()
            if allowed else []
        )

        paid = sum(
            Flat.query.get(c.flat_id).monthly_charge
            for c in charges
            if c.status == 'Paid'
            and Flat.query.get(c.flat_id)
        )

        due = sum(f.monthly_charge for f in flats) - paid

        return render_template(
            'dashboard.html',
            u=u,
            flats=flats,
            charges=charges,
            month=month,
            paid=paid,
            due=due,
            mi=0,
            me=0,
            yi=0,
            ye=0,
            balance=0,
            notices=Notice.query.order_by(
                Notice.created_at.desc()
            ).limit(5).all(),
            complaints=[]
        )

    flats = Flat.query.order_by(Flat.code).all()
    charges = Charge.query.filter_by(month=month).all()

    income = sum(
        x.amount
        for x in Entry.query.filter(
            Entry.kind == 'Income',
            db.extract('year', Entry.entry_date) == year
        ).all()
    )

    expenses = sum(
        x.amount
        for x in Entry.query.filter(
            Entry.kind == 'Expense',
            db.extract('year', Entry.entry_date) == year
        ).all()
    )

    monthly_income = sum(
        x.amount
        for x in Entry.query.filter_by(kind='Income').filter(
            db.extract('year', Entry.entry_date) == year,
            db.extract('month', Entry.entry_date) == today.month
        ).all()
    )

    monthly_exp = sum(
        x.amount
        for x in Entry.query.filter_by(kind='Expense').filter(
            db.extract('year', Entry.entry_date) == year,
            db.extract('month', Entry.entry_date) == today.month
        ).all()
    )

    paid = sum(
        Flat.query.get(c.flat_id).monthly_charge
        for c in charges
        if c.status == 'Paid'
        and Flat.query.get(c.flat_id)
    )

    due = sum(f.monthly_charge for f in flats) - paid

    opening = int(os.environ.get('OPENING_BALANCE', '0'))

    all_income = sum(
        x.amount for x in Entry.query.filter_by(kind='Income').all()
    )

    all_exp = sum(
        x.amount for x in Entry.query.filter_by(kind='Expense').all()
    )

    return render_template(
        'dashboard.html',
        u=u,
        flats=flats,
        charges=charges,
        month=month,
        paid=paid,
        due=due,
        mi=monthly_income,
        me=monthly_exp,
        yi=income,
        ye=expenses,
        balance=opening + all_income - all_exp,
        notices=Notice.query.order_by(
            Notice.created_at.desc()
        ).limit(5).all(),
        complaints=Complaint.query.order_by(
            Complaint.created_at.desc()
        ).limit(5).all()
    )


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        u = User.query.filter_by(
            username=request.form['username'].strip()
        ).first()

        try:
            ok = u and ph.verify(
                u.password_hash,
                request.form['password']
            )
        except (VerifyMismatchError, InvalidHashError):
            ok = False

        if ok:
            session.clear()
            session['uid'] = u.id
            session['username'] = u.username
            session['display_name'] = u.display_name

            log('Successful login')

            if u.must_change_password:
                return redirect(url_for('change_password'))

            return redirect(url_for('dashboard'))

        flash('Invalid username or password.', 'error')

    return render_template('login.html')


@app.route('/logout', methods=['POST', 'GET'])
def logout():
    if session.get('uid'):
        log('Logged out')

    session.clear()
    flash('You have been signed out.', 'success')

    return redirect(url_for('login'))


@app.route('/account/password', methods=['GET', 'POST'])
@login_required
def change_password():
    u = current()

    if request.method == 'POST':
        old = request.form.get('old_password', '')
        new = request.form.get('new_password', '')
        confirm = request.form.get('confirm_password', '')

        if not u.must_change_password:
            try:
                valid = ph.verify(u.password_hash, old)
            except (VerifyMismatchError, InvalidHashError):
                valid = False

            if not valid:
                flash('Current password is incorrect.', 'error')
                return render_template(
                    'change_password.html',
                    first=u.must_change_password
                )

        if len(new) < 12:
            flash(
                'New password must contain at least 12 characters.',
                'error'
            )
            return render_template(
                'change_password.html',
                first=u.must_change_password
            )

        if new != confirm:
            flash(
                'New password and confirmation do not match.',
                'error'
            )
            return render_template(
                'change_password.html',
                first=u.must_change_password
            )

        if not u.must_change_password and ph.verify(
            u.password_hash, new
        ):
            flash(
                'Choose a password different from your current password.',
                'error'
            )
            return render_template(
                'change_password.html',
                first=False
            )

        u.password_hash = ph.hash(new)
        u.must_change_password = False
        db.session.commit()

        log('Changed own password')

        flash('Your password has been set successfully.', 'success')

        return redirect(url_for('dashboard'))

    return render_template(
        'change_password.html',
        first=u.must_change_password
    )


@app.route('/notices', methods=['GET', 'POST'])
@login_required
def notices():
    if request.method == 'POST':
        db.session.add(
            Notice(
                title=request.form['title'],
                body=request.form['body'],
                created_by=current().id
            )
        )

        db.session.commit()
        log('Posted notice')

        return redirect(url_for('notices'))

    return render_template(
        'notices.html',
        items=Notice.query.order_by(
            Notice.created_at.desc()
        ).all()
    )


@app.route('/notices/<int:id>/delete', methods=['POST'])
@login_required
def delete_notice(id):
    n = Notice.query.get_or_404(id)

    if not is_admin() and n.created_by != current().id:
        abort(403)

    db.session.delete(n)
    db.session.commit()

    log('Deleted notice ' + str(id))

    return redirect(url_for('notices'))


@app.route('/service-charge', methods=['GET', 'POST'])
@login_required
def service_charge():
    month = request.values.get(
        'month',
        datetime.date.today().strftime('%Y-%m')
    )

    if request.method == 'POST':
        flat = Flat.query.get_or_404(
            int(request.form['flat_id'])
        )

        u = current()

        if (
            u.role == 'tenant'
            or (
                not is_admin()
                and flat.id not in owned_flat_ids(u)
            )
        ):
            abort(403)

        c = Charge.query.filter_by(
            flat_id=flat.id,
            month=month
        ).first()

        if not c:
            c = Charge(flat_id=flat.id, month=month)
            db.session.add(c)

        c.status = request.form['status']
        c.paid_at = (
            datetime.datetime.utcnow()
            if c.status == 'Paid' else None
        )
        c.updated_by = u.id

        db.session.commit()

        log(
            f'{flat.code} service charge set '
            f'{c.status} for {month}'
        )

        return redirect(
            url_for('service_charge', month=month)
        )

    rows = []
    visible_flats = Flat.query.order_by(Flat.code).all()

    if current().role == 'tenant':
        visible_flats = [
            f for f in visible_flats
            if f.id in owned_flat_ids(current())
        ]

    for f in visible_flats:
        c = Charge.query.filter_by(
            flat_id=f.id,
            month=month
        ).first()

        rows.append((
            f,
            c.status if c else 'Unpaid',
            c.paid_at if c else None
        ))

    return render_template(
        'service.html',
        rows=rows,
        month=month
    )


@app.route('/finances')
@roles('admin', 'landlord', 'owner')
def finances():
    year = int(
        request.args.get(
            'year',
            datetime.date.today().year
        )
    )

    items = Entry.query.filter(
        db.extract('year', Entry.entry_date) == year
    ).order_by(Entry.entry_date.desc()).all()

    inc = sum(x.amount for x in items if x.kind == 'Income')
    exp = sum(x.amount for x in items if x.kind == 'Expense')

    monthly = []

    for m in range(1, 13):
        mi = sum(
            x.amount for x in items
            if x.kind == 'Income' and x.entry_date.month == m
        )

        me = sum(
            x.amount for x in items
            if x.kind == 'Expense' and x.entry_date.month == m
        )

        monthly.append((
            datetime.date(year, m, 1).strftime('%b'),
            mi,
            me
        ))

    return render_template(
        'finances.html',
        items=items,
        year=year,
        inc=inc,
        exp=exp,
        monthly=monthly,
        balance=int(os.environ.get('OPENING_BALANCE', '0')) + inc - exp
    )


@app.route('/finances/add', methods=['POST'])
@roles('admin')
def add_entry():
    db.session.add(
        Entry(
            kind=request.form['kind'],
            category=request.form['category'],
            amount=int(request.form['amount']),
            description=request.form.get('description', ''),
            entry_date=datetime.date.fromisoformat(
                request.form['entry_date']
            ),
            created_by=current().id
        )
    )

    db.session.commit()
    log('Added ' + request.form['kind'] + ' ledger entry')

    return redirect(url_for('finances'))


@app.route('/tenants', methods=['GET', 'POST'])
@login_required
def tenants():
    u = current()
    allowed = owned_flat_ids(u)

    if u.role not in ('admin', 'landlord'):
        abort(403)

    if request.method == 'POST':
        fid = int(request.form['flat_id'])

        if fid not in allowed:
            abort(403)

        username = request.form.get('username', '').strip()
        temp_password = request.form.get('temp_password', '')

        if not username or len(temp_password) < 12:
            flash(
                'Tenant username is required and temporary password '
                'must be at least 12 characters.',
                'error'
            )
            return redirect(url_for('tenants'))

        if User.query.filter_by(username=username).first():
            flash(
                'That username already exists. Choose another.',
                'error'
            )
            return redirect(url_for('tenants'))

        t = Tenant(
            name=request.form['name'],
            phone=request.form.get('phone', ''),
            flat_id=fid,
            rent=int(request.form.get('rent', 0)),
            notes=request.form.get('notes', '')
        )

        db.session.add(t)
        db.session.flush()

        tenant_user = User(
            username=username,
            password_hash=ph.hash(temp_password),
            role='tenant',
            display_name=request.form['name'],
            flat_ids=str(fid),
            must_change_password=True
        )

        db.session.add(tenant_user)
        db.session.commit()

        log(
            'Created tenant record and sign-in account for '
            + username
        )

        flash(
            'Tenant and login account created. Share the temporary '
            'password privately; tenant must replace it at first sign-in.',
            'success'
        )

        return redirect(url_for('tenants'))

    ts = (
        Tenant.query.filter(Tenant.flat_id.in_(allowed)).all()
        if allowed else []
    )

    fs = (
        Flat.query.filter(Flat.id.in_(allowed))
        .order_by(Flat.code).all()
        if allowed else []
    )

    return render_template(
        'tenants.html',
        tenants=ts,
        flats=fs,
        flat_codes={
            f.id: f.code for f in Flat.query.all()
        }
    )


@app.route('/complaints', methods=['GET', 'POST'])
@login_required
def complaints():
    u = current()

    if request.method == 'POST':
        db.session.add(
            Complaint(
                title=request.form['title'],
                body=request.form['body'],
                created_by=current().id
            )
        )

        db.session.commit()
        log('Submitted complaint')

        return redirect(url_for('complaints'))

    items = (
        Complaint.query.filter_by(created_by=u.id)
        .order_by(Complaint.created_at.desc()).all()
        if u.role == 'tenant'
        else Complaint.query.order_by(
            Complaint.created_at.desc()
        ).all()
    )

    return render_template('complaints.html', items=items)


@app.route('/complaints/<int:id>/status', methods=['POST'])
@roles('admin')
def complaint_status(id):
    c = Complaint.query.get_or_404(id)
    c.status = request.form['status']

    db.session.commit()
    log('Updated complaint status ' + str(id))

    return redirect(url_for('complaints'))


@app.route('/admin', methods=['GET', 'POST'])
@roles('admin')
def admin():
    if request.method == 'POST':
        f = Flat.query.get_or_404(
            int(request.form['flat_id'])
        )

        f.occupancy = request.form['occupancy']

        new_owner = (
            int(request.form['owner_id'])
            if request.form.get('owner_id') else None
        )

        old_owner = (
            User.query.get(f.owner_id)
            if f.owner_id else None
        )

        new_user = (
            User.query.get(new_owner)
            if new_owner else None
        )

        if old_owner and old_owner.id != new_owner:
            old_owner.flat_ids = ','.join(
                x for x in old_owner.flat_ids.split(',')
                if x and x != str(f.id)
            )

        if new_user:
            ids = [
                x for x in new_user.flat_ids.split(',')
                if x
            ]

            if str(f.id) not in ids:
                ids.append(str(f.id))

            new_user.flat_ids = ','.join(ids)

        f.owner_id = new_owner

        db.session.commit()
        log('Updated flat configuration ' + f.code)

        return redirect(url_for('admin'))

    return render_template(
        'admin.html',
        users=User.query.all(),
        flats=Flat.query.order_by(Flat.code).all(),
        audit=Audit.query.order_by(
            Audit.at.desc()
        ).limit(50).all()
    )


@app.route('/admin/users', methods=['POST'])
@roles('admin')
def add_user():
    username = request.form['username'].strip()

    if User.query.filter_by(username=username).first():
        flash('Username already exists', 'error')
        return redirect(url_for('admin'))

    role = request.form['role']

    if role not in ('owner', 'landlord', 'admin', 'tenant'):
        abort(400)

    flat_ids = ','.join(request.form.getlist('flat_ids'))

    if len(request.form['password']) < 12:
        flash(
            'Temporary password must be at least 12 characters.',
            'error'
        )
        return redirect(url_for('admin'))

    u = User(
        username=username,
        password_hash=ph.hash(request.form['password']),
        role=role,
        display_name=request.form['display_name'],
        email=request.form.get('email', ''),
        flat_ids=flat_ids,
        must_change_password=True
    )

    db.session.add(u)
    db.session.commit()

    log('Created user ' + username)

    return redirect(url_for('admin'))


@app.route('/admin/rename-owner-logins', methods=['GET', 'POST'])
@roles('admin')
def rename_owner_logins():
    account_map = {
        'owner3': '3B',
        'owner4': '5A',
        'owner5': '5B',
        'owner6': '7A',
        'owner7': '7B',
        'owner8': '8A',
        'owner9': '8B'
    }

    if request.method == 'GET':
        return render_template_string("""
        <h2>Update Owner Login Accounts</h2>
        <p>This will rename owner3 to owner9 using their flat codes
        and generate new temporary passwords.</p>
        <p>Existing account IDs and ownership records will be preserved.</p>
        <form method="POST">
            <button type="submit"
            onclick="return confirm('Confirm changing all seven owner login accounts?')">
                Confirm and Update Accounts
            </button>
        </form>
        <p><a href="{{ url_for('admin') }}">Back to Admin</a></p>
        """)

    updates = []

    for old_username, new_username in account_map.items():
        user = User.query.filter_by(
            username=old_username
        ).first()

        if not user:
            flash(
                'Update cancelled: missing account ' + old_username,
                'error'
            )
            return redirect(url_for('admin'))

        existing = User.query.filter_by(
            username=new_username
        ).first()

        if existing and existing.id != user.id:
            flash(
                'Update cancelled: username '
                + new_username + ' is already in use.',
                'error'
            )
            return redirect(url_for('admin'))

        updates.append((user, new_username))

    credentials = []

    try:
        for user, new_username in updates:
            temporary_password = secrets.token_urlsafe(18)

            user.username = new_username
            user.password_hash = ph.hash(temporary_password)
            user.must_change_password = True

            credentials.append((
                new_username,
                temporary_password
            ))

        db.session.commit()

        log(
            'Updated owner3-owner9 login usernames '
            'and temporary passwords'
        )

    except Exception:
        db.session.rollback()
        raise

    response = render_template_string("""
    <h2>Owner Login Accounts Updated</h2>
    <p>Save these temporary passwords securely.
    They will not be shown again.</p>

    <table border="1" cellpadding="8">
        <tr>
            <th>Username</th>
            <th>Temporary Password</th>
        </tr>

        {% for username, password in credentials %}
        <tr>
            <td>{{ username }}</td>
            <td>{{ password }}</td>
        </tr>
        {% endfor %}
    </table>

    <p>Each owner must change their password at first login.</p>
    <button onclick="window.print()">Print</button>
    <p><a href="{{ url_for('admin') }}">Back to Admin</a></p>
    """, credentials=credentials)

    from flask import make_response
    result = make_response(response)
    result.headers['Cache-Control'] = 'no-store'
    result.headers['Pragma'] = 'no-cache'

    return result


@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot():
    if request.method == 'POST':
        u = User.query.filter_by(
            username=request.form['username'].strip()
        ).first()

        if u:
            token = secrets.token_urlsafe(32)
            session['reset_uid'] = u.id
            session['reset_token'] = token

            print(
                'PASSWORD RESET (configure email delivery for production): '
                f'http://127.0.0.1:5000/reset/{token}'
            )

        flash(
            'If the account exists, a password reset instruction '
            'has been generated.',
            'success'
        )

        return redirect(url_for('login'))

    return render_template('forgot.html')


@app.route('/reset/<token>', methods=['GET', 'POST'])
def reset(token):
    if not secrets.compare_digest(
        token,
        session.get('reset_token', '')
    ):
        abort(400)

    if request.method == 'POST':
        p = request.form['password']

        if len(p) < 12:
            flash('Use at least 12 characters.', 'error')
            return redirect(request.url)

        u = User.query.get_or_404(session['reset_uid'])

        u.password_hash = ph.hash(p)
        u.must_change_password = False

        db.session.commit()

        session.pop('reset_token', None)
        session.pop('reset_uid', None)

        log('Password reset')

        flash('Password changed.', 'success')

        return redirect(url_for('login'))

    return render_template('reset.html')


@app.cli.command('init-db')
def init_db():
    """Create missing accounts/flats and apply the agreed owner-flat mapping."""
    db.create_all()

    from sqlalchemy import inspect

    cols = [
        c['name']
        for c in inspect(db.engine).get_columns('user')
    ]

    if 'must_change_password' not in cols:
        db.session.execute(
            db.text(
                'ALTER TABLE user ADD COLUMN '
                'must_change_password BOOLEAN NOT NULL DEFAULT 1'
            )
        )
        db.session.commit()

    flat_codes = [
        '2A', '2B', '3A', '3B', '4A', '4B', '5A',
        '5B', '6A', '6B', '7A', '7B', '8A', '8B'
    ]

    for code in flat_codes:
        if not Flat.query.filter_by(code=code).first():
            db.session.add(
                Flat(
                    code=code,
                    monthly_charge=2500,
                    occupancy='Unconfirmed'
                )
            )

    db.session.commit()

    defaults = [
        (
            'ovi',
            'admin',
            'Ovi',
            os.environ.get(
                'ADMIN_PASSWORD',
                'ChangeThisAdmin123!'
            )
        ),
        (
            'maksuda',
            'landlord',
            'Maksuda Karim',
            os.environ.get(
                'MAKSUDA_PASSWORD',
                'ChangeThisMaksuda123!'
            )
        )
    ]

    defaults += [
        (
            'owner2',
            'owner',
            'Owner 2',
            'ChangeOwner2123!'
        ),
        ('3B', 'owner', 'Owner 3B', 'ChangeOwner3123!'),
        ('5A', 'owner', 'Owner 5A', 'ChangeOwner4123!'),
        ('5B', 'owner', 'Owner 5B', 'ChangeOwner5123!'),
        ('7A', 'owner', 'Owner 7A', 'ChangeOwner6123!'),
        ('7B', 'owner', 'Owner 7B', 'ChangeOwner7123!'),
        ('8A', 'owner', 'Owner 8A', 'ChangeOwner8123!'),
        ('8B', 'owner', 'Owner 8B', 'ChangeOwner9123!')
    ]

    for username, role, name, temp_password in defaults:
        if not User.query.filter_by(username=username).first():
            db.session.add(
                User(
                    username=username,
                    password_hash=ph.hash(temp_password),
                    role=role,
                    display_name=name,
                    flat_ids='',
                    must_change_password=True
                )
            )

    db.session.commit()

    mapping = {
        'maksuda': [
            '2A', '2B', '4A', '4B', '6A', '6B'
        ],
        'owner2': ['3A'],
        '3B': ['3B'],
        '5A': ['5A'],
        '5B': ['5B'],
        '7A': ['7A'],
        '7B': ['7B'],
        '8A': ['8A'],
        '8B': ['8B']
    }

    for username, codes in mapping.items():
        owner = User.query.filter_by(
            username=username
        ).first()

        if not owner:
            continue

        assigned = []

        for code in codes:
            flat = Flat.query.filter_by(code=code).first()

            if flat:
                flat.owner_id = owner.id
                assigned.append(str(flat.id))

        owner.flat_ids = ','.join(assigned)

    db.session.commit()

    print(
        'Database initialized safely. Existing accounts/passwords '
        'were preserved; agreed owner-flat mapping was applied.'
    )


if __name__ == '__main__':
    with app.app_context():
        db.create_all()

        from sqlalchemy import inspect

        if (
            'user' in inspect(db.engine).get_table_names()
            and 'must_change_password'
            not in [
                c['name']
                for c in inspect(db.engine).get_columns('user')
            ]
        ):
            db.session.execute(
                db.text(
                    'ALTER TABLE user ADD COLUMN '
                    'must_change_password BOOLEAN NOT NULL DEFAULT 1'
                )
            )
            db.session.commit()

    app.run(
        debug=os.environ.get('FLASK_DEBUG') == '1'
    )
