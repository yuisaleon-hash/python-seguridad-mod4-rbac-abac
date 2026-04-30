import random
from functools import wraps

from flask import (
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

from app.models.storage import get_db


def register_routes(app):

    # =========================
    # 🔐 AUTH DECORATORS
    # =========================
    def login_required(view):
        @wraps(view)
        def wrapped_view(*args, **kwargs):
            if not session.get("user_id"):
                flash("Debes iniciar sesión.", "error")
                return redirect(url_for("login"))

            if not session.get("mfa_verified"):
                flash("Debes completar MFA para continuar.", "error")
                return redirect(url_for("mfa"))

            return view(*args, **kwargs)

        return wrapped_view

    def permission_required(resource, action):
        def decorator(view):
            @wraps(view)
            def wrapped_view(*args, **kwargs):
                user_id = session.get("user_id")

                if not user_id:
                    return redirect(url_for("login"))

                if not session.get("mfa_verified"):
                    return redirect(url_for("mfa"))

                if not has_permission(user_id, resource, action):
                    flash(
                        f"No tienes permiso para {action} en {resource}.",
                        "error",
                    )
                    return redirect(url_for("dashboard"))

                return view(*args, **kwargs)

            return wrapped_view

        return decorator

    # =========================
    # 👤 USER HELPERS
    # =========================
    def current_user():
        user_id = session.get("user_id")
        if not user_id:
            return None

        return get_db().execute(
            """
            SELECT id, username, email, department, clearance
            FROM users WHERE id = ?
            """,
            (user_id,),
        ).fetchone()

    def has_permission(user_id, resource, action):
        row = get_db().execute(
            """
            SELECT 1
            FROM user_roles ur
            JOIN role_permissions rp ON rp.role_id = ur.role_id
            JOIN permissions p ON p.id = rp.permission_id
            WHERE ur.user_id = ? AND p.resource = ? AND p.action = ?
            LIMIT 1
            """,
            (user_id, resource, action),
        ).fetchone()

        return row is not None

    def list_user_permissions(user_id):
        rows = get_db().execute(
            """
            SELECT p.resource, p.action
            FROM user_roles ur
            JOIN role_permissions rp ON rp.role_id = ur.role_id
            JOIN permissions p ON p.id = rp.permission_id
            WHERE ur.user_id = ?
            ORDER BY p.resource, p.action
            """,
            (user_id,),
        ).fetchall()

        return [f"{row['resource']}:{row['action']}" for row in rows]

    def list_user_roles(user_id):
        rows = get_db().execute(
            """
            SELECT r.name
            FROM user_roles ur
            JOIN roles r ON r.id = ur.role_id
            WHERE ur.user_id = ?
            ORDER BY r.name
            """,
            (user_id,),
        ).fetchall()

        return [row["name"] for row in rows]

    # =========================
    # 🔐 ABAC PRODUCT ACCESS
    # =========================
    def can_access_product(user, product, action):
        clearance_rank = {"low": 1, "medium": 2, "high": 3}

        user_rank = clearance_rank.get(user["clearance"], 0)
        product_rank = clearance_rank.get(product["sensitivity"], 0)

        same_department = user["department"] == product["department"]
        owns_product = product["created_by"] == user["id"]

        if action == "read":
            return same_department or user_rank >= 3

        if action == "create":
            return user_rank >= product_rank and (
                same_department or user_rank >= 3
            )

        if action == "update":
            return user_rank >= product_rank and (
                owns_product or user_rank >= 3
            )

        if action == "delete":
            return user_rank >= 3 or (
                same_department and user_rank >= 2 and owns_product
            )

        return False

    # =========================
    # 🌍 GLOBAL TEMPLATE DATA
    # =========================
    @app.context_processor
    def inject_globals():
        user = current_user()

        return {
            "current_user": user,
            "current_roles": list_user_roles(user["id"]) if user else [],
        }

    # =========================
    # 🏠 ROUTES
    # =========================
    @app.route("/")
    def index():
        if session.get("user_id") and session.get("mfa_verified"):
            return redirect(url_for("dashboard"))

        return redirect(url_for("login"))

    # =========================
    # 🔑 LOGIN + MFA
    # =========================
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form["username"].strip()
            password = request.form["password"]

            user = get_db().execute(
                "SELECT * FROM users WHERE username = ?",
                (username,),
            ).fetchone()

            if user and check_password_hash(user["password_hash"], password):
                session.clear()
                session["pending_user_id"] = user["id"]
                session["mfa_code"] = f"{random.randint(0, 999999):06d}"

                flash(
                    f"Código MFA (demo): {session['mfa_code']}",
                    "info",
                )

                return redirect(url_for("mfa"))

            flash("Credenciales inválidas.", "error")

        return render_template("login.html")

    @app.route("/mfa", methods=["GET", "POST"])
    def mfa():
        pending_user_id = session.get("pending_user_id")

        if not pending_user_id:
            flash("Primero debes iniciar sesión.", "error")
            return redirect(url_for("login"))

        if request.method == "POST":
            code = request.form["code"].strip()

            if code == session.get("mfa_code"):
                session["user_id"] = pending_user_id
                session["mfa_verified"] = True

                session.pop("pending_user_id", None)
                session.pop("mfa_code", None)

                flash("MFA validado correctamente.", "success")
                return redirect(url_for("dashboard"))

            flash("Código MFA incorrecto.", "error")

        user = get_db().execute(
            "SELECT username FROM users WHERE id = ?",
            (pending_user_id,),
        ).fetchone()

        return render_template("mfa.html", username=user["username"])

    # =========================
    # 🚪 LOGOUT
    # =========================
    @app.route("/logout")
    def logout():
        session.clear()
        flash("Sesión finalizada.", "info")
        return redirect(url_for("login"))

    # =========================
    # 📊 DASHBOARD
    # =========================
    @app.route("/dashboard")
    @login_required
    def dashboard():
        user = current_user()
        db = get_db()

        products = db.execute(
            """
            SELECT p.*, u.username AS owner
            FROM products p
            JOIN users u ON u.id = p.created_by
            ORDER BY p.id
            """
        ).fetchall()

        visible_products = [
            p for p in products if can_access_product(user, p, "read")
        ]

        return render_template(
            "dashboard.html",
            permissions=list_user_permissions(user["id"]),
            visible_products=visible_products,
        )

    # =========================
    # 👥 USERS
    # =========================
    @app.route("/users", methods=["GET", "POST"])
    @permission_required("users", "read")
    def users():
        db = get_db()

        if request.method == "POST":
            if not has_permission(session["user_id"], "users", "create"):
                flash("No tienes permiso para crear usuarios.", "error")
                return redirect(url_for("users"))

            username = request.form["username"].strip()
            email = request.form["email"].strip()
            password = request.form["password"]
            department = request.form["department"].strip()
            clearance = request.form["clearance"]

            if clearance not in {"low", "medium", "high"}:
                flash("Clearance invalido.", "error")
                return redirect(url_for("users"))

            try:
                db.execute(
                    """
                    INSERT INTO users(username, email, password_hash, department, clearance)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        username,
                        email,
                        generate_password_hash(password),
                        department,
                        clearance,
                    ),
                )
                db.commit()
                flash("Usuario creado.", "success")
            except Exception as e:
                db.rollback()
                flash(f"Error al crear usuario: {str(e)}", "error")

            return redirect(url_for("users"))

        user_rows = db.execute(
            """
            SELECT u.id, u.username, u.email, u.department, u.clearance,
                   GROUP_CONCAT(r.name, ', ') AS roles
            FROM users u
            LEFT JOIN user_roles ur ON ur.user_id = u.id
            LEFT JOIN roles r ON r.id = ur.role_id
            GROUP BY u.id
            ORDER BY u.id
            """
        ).fetchall()

        roles = db.execute(
            "SELECT * FROM roles ORDER BY name"
        ).fetchall()

        return render_template(
            "users.html",
            users=user_rows,
            roles=roles,
        )

    @app.post("/users/<int:user_id>/update")
    @permission_required("users", "update")
    def update_user(user_id):
        db = get_db()
        email = request.form["email"].strip()
        department = request.form["department"].strip()
        clearance = request.form["clearance"]

        if clearance not in {"low", "medium", "high"}:
            flash("Clearance invalido.", "error")
            return redirect(url_for("users"))

        try:
            db.execute(
                """
                UPDATE users
                SET email = ?, department = ?, clearance = ?
                WHERE id = ?
                """,
                (email, department, clearance, user_id),
            )
            db.commit()
            flash("Usuario actualizado.", "success")
        except Exception as e:
            db.rollback()
            flash(f"Error al actualizar usuario: {str(e)}", "error")

        return redirect(url_for("users"))

    @app.post("/users/<int:user_id>/delete")
    @permission_required("users", "delete")
    def delete_user(user_id):
        if user_id == session.get("user_id"):
            flash("No puedes eliminar tu propio usuario.", "error")
            return redirect(url_for("users"))

        db = get_db()

        try:
            db.execute("DELETE FROM users WHERE id = ?", (user_id,))
            db.commit()
            flash("Usuario eliminado.", "success")
        except Exception as e:
            db.rollback()
            flash(f"Error al eliminar usuario: {str(e)}", "error")

        return redirect(url_for("users"))

    # =========================
    # 🔥 ASSIGN ROLES (FINAL)
    # =========================
    @app.post("/users/<int:user_id>/roles")
    @permission_required("roles", "assign")
    def assign_roles(user_id):
        db = get_db()
        role_ids = request.form.getlist("role_ids")

        # validar input
        try:
            new_role_ids = {int(r) for r in role_ids}
        except ValueError:
            flash("IDs de roles inválidos.", "error")
            return redirect(url_for("users"))

        # validar existencia en DB
        if new_role_ids:
            placeholders = ",".join("?" * len(new_role_ids))
            valid_roles = db.execute(
                f"SELECT id FROM roles WHERE id IN ({placeholders})",
                tuple(new_role_ids),
            ).fetchall()

            valid_role_ids = {row["id"] for row in valid_roles}
        else:
            valid_role_ids = set()

        # proteger admin
        admin_role = db.execute(
            "SELECT id FROM roles WHERE name = ?",
            ("admin",),
        ).fetchone()

        if admin_role:
            admin_id = admin_role["id"]

            if user_id == session.get("user_id") and admin_id not in valid_role_ids:
                valid_role_ids.add(admin_id)
                flash("No puedes quitarte admin.", "error")

        try:
            db.execute(
                "DELETE FROM user_roles WHERE user_id = ?",
                (user_id,),
            )

            for role_id in valid_role_ids:
                db.execute(
                    "INSERT INTO user_roles(user_id, role_id) VALUES(?, ?)",
                    (user_id, role_id),
                )

            db.commit()
            flash("Roles actualizados.", "success")

        except Exception as e:
            db.rollback()
            flash(f"Error: {str(e)}", "error")

        return redirect(url_for("users"))

    # =========================
    # ROLES
    # =========================
    def parse_permission_ids():
        try:
            permission_ids = {int(p) for p in request.form.getlist("permission_ids")}
        except ValueError:
            return None

        if not permission_ids:
            return set()

        placeholders = ",".join("?" * len(permission_ids))
        rows = get_db().execute(
            f"SELECT id FROM permissions WHERE id IN ({placeholders})",
            tuple(permission_ids),
        ).fetchall()

        return {row["id"] for row in rows}

    def save_role_permissions(role_id, permission_ids):
        db = get_db()
        db.execute("DELETE FROM role_permissions WHERE role_id = ?", (role_id,))
        for permission_id in permission_ids:
            db.execute(
                "INSERT INTO role_permissions(role_id, permission_id) VALUES(?, ?)",
                (role_id, permission_id),
            )

    @app.route("/roles", methods=["GET", "POST"])
    @permission_required("roles", "read")
    def roles():
        db = get_db()

        if request.method == "POST":
            if not has_permission(session["user_id"], "roles", "create"):
                flash("No tienes permiso para crear roles.", "error")
                return redirect(url_for("roles"))

            permission_ids = parse_permission_ids()
            if permission_ids is None:
                flash("IDs de permisos invalidos.", "error")
                return redirect(url_for("roles"))

            try:
                cursor = db.execute(
                    "INSERT INTO roles(name, description) VALUES(?, ?)",
                    (
                        request.form["name"].strip(),
                        request.form["description"].strip(),
                    ),
                )
                save_role_permissions(cursor.lastrowid, permission_ids)
                db.commit()
                flash("Rol creado.", "success")
            except Exception as e:
                db.rollback()
                flash(f"Error al crear rol: {str(e)}", "error")

            return redirect(url_for("roles"))

        role_rows = db.execute(
            """
            SELECT r.id, r.name, r.description,
                   GROUP_CONCAT(p.resource || ':' || p.action, ', ') AS permissions
            FROM roles r
            LEFT JOIN role_permissions rp ON rp.role_id = r.id
            LEFT JOIN permissions p ON p.id = rp.permission_id
            GROUP BY r.id
            ORDER BY r.name
            """
        ).fetchall()
        permissions = db.execute(
            "SELECT * FROM permissions ORDER BY resource, action"
        ).fetchall()

        return render_template(
            "roles.html",
            roles=role_rows,
            permissions=permissions,
        )

    @app.post("/roles/<int:role_id>/update")
    @permission_required("roles", "update")
    def update_role(role_id):
        db = get_db()
        permission_ids = parse_permission_ids()

        if permission_ids is None:
            flash("IDs de permisos invalidos.", "error")
            return redirect(url_for("roles"))

        try:
            db.execute(
                "UPDATE roles SET description = ? WHERE id = ?",
                (request.form["description"].strip(), role_id),
            )
            save_role_permissions(role_id, permission_ids)
            db.commit()
            flash("Rol actualizado.", "success")
        except Exception as e:
            db.rollback()
            flash(f"Error al actualizar rol: {str(e)}", "error")

        return redirect(url_for("roles"))

    @app.post("/roles/<int:role_id>/delete")
    @permission_required("roles", "delete")
    def delete_role(role_id):
        db = get_db()
        role = db.execute("SELECT name FROM roles WHERE id = ?", (role_id,)).fetchone()

        if role and role["name"] == "admin":
            flash("No puedes eliminar el rol admin.", "error")
            return redirect(url_for("roles"))

        try:
            db.execute("DELETE FROM roles WHERE id = ?", (role_id,))
            db.commit()
            flash("Rol eliminado.", "success")
        except Exception as e:
            db.rollback()
            flash(f"Error al eliminar rol: {str(e)}", "error")

        return redirect(url_for("roles"))

    # =========================
    # PRODUCTS
    # =========================
    def get_product(product_id):
        return get_db().execute(
            """
            SELECT p.*, u.username AS owner
            FROM products p
            JOIN users u ON u.id = p.created_by
            WHERE p.id = ?
            """,
            (product_id,),
        ).fetchone()

    @app.route("/products", methods=["GET", "POST"])
    @permission_required("products", "read")
    def products():
        user = current_user()
        db = get_db()

        if request.method == "POST":
            if not has_permission(user["id"], "products", "create"):
                flash("No tienes permiso para crear productos.", "error")
                return redirect(url_for("products"))

            product_data = {
                "name": request.form["name"].strip(),
                "department": request.form["department"].strip(),
                "sensitivity": request.form["sensitivity"],
                "created_by": user["id"],
            }

            if product_data["sensitivity"] not in {"low", "medium", "high"}:
                flash("Sensibilidad invalida.", "error")
                return redirect(url_for("products"))

            if not can_access_product(user, product_data, "create"):
                flash("ABAC denego la creacion del producto.", "error")
                return redirect(url_for("products"))

            try:
                db.execute(
                    """
                    INSERT INTO products(name, department, sensitivity, created_by)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        product_data["name"],
                        product_data["department"],
                        product_data["sensitivity"],
                        product_data["created_by"],
                    ),
                )
                db.commit()
                flash("Producto creado.", "success")
            except Exception as e:
                db.rollback()
                flash(f"Error al crear producto: {str(e)}", "error")

            return redirect(url_for("products"))

        product_rows = db.execute(
            """
            SELECT p.*, u.username AS owner
            FROM products p
            JOIN users u ON u.id = p.created_by
            ORDER BY p.id
            """
        ).fetchall()
        visible_products = [
            product for product in product_rows if can_access_product(user, product, "read")
        ]

        return render_template("products.html", products=visible_products)

    @app.post("/products/<int:product_id>/update")
    @permission_required("products", "update")
    def update_product(product_id):
        user = current_user()
        db = get_db()
        product = get_product(product_id)

        if not product:
            flash("Producto no encontrado.", "error")
            return redirect(url_for("products"))

        if not can_access_product(user, product, "update"):
            flash("ABAC denego la actualizacion del producto.", "error")
            return redirect(url_for("products"))

        sensitivity = request.form["sensitivity"]
        if sensitivity not in {"low", "medium", "high"}:
            flash("Sensibilidad invalida.", "error")
            return redirect(url_for("products"))

        try:
            db.execute(
                """
                UPDATE products
                SET name = ?, department = ?, sensitivity = ?
                WHERE id = ?
                """,
                (
                    request.form["name"].strip(),
                    request.form["department"].strip(),
                    sensitivity,
                    product_id,
                ),
            )
            db.commit()
            flash("Producto actualizado.", "success")
        except Exception as e:
            db.rollback()
            flash(f"Error al actualizar producto: {str(e)}", "error")

        return redirect(url_for("products"))

    @app.post("/products/<int:product_id>/delete")
    @permission_required("products", "delete")
    def delete_product(product_id):
        user = current_user()
        db = get_db()
        product = get_product(product_id)

        if not product:
            flash("Producto no encontrado.", "error")
            return redirect(url_for("products"))

        if not can_access_product(user, product, "delete"):
            flash("ABAC denego la eliminacion del producto.", "error")
            return redirect(url_for("products"))

        try:
            db.execute("DELETE FROM products WHERE id = ?", (product_id,))
            db.commit()
            flash("Producto eliminado.", "success")
        except Exception as e:
            db.rollback()
            flash(f"Error al eliminar producto: {str(e)}", "error")

        return redirect(url_for("products"))

    # =========================
    # VALIDATION
    # =========================
    @app.route("/validation")
    @login_required
    def validation():
        user = current_user()

        return render_template(
            "validation.html",
            user=user,
            roles=list_user_roles(user["id"]),
            permissions=list_user_permissions(user["id"]),
            abac_rules=[
                "read: mismo departamento o clearance high",
                "create: clearance suficiente y mismo departamento, salvo high",
                "update: owner del producto o clearance high",
                "delete: clearance high, o owner del mismo departamento con clearance medium",
            ],
        )
