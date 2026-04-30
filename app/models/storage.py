import sqlite3
from pathlib import Path

from flask import current_app, g
from werkzeug.security import generate_password_hash


PERMISSIONS = [
    ("users", "read"),
    ("users", "create"),
    ("users", "update"),
    ("users", "delete"),
    ("roles", "read"),
    ("roles", "create"),
    ("roles", "update"),
    ("roles", "delete"),
    ("roles", "assign"),
    ("products", "read"),
    ("products", "create"),
    ("products", "update"),
    ("products", "delete"),
]


ROLE_DEFINITIONS = {
    "admin": {
        "description": "Administrador con control total del sistema",
        "permissions": PERMISSIONS,
    },
    "manager": {
        "description": "Gestiona productos de su area",
        "permissions": [
            ("products", "read"),
            ("products", "create"),
            ("products", "update"),
            ("products", "delete"),
        ],
    },
    "analyst": {
        "description": "Consulta productos autorizados",
        "permissions": [("products", "read")],
    },
}


SEED_USERS = [
    {
        "username": "admin",
        "email": "admin@example.com",
        "password": "Admin123!",
        "department": "IT",
        "clearance": "high",
        "roles": ["admin"],
    },
    {
        "username": "compras",
        "email": "compras@example.com",
        "password": "Compras123!",
        "department": "Compras",
        "clearance": "medium",
        "roles": ["manager"],
    },
    {
        "username": "auditor",
        "email": "auditor@example.com",
        "password": "Auditor123!",
        "department": "Finanzas",
        "clearance": "low",
        "roles": ["analyst"],
    },
]


SEED_PRODUCTS = [
    ("Laptop corporativa", "Compras", "medium", 1),
    ("Servidor financiero", "Finanzas", "high", 1),
    ("Licencia de diseno", "Marketing", "low", 1),
]


def get_db():
    if "db" not in g:
        db_path = Path(current_app.root_path).parent / current_app.config["DATABASE"]
        g.db = sqlite3.connect(db_path)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            email TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            department TEXT NOT NULL,
            clearance TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS roles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS permissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            resource TEXT NOT NULL,
            action TEXT NOT NULL,
            UNIQUE(resource, action)
        );

        CREATE TABLE IF NOT EXISTS role_permissions (
            role_id INTEGER NOT NULL,
            permission_id INTEGER NOT NULL,
            PRIMARY KEY (role_id, permission_id),
            FOREIGN KEY(role_id) REFERENCES roles(id) ON DELETE CASCADE,
            FOREIGN KEY(permission_id) REFERENCES permissions(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS user_roles (
            user_id INTEGER NOT NULL,
            role_id INTEGER NOT NULL,
            PRIMARY KEY (user_id, role_id),
            FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE,
            FOREIGN KEY(role_id) REFERENCES roles(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            department TEXT NOT NULL,
            sensitivity TEXT NOT NULL,
            created_by INTEGER NOT NULL,
            FOREIGN KEY(created_by) REFERENCES users(id)
        );
        """
    )
    seed_permissions(db)
    seed_roles(db)
    seed_users(db)
    seed_products(db)
    db.commit()

    if not current_app.teardown_appcontext_funcs:
        current_app.teardown_appcontext(close_db)


def seed_permissions(db):
    db.executemany(
        "INSERT OR IGNORE INTO permissions(resource, action) VALUES(?, ?)",
        PERMISSIONS,
    )


def seed_roles(db):
    for role_name, data in ROLE_DEFINITIONS.items():
        db.execute(
            "INSERT OR IGNORE INTO roles(name, description) VALUES(?, ?)",
            (role_name, data["description"]),
        )
        role = db.execute("SELECT id FROM roles WHERE name = ?", (role_name,)).fetchone()
        for resource, action in data["permissions"]:
            permission = db.execute(
                "SELECT id FROM permissions WHERE resource = ? AND action = ?",
                (resource, action),
            ).fetchone()
            db.execute(
                "INSERT OR IGNORE INTO role_permissions(role_id, permission_id) VALUES(?, ?)",
                (role["id"], permission["id"]),
            )


def seed_users(db):
    for user in SEED_USERS:
        db.execute(
            """
            INSERT OR IGNORE INTO users(username, email, password_hash, department, clearance)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                user["username"],
                user["email"],
                generate_password_hash(user["password"]),
                user["department"],
                user["clearance"],
            ),
        )
        user_row = db.execute(
            "SELECT id FROM users WHERE username = ?", (user["username"],)
        ).fetchone()
        for role_name in user["roles"]:
            role_row = db.execute("SELECT id FROM roles WHERE name = ?", (role_name,)).fetchone()
            db.execute(
                "INSERT OR IGNORE INTO user_roles(user_id, role_id) VALUES(?, ?)",
                (user_row["id"], role_row["id"]),
            )


def seed_products(db):
    count = db.execute("SELECT COUNT(*) AS total FROM products").fetchone()["total"]
    if count == 0:
        db.executemany(
            """
            INSERT INTO products(name, department, sensitivity, created_by)
            VALUES (?, ?, ?, ?)
            """,
            SEED_PRODUCTS,
        )
