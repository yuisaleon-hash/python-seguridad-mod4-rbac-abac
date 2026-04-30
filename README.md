# Aplicacion Web con Login, MFA, RBAC y ABAC

Proyecto Flask que implementa:

- Autenticacion con `login + MFA`
- Autorizacion RBAC para administrar usuarios, roles y asignaciones
- Autorizacion ABAC para controlar `select`, `insert`, `update` y `delete` sobre productos

## Ejecucion

```powershell
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
python run.py
```

Abrir en:

```text
http://127.0.0.1:5000
```

## Usuarios semilla

- `admin / Admin123!`
- `compras / Compras123!`
- `auditor / Auditor123!`

## Flujo de validacion

1. Ingresar con un usuario existente.
2. Revisar el codigo MFA de demostracion mostrado por la aplicacion.
3. Validar el segundo factor.
4. Confirmar privilegios en `Dashboard`, `Usuarios`, `Roles`, `Productos` y `Validacion`.

## Reglas implementadas

### RBAC

- CRUD de usuarios
- CRUD de roles
- Asignacion de roles a usuarios
- Permisos efectivos por rol

### ABAC sobre productos

- `select`: mismo departamento o `clearance = high`
- `insert`: clearance suficiente para la sensibilidad y mismo departamento
- `update`: owner del producto o `clearance = high`
- `delete`: `clearance = high`, o manager owner en su departamento

## Persistencia

La app crea automaticamente una base SQLite local llamada `security_demo.db`.
