from flask import Flask, request, jsonify, g
from flask_cors import CORS
from db import get_db
from gasto_model import serialize_gasto
from datetime import datetime, timedelta
from bson import ObjectId
from werkzeug.security import generate_password_hash, check_password_hash
import jwt
import os
from functools import wraps
import re
from bson.errors import InvalidId

app = Flask(__name__)
# CORS configurable por entorno: usar CORS_ORIGINS="http://localhost:19006,http://127.0.0.1:19006" en producción
ALLOWED_ORIGINS = os.environ.get('CORS_ORIGINS')
if ALLOWED_ORIGINS:
    origins = [o.strip() for o in ALLOWED_ORIGINS.split(',') if o.strip()]
    CORS(app, resources={r"/api/*": {"origins": origins}})
else:
    CORS(app)

# Configuración JWT
SECRET_KEY = os.environ.get('JWT_SECRET', 'change-this-secret')
TOKEN_EXPIRE_MINUTES = int(os.environ.get('JWT_EXPIRE_MINUTES', '60'))

def create_token(user_doc):
    payload = {
        'sub': str(user_doc['_id']),
        'usuario': user_doc['usuario'],
        'role': user_doc.get('role', 'usuario'),
        'exp': datetime.utcnow() + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    }
    return jwt.encode(payload, SECRET_KEY, algorithm='HS256')

def require_auth(role: str | None = None):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            auth_header = request.headers.get('Authorization', '')
            if not auth_header.startswith('Bearer '):
                return jsonify({'error': 'Authorization header missing'}), 401
            token = auth_header.split(' ')[1]
            try:
                payload = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
            except Exception as e:
                return jsonify({'error': f'Token inválido: {str(e)}'}), 401
            g.current_user = payload
            if role and payload.get('role') != role:
                return jsonify({'error': 'Permisos insuficientes'}), 403
            return f(*args, **kwargs)
        return wrapper
    return decorator

def ensure_indexes_and_admin():
    db = get_db()
    usuarios = db['usuarios']
    try:
        usuarios.create_index('usuario', unique=True)
        usuarios.create_index('email', unique=True)
    except Exception:
        pass
    # Seed admin if not exists
    admin = usuarios.find_one({'usuario': 'admin'})
    if not admin:
        usuarios.insert_one({
            'nombre': 'Administrador',
            'usuario': 'admin',
            'email': 'admin@example.com',
            'password': generate_password_hash('admin123'),
            'role': 'administrador',
            'created_at': datetime.utcnow().isoformat()
        })

# Inicialización en arranque (Flask 3 eliminó before_first_request)
try:
    with app.app_context():
        ensure_indexes_and_admin()
except Exception:
    # Evita romper el arranque si la DB no está disponible temporalmente
    pass
# ---------- Validaciones ----------
USERNAME_RE = re.compile(r'^[a-zA-Z0-9_.-]{3,20}$')
EMAIL_RE = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')

def validate_register_payload(data: dict):
    nombre = (data.get('nombre') or '').strip()
    usuario = (data.get('usuario') or '').strip()
    email = (data.get('email') or '').strip()
    password = data.get('password') or ''
    if not all([nombre, usuario, email, password]):
        return False, 'nombre, usuario, email y password son requeridos'
    if len(nombre) < 2 or len(nombre) > 80:
        return False, 'El nombre debe tener entre 2 y 80 caracteres'
    if not USERNAME_RE.match(usuario):
        return False, 'Usuario inválido: use 3-20 caracteres alfanuméricos (._-)'
    if not EMAIL_RE.match(email):
        return False, 'Formato de email inválido'
    if len(password) < 8 or not re.search(r'[A-Za-z]', password) or not re.search(r'\d', password):
        return False, 'La contraseña debe tener al menos 8 caracteres, letras y números'
    return True, ''

def validate_login_payload(data: dict):
    usuario = (data.get('usuario') or '').strip()
    password = data.get('password') or ''
    if not usuario or not password:
        return False, 'usuario y password son requeridos'
    if not USERNAME_RE.match(usuario):
        return False, 'Usuario inválido'
    return True, ''

def validate_gasto_payload(data: dict):
    desc = (data.get('descripcion') or '').strip()
    try:
        precio = float(data.get('precio'))
        cantidad = float(data.get('cantidad'))
    except (TypeError, ValueError):
        return False, 'precio y cantidad deben ser números válidos'
    if not desc or len(desc) > 200:
        return False, 'La descripción es requerida (máx. 200 caracteres)'
    if precio <= 0 or cantidad <= 0:
        return False, 'precio y cantidad deben ser mayores que 0'
    return True, ''

# ---------- Auth Endpoints ----------
@app.route('/api/auth/register', methods=['POST'])
def register():
    if not request.is_json:
        return jsonify({'error': 'Content-Type must be application/json'}), 415
    data = request.get_json()
    ok, msg = validate_register_payload(data)
    if not ok:
        return jsonify({'error': msg}), 400
    nombre = data.get('nombre').strip()
    usuario = data.get('usuario').strip()
    email = data.get('email').strip()
    password = data.get('password')
    db = get_db()
    usuarios = db['usuarios']
    # Evitar duplicados
    if usuarios.find_one({'usuario': usuario}):
        return jsonify({'error': 'El nombre de usuario ya está registrado'}), 409
    if usuarios.find_one({'email': email}):
        return jsonify({'error': 'El correo electrónico ya está registrado'}), 409
    user_doc = {
        'nombre': nombre,
        'usuario': usuario,
        'email': email,
        'password': generate_password_hash(password),
        'role': 'usuario',
        'created_at': datetime.utcnow().isoformat()
    }
    res = usuarios.insert_one(user_doc)
    user_doc['_id'] = res.inserted_id
    token = create_token(user_doc)
    return jsonify({'message': 'Usuario registrado', 'token': token, 'user': {
        '_id': str(user_doc['_id']), 'nombre': nombre, 'usuario': usuario, 'email': email, 'role': 'usuario'
    }}), 201

@app.route('/api/auth/login', methods=['POST'])
def login():
    if not request.is_json:
        return jsonify({'error': 'Content-Type must be application/json'}), 415
    data = request.get_json()
    ok, msg = validate_login_payload(data)
    if not ok:
        return jsonify({'error': msg}), 400
    usuario = data.get('usuario').strip()
    password = data.get('password')
    db = get_db()
    usuarios = db['usuarios']
    user = usuarios.find_one({'usuario': usuario})
    if not user or not check_password_hash(user['password'], password):
        return jsonify({'error': 'Credenciales inválidas'}), 401
    token = create_token(user)
    return jsonify({'message': 'Login exitoso', 'token': token, 'user': {
        '_id': str(user['_id']), 'nombre': user['nombre'], 'usuario': user['usuario'], 'email': user['email'], 'role': user.get('role', 'usuario')
    }})

@app.route('/api/auth/me', methods=['GET'])
@require_auth()
def me():
    db = get_db()
    usuarios = db['usuarios']
    user = usuarios.find_one({'_id': ObjectId(g.current_user['sub'])})
    if not user:
        return jsonify({'error': 'Usuario no encontrado'}), 404
    return jsonify({'_id': str(user['_id']), 'nombre': user['nombre'], 'usuario': user['usuario'], 'email': user['email'], 'role': user.get('role', 'usuario')})

# ---------- Admin Endpoints ----------
@app.route('/api/users', methods=['GET'])
@require_auth('administrador')
def list_users():
    db = get_db()
    usuarios = db['usuarios']
    users = [
        {'_id': str(u['_id']), 'nombre': u['nombre'], 'usuario': u['usuario'], 'email': u['email'], 'role': u.get('role', 'usuario')}
        for u in usuarios.find()
    ]
    return jsonify(users)

@app.route('/api/users/<user_id>', methods=['DELETE'])
@require_auth('administrador')
def delete_user(user_id):
    db = get_db()
    usuarios = db['usuarios']
    res = usuarios.delete_one({'_id': ObjectId(user_id)})
    if res.deleted_count == 1:
        return jsonify({'message': 'Usuario eliminado'}), 200
    return jsonify({'error': 'Usuario no encontrado'}), 404

@app.route('/api/users/<user_id>/role', methods=['PUT'])
@require_auth('administrador')
def update_user_role(user_id):
    if not request.is_json:
        return jsonify({'error': 'Content-Type must be application/json'}), 415
    role = request.get_json().get('role')
    if role not in ['administrador', 'usuario']:
        return jsonify({'error': 'Rol inválido'}), 400
    db = get_db()
    usuarios = db['usuarios']
    res = usuarios.update_one({'_id': ObjectId(user_id)}, {'$set': {'role': role}})
    if res.matched_count == 0:
        return jsonify({'error': 'Usuario no encontrado'}), 404
    return jsonify({'message': 'Rol actualizado', 'role': role}), 200

@app.route('/api/users/<user_id>', methods=['PUT'])
@require_auth('administrador')
def update_user(user_id):
    """Actualizar datos de un usuario (nombre, usuario, password).
    El email no se modifica en esta operación según requerimiento.
    """
    if not request.is_json:
        return jsonify({'error': 'Content-Type must be application/json'}), 415
    try:
        oid = ObjectId(user_id)
    except InvalidId:
        return jsonify({'error': 'ID de usuario inválido'}), 400

    data = request.get_json() or {}
    nombre = (data.get('nombre') or '').strip()
    usuario = (data.get('usuario') or '').strip()
    password = data.get('password') or ''

    # Validaciones básicas
    updates = {}
    if nombre:
        if len(nombre) < 2 or len(nombre) > 80:
            return jsonify({'error': 'El nombre debe tener entre 2 y 80 caracteres'}), 400
        updates['nombre'] = nombre
    if usuario:
        if not USERNAME_RE.match(usuario):
            return jsonify({'error': 'Usuario inválido: use 3-20 caracteres alfanuméricos (._-)'}), 400
        updates['usuario'] = usuario
    if password:
        if len(password) < 8 or not re.search(r'[A-Za-z]', password) or not re.search(r'\d', password):
            return jsonify({'error': 'La contraseña debe tener al menos 8 caracteres, letras y números'}), 400
        updates['password'] = generate_password_hash(password)

    if not updates:
        return jsonify({'error': 'No hay campos válidos para actualizar'}), 400

    db = get_db()
    usuarios = db['usuarios']

    # Si se cambia el usuario, asegurar unicidad
    if 'usuario' in updates:
        exists = usuarios.find_one({'usuario': updates['usuario'], '_id': {'$ne': oid}})
        if exists:
            return jsonify({'error': 'El nombre de usuario ya está registrado'}), 409

    res = usuarios.update_one({'_id': oid}, {'$set': updates})
    if res.matched_count == 0:
        return jsonify({'error': 'Usuario no encontrado'}), 404

    user = usuarios.find_one({'_id': oid})
    return jsonify({'message': 'Usuario actualizado', 'user': {
        '_id': str(user['_id']),
        'nombre': user['nombre'],
        'usuario': user['usuario'],
        'email': user['email'],
        'role': user.get('role', 'usuario')
    }}), 200

@app.route('/api/gastos', methods=['GET', 'POST'])
@require_auth()
def manejar_gastos():
    db = get_db()
    gastos_collection = db["gastos"]  

    if request.method == 'POST':
        if not request.is_json:
            return jsonify({'error': 'Content-Type must be application/json'}), 415

        try:
            data = request.get_json()
            ok, msg = validate_gasto_payload(data)
            if not ok:
                return jsonify({'error': msg}), 400
            descripcion = data.get('descripcion').strip()
            precio = float(data.get('precio'))
            cantidad = float(data.get('cantidad'))

            total = precio * cantidad
            fecha = datetime.now().isoformat()
            
            gasto = {
                "descripcion": descripcion, 
                "precio": precio,
                "cantidad": cantidad,
                "total": total,
                "fecha": fecha,
                "usuario_id": g.current_user['sub']
            }
            resultado = gastos_collection.insert_one(gasto)  

            gasto['_id'] = str(resultado.inserted_id)
            return jsonify(serialize_gasto(gasto)), 201

        except Exception as e:
            return jsonify({'error': str(e)}), 400

    # GET method
    # Sólo gastos del usuario
    gastos = list(gastos_collection.find({"usuario_id": g.current_user['sub']}))
    gastos_serializados = [serialize_gasto(g) for g in gastos]
    return jsonify(gastos_serializados)

@app.route('/api/gastos/<gasto_id>', methods=['DELETE'])
@require_auth()
def eliminar_gasto(gasto_id):
    db = get_db()
    gastos_collection = db["gastos"]
    
    try:
        try:
            filtro = {"_id": ObjectId(gasto_id)}
        except InvalidId:
            return jsonify({"error": "ID de gasto inválido"}), 400
        if g.current_user.get('role') != 'administrador':
            filtro['usuario_id'] = g.current_user['sub']
        resultado = gastos_collection.delete_one(filtro)
        if resultado.deleted_count == 1:
            return jsonify({"message": "Gasto eliminado correctamente"}), 200
        else:
            return jsonify({"error": "Gasto no encontrado"}), 404
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.route('/api/gastos/<gasto_id>', methods=['PUT'])
@require_auth()
def actualizar_gasto(gasto_id):
    db = get_db()
    gastos_collection = db["gastos"]

    if not request.is_json:
        return jsonify({'error': 'Content-Type must be application/json'}), 415

    try:
        try:
            oid = ObjectId(gasto_id)
        except InvalidId:
            return jsonify({'error': 'ID de gasto inválido'}), 400

        data = request.get_json()
        # Reutilizamos validación completa para asegurar campos presentes
        ok, msg = validate_gasto_payload(data)
        if not ok:
            return jsonify({'error': msg}), 400

        descripcion = data.get('descripcion').strip()
        precio = float(data.get('precio'))
        cantidad = float(data.get('cantidad'))

        updates = {
            'descripcion': descripcion,
            'precio': precio,
            'cantidad': cantidad,
            'total': precio * cantidad,
        }

        filtro = {'_id': oid}
        # Usuarios normales solo pueden modificar sus propios gastos
        if g.current_user.get('role') != 'administrador':
            filtro['usuario_id'] = g.current_user['sub']

        res = gastos_collection.update_one(filtro, {'$set': updates})
        if res.matched_count == 0:
            return jsonify({'error': 'Gasto no encontrado'}), 404

        gasto_actualizado = gastos_collection.find_one({'_id': oid})
        return jsonify(serialize_gasto(gasto_actualizado)), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/gastos/por-mes/<int:year>/<int:month>', methods=['GET'])
@require_auth()
def gastos_por_mes(year, month):
    # Validación básica de rangos
    if year < 2000 or year > 2100:
        return jsonify({'error': 'Año fuera de rango (2000-2100)'}), 400
    if month < 1 or month > 12:
        return jsonify({'error': 'Mes inválido (1-12)'}), 400
    db = get_db()
    gastos_collection = db["gastos"]
    
    try:
        # Crear fechas de inicio y fin del mes
        fecha_inicio = datetime(year, month, 1).isoformat()
        if month == 12:
            fecha_fin = datetime(year + 1, 1, 1).isoformat()
        else:
            fecha_fin = datetime(year, month + 1, 1).isoformat()
        
        # Buscar gastos en el rango de fechas
        gastos = list(gastos_collection.find({
            "fecha": {"$gte": fecha_inicio, "$lt": fecha_fin},
            "usuario_id": g.current_user['sub']
        }))
        
        gastos_serializados = [serialize_gasto(g) for g in gastos]
        total_mes = sum(gasto["total"] for gasto in gastos_serializados)
        
        return jsonify({
            "gastos": gastos_serializados,
            "total": total_mes,
            "mes": month,
            "año": year
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 400

@app.errorhandler(404)
def not_found(e):
    return jsonify({'error': 'Route not found'}), 404

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
