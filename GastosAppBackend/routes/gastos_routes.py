from flask import Blueprint, request, jsonify
from bson import ObjectId
from db import get_db
from models.gasto_model import serialize_gasto

gastos_bp = Blueprint("gastos_bp", __name__)
db = get_db()

@gastos_bp.route("/gastos", methods=["GET"])
def obtener_gastos():
    gastos = list(db.gastos.find())
    return jsonify([serialize_gasto(g) for g in gastos])

@gastos_bp.route("/gastos", methods=["POST"])
def agregar_gasto():
    data = request.get_json()
    descripcion = data.get("descripcion")
    monto = data.get("monto")

    if not descripcion or monto is None:
        return jsonify({"error": "Faltan campos"}), 400

    nuevo = {"descripcion": descripcion, "monto": float(monto)}
    resultado = db.gastos.insert_one(nuevo)
    nuevo["_id"] = str(resultado.inserted_id)
    return jsonify(nuevo), 201

@gastos_bp.route("/gastos/<id>", methods=["DELETE"])
def eliminar_gasto(id):
    resultado = db.gastos.delete_one({"_id": ObjectId(id)})
    if resultado.deleted_count == 1:
        return jsonify({"message": "Gasto eliminado"})
    else:
        return jsonify({"error": "No encontrado"}), 404
