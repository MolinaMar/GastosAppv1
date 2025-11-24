from datetime import datetime

def serialize_gasto(gasto):
    return {
        "_id": str(gasto["_id"]),
        "descripcion": gasto["descripcion"],
        "precio": gasto["precio"],
        "cantidad": gasto["cantidad"],
        "total": gasto.get("total", gasto["precio"] * gasto["cantidad"]),
        "fecha": gasto.get("fecha", datetime.now().isoformat()),
        "usuario_id": gasto.get("usuario_id")
    }
