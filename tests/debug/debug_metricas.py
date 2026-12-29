#!/usr/bin/env python3
"""
Script de diagnóstico para las métricas nacionales
Ayuda a identificar por qué los datos aparecen en 0
"""

from pymongo import MongoClient
from datetime import datetime
import os

# Configuración de MongoDB (usar la misma que en config.py)
MONGO_URI = os.getenv('MONGO_URI', 'mongodb://localhost:27017/')
client = MongoClient(MONGO_URI)
db = client['certi_css']

collection_eventos = db['eventos']
collection_participantes = db['participantes']

def diagnosticar_datos():
    print("=== DIAGNÓSTICO DE MÉTRICAS NACIONALES ===\n")
    
    # 1. Verificar conexión a MongoDB
    try:
        client.admin.command('ping')
        print("✅ Conexión a MongoDB exitosa")
    except Exception as e:
        print(f"❌ Error de conexión a MongoDB: {e}")
        return
    
    # 2. Contar documentos totales
    total_eventos = collection_eventos.count_documents({})
    total_participantes = collection_participantes.count_documents({})
    print(f"📊 Total de eventos en BD: {total_eventos}")
    print(f"📊 Total de participantes en BD: {total_participantes}\n")
    
    if total_eventos == 0:
        print("❌ No hay eventos en la base de datos")
        return
    
    # 3. Verificar eventos de 2025
    inicio_2025 = datetime(2025, 1, 1)
    fin_2025 = datetime(2025, 12, 31, 23, 59, 59)
    
    eventos_2025 = collection_eventos.count_documents({
        "fecha_inicio": {"$gte": inicio_2025, "$lte": fin_2025}
    })
    print(f"📅 Eventos con fecha_inicio en 2025: {eventos_2025}")
    
    # 4. Verificar eventos válidos (sin sesiones docentes ni borradores)
    filtro_eventos_validos = {
        "fecha_inicio": {"$gte": inicio_2025, "$lte": fin_2025},
        "tipo": {"$ne": "Sesión Docente"},
        "estado_evento": {"$ne": "borrador"}
    }
    
    eventos_validos = collection_eventos.count_documents(filtro_eventos_validos)
    print(f"✅ Eventos válidos para métricas 2025: {eventos_validos}")
    
    # 5. Mostrar algunos eventos de ejemplo
    print("\n=== EVENTOS DE EJEMPLO ===")
    eventos_muestra = list(collection_eventos.find({}).limit(3))
    for i, evento in enumerate(eventos_muestra, 1):
        print(f"Evento {i}:")
        print(f"  - Código: {evento.get('codigo', 'N/A')}")
        print(f"  - Nombre: {evento.get('nombre', 'N/A')}")
        print(f"  - Fecha inicio: {evento.get('fecha_inicio', 'N/A')}")
        print(f"  - Tipo: {evento.get('tipo', 'N/A')}")
        print(f"  - Estado: {evento.get('estado_evento', 'N/A')}")
        print()
    
    # 6. Verificar tipos de datos de fecha_inicio
    print("=== TIPOS DE FECHA_INICIO ===")
    pipeline_tipos = [
        {"$project": {
            "codigo": 1,
            "fecha_inicio": 1,
            "tipo_fecha": {"$type": "$fecha_inicio"}
        }},
        {"$group": {
            "_id": "$tipo_fecha",
            "count": {"$sum": 1},
            "ejemplos": {"$push": {"codigo": "$codigo", "fecha": "$fecha_inicio"}}
        }},
        {"$limit": 5}
    ]
    
    tipos_fecha = list(collection_eventos.aggregate(pipeline_tipos))
    for tipo in tipos_fecha:
        print(f"Tipo {tipo['_id']}: {tipo['count']} eventos")
        if tipo['ejemplos']:
            ejemplo = tipo['ejemplos'][0]
            print(f"  Ejemplo: {ejemplo['codigo']} - {ejemplo['fecha']}")
    
    # 7. Si hay eventos válidos, verificar participantes
    if eventos_validos > 0:
        print(f"\n=== PARTICIPANTES DE EVENTOS VÁLIDOS ===")
        
        # Obtener códigos de eventos válidos
        eventos_validos_docs = list(collection_eventos.find(filtro_eventos_validos, {"codigo": 1}))
        codigos_eventos = [evento["codigo"] for evento in eventos_validos_docs]
        
        print(f"Códigos de eventos válidos: {codigos_eventos[:5]}...")  # Mostrar solo los primeros 5
        
        # Contar participantes por rol
        participantes_totales = collection_participantes.count_documents({
            "codigo_evento": {"$in": codigos_eventos}
        })
        
        participantes_rol = collection_participantes.count_documents({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "participante"
        })
        
        ponentes = collection_participantes.count_documents({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "ponente"
        })
        
        print(f"Total participantes en eventos válidos: {participantes_totales}")
        print(f"Participantes con rol 'participante': {participantes_rol}")
        print(f"Participantes con rol 'ponente': {ponentes}")
        
        # Verificar participantes únicos
        pipeline_unique = [
            {"$match": {
                "codigo_evento": {"$in": codigos_eventos},
                "rol": "participante"
            }},
            {"$group": {"_id": "$cedula"}},
            {"$count": "unique_count"}
        ]
        
        unique_result = list(collection_participantes.aggregate(pipeline_unique))
        unique_participants = unique_result[0]["unique_count"] if unique_result else 0
        print(f"Participantes únicos (por cédula): {unique_participants}")
        
        # Verificar ponencias
        ponencias = collection_participantes.count_documents({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "ponente",
            "titulo_ponencia": {"$exists": True, "$ne": ""}
        })
        print(f"Ponencias con título: {ponencias}")
    
    print("\n=== FIN DEL DIAGNÓSTICO ===")

if __name__ == "__main__":
    diagnosticar_datos()