#!/usr/bin/env python3
"""
Script de debug para métricas nacionales - incluye todos los años
"""

from pymongo import MongoClient
from datetime import datetime
from config import config

# Configurar conexión a MongoDB
client = MongoClient(config.MONGO_URI)
db = client['certi_css']
collection_eventos = db['eventos']
collection_participantes = db['participantes']

def get_all_statistics():
    """
    Obtiene estadísticas de todos los años (no solo 2025)
    """
    # Filtros para eventos válidos (sin restricción de año)
    filtro_eventos = {
        "tipo": {"$ne": "Sesión Docente"},
        "estado_evento": {"$ne": "borrador"}
    }
    
    try:
        print("🔍 Buscando eventos válidos...")
        
        # Obtener códigos de eventos válidos
        eventos_validos = list(collection_eventos.find(filtro_eventos, {"codigo": 1, "fecha_inicio": 1, "nombre": 1}))
        codigos_eventos = [evento["codigo"] for evento in eventos_validos]
        
        print(f"📅 Eventos encontrados: {len(eventos_validos)}")
        
        if eventos_validos:
            print("📋 Primeros 5 eventos:")
            for evento in eventos_validos[:5]:
                fecha = evento.get("fecha_inicio", "Sin fecha")
                print(f"   • {evento['codigo']}: {evento.get('nombre', 'Sin nombre')} ({fecha})")
        
        if not codigos_eventos:
            print("❌ No se encontraron eventos válidos")
            return {
                "total_registrations": 0,
                "unique_participants": 0,
                "total_presentations": 0,
                "events_found": 0
            }
        
        print(f"\n👥 Buscando participantes en {len(codigos_eventos)} eventos...")
        
        # Contar total de registros (participantes)
        total_registrations = collection_participantes.count_documents({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "participante"
        })
        
        print(f"📊 Total de registros: {total_registrations}")
        
        # Contar participantes únicos por cédula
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
        
        print(f"👤 Participantes únicos: {unique_participants}")
        
        # Contar total de ponencias (presentaciones)
        total_presentations = collection_participantes.count_documents({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "ponente",
            "titulo_ponencia": {"$exists": True, "$ne": ""}
        })
        
        print(f"🎤 Total de ponencias: {total_presentations}")
        
        return {
            "total_registrations": total_registrations,
            "unique_participants": unique_participants,
            "total_presentations": total_presentations,
            "events_found": len(eventos_validos)
        }
        
    except Exception as e:
        print(f"❌ Error al obtener estadísticas: {e}")
        return {
            "total_registrations": 0,
            "unique_participants": 0,
            "total_presentations": 0,
            "events_found": 0
        }

def analyze_data_distribution():
    """Analiza la distribución de datos por año"""
    try:
        print("\n📈 ANÁLISIS DE DISTRIBUCIÓN POR AÑO:")
        
        # Obtener eventos agrupados por año
        pipeline_years = [
            {"$match": {
                "tipo": {"$ne": "Sesión Docente"},
                "estado_evento": {"$ne": "borrador"},
                "fecha_inicio": {"$exists": True}
            }},
            {"$group": {
                "_id": {"$year": "$fecha_inicio"},
                "count": {"$sum": 1}
            }},
            {"$sort": {"_id": 1}}
        ]
        
        years_result = list(collection_eventos.aggregate(pipeline_years))
        
        if years_result:
            for year_data in years_result:
                year = year_data["_id"]
                count = year_data["count"]
                print(f"   • {year}: {count} eventos")
        else:
            print("   No se encontraron eventos con fechas válidas")
            
    except Exception as e:
        print(f"❌ Error en análisis de años: {e}")

def main():
    print("=== DIAGNÓSTICO COMPLETO DE MÉTRICAS (TODOS LOS AÑOS) ===")
    
    # Verificar conexión
    try:
        client.admin.command('ping')
        print("✅ Conexión a MongoDB exitosa")
    except Exception as e:
        print(f"❌ Error de conexión a MongoDB: {e}")
        return
    
    # Contar totales en BD
    total_eventos_bd = collection_eventos.count_documents({})
    total_participantes_bd = collection_participantes.count_documents({})
    
    print(f"📊 Total de eventos en BD: {total_eventos_bd}")
    print(f"📊 Total de participantes en BD: {total_participantes_bd}")
    
    if total_eventos_bd == 0:
        print("❌ No hay eventos en la base de datos")
        print("💡 Opciones:")
        print("   1. Ejecutar 'python generate_test_data.py' para crear datos de prueba")
        print("   2. Importar datos desde producción")
        print("   3. Modificar las funciones para trabajar sin restricción de año")
        return
    
    # Analizar distribución por años
    analyze_data_distribution()
    
    # Obtener estadísticas generales
    print("\n📊 ESTADÍSTICAS GENERALES:")
    stats = get_all_statistics()
    
    print(f"\n🎯 RESUMEN:")
    print(f"   • Eventos válidos encontrados: {stats['events_found']}")
    print(f"   • Total de registros: {stats['total_registrations']}")
    print(f"   • Participantes únicos: {stats['unique_participants']}")
    print(f"   • Total de ponencias: {stats['total_presentations']}")

if __name__ == "__main__":
    main()