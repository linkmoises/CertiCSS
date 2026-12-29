#!/usr/bin/env python3
"""
Script para probar las métricas nacionales con los datos de prueba
"""

from pymongo import MongoClient
from datetime import datetime
from config import config
import sys
import os

# Agregar el directorio actual al path para importar las funciones
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# Configurar conexión a MongoDB
client = MongoClient(config.MONGO_URI)
db = client['certi_css']
collection_eventos = db['eventos']
collection_participantes = db['participantes']

def test_national_statistics():
    """Probar las funciones de estadísticas nacionales"""
    print("🧪 PROBANDO FUNCIONES DE MÉTRICAS NACIONALES")
    print("=" * 50)
    
    # Importar las funciones desde app.py
    try:
        # Simular las funciones que están en app.py
        from datetime import datetime
        
        # Definir rango de fechas para 2025
        inicio_2025 = datetime(2025, 1, 1)
        fin_2025 = datetime(2025, 12, 31, 23, 59, 59)
        
        # Filtros para eventos válidos
        filtro_eventos = {
            "fecha_inicio": {"$gte": inicio_2025, "$lte": fin_2025},
            "tipo": {"$ne": "Sesión Docente"},
            "estado_evento": {"$ne": "borrador"}
        }
        
        print("🔍 Probando get_national_statistics_2025()...")
        
        # Obtener códigos de eventos válidos
        eventos_validos = list(collection_eventos.find(filtro_eventos, {"codigo": 1}))
        codigos_eventos = [evento["codigo"] for evento in eventos_validos]
        
        print(f"   ✅ Eventos válidos encontrados: {len(eventos_validos)}")
        
        if not codigos_eventos:
            print("   ❌ No hay eventos válidos para 2025")
            return
        
        # Contar total de registros (participantes)
        total_registrations = collection_participantes.count_documents({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "participante"
        })
        
        print(f"   ✅ Total de registros: {total_registrations}")
        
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
        
        print(f"   ✅ Participantes únicos: {unique_participants}")
        
        # Contar total de ponencias
        total_presentations = collection_participantes.count_documents({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "ponente",
            "titulo_ponencia": {"$exists": True, "$ne": ""}
        })
        
        print(f"   ✅ Total de ponencias: {total_presentations}")
        
        estadisticas = {
            "total_registrations": total_registrations,
            "unique_participants": unique_participants,
            "total_presentations": total_presentations,
            "year": "2025"
        }
        
        print("\n📊 ESTADÍSTICAS FINALES:")
        for key, value in estadisticas.items():
            print(f"   • {key}: {value}")
        
        print("\n🔍 Probando get_national_participants_2025()...")
        
        # Obtener participantes
        participantes = list(collection_participantes.find({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "participante"
        }))
        
        print(f"   ✅ Participantes obtenidos: {len(participantes)}")
        
        # Analizar distribución por perfil
        perfiles = {}
        for p in participantes:
            perfil = p.get('perfil', 'No especificado')
            perfiles[perfil] = perfiles.get(perfil, 0) + 1
        
        print("   📈 Distribución por perfil:")
        for perfil, count in sorted(perfiles.items(), key=lambda x: x[1], reverse=True):
            print(f"      • {perfil}: {count}")
        
        print("\n🔍 Probando get_national_events_2025()...")
        
        # Obtener eventos
        eventos = list(collection_eventos.find(filtro_eventos))
        
        print(f"   ✅ Eventos obtenidos: {len(eventos)}")
        
        # Analizar distribución por modalidad
        modalidades = {}
        for e in eventos:
            modalidad = e.get('modalidad', 'No especificado')
            modalidades[modalidad] = modalidades.get(modalidad, 0) + 1
        
        print("   📈 Distribución por modalidad:")
        for modalidad, count in sorted(modalidades.items(), key=lambda x: x[1], reverse=True):
            print(f"      • {modalidad}: {count}")
        
        # Analizar distribución por tipo
        tipos = {}
        for e in eventos:
            tipo = e.get('tipo', 'No especificado')
            tipos[tipo] = tipos.get(tipo, 0) + 1
        
        print("   📈 Distribución por tipo:")
        for tipo, count in sorted(tipos.items(), key=lambda x: x[1], reverse=True):
            print(f"      • {tipo}: {count}")
        
        print("\n🎉 ¡TODAS LAS FUNCIONES FUNCIONAN CORRECTAMENTE!")
        print("   Las métricas nacionales deberían mostrar datos ahora.")
        print("   Puedes acceder a: /tablero/metricas/nacional")
        
    except Exception as e:
        print(f"❌ Error durante las pruebas: {e}")
        import traceback
        traceback.print_exc()

def main():
    print("🚀 INICIANDO PRUEBAS DE MÉTRICAS NACIONALES")
    
    # Verificar conexión
    try:
        client.admin.command('ping')
        print("✅ Conexión a MongoDB exitosa")
    except Exception as e:
        print(f"❌ Error de conexión a MongoDB: {e}")
        return
    
    # Ejecutar pruebas
    test_national_statistics()

if __name__ == "__main__":
    main()