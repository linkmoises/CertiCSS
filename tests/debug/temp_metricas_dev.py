#!/usr/bin/env python3
"""
Funciones temporales de métricas para desarrollo
Estas funciones pueden agregarse temporalmente a app.py para desarrollo local
"""

def get_national_statistics_dev():
    """
    Versión de desarrollo - obtiene estadísticas de cualquier año
    """
    # Filtros para eventos válidos (sin restricción de año)
    filtro_eventos = {
        "tipo": {"$ne": "Sesión Docente"},
        "estado_evento": {"$ne": "borrador"}
    }
    
    try:
        # Obtener códigos de eventos válidos
        eventos_validos = list(collection_eventos.find(filtro_eventos, {"codigo": 1}))
        codigos_eventos = [evento["codigo"] for evento in eventos_validos]
        
        if not codigos_eventos:
            return {
                "total_registrations": 0,
                "unique_participants": 0,
                "total_presentations": 0,
                "year": "DEV"
            }
        
        # Contar total de registros (participantes)
        total_registrations = collection_participantes.count_documents({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "participante"
        })
        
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
        
        # Contar total de ponencias
        total_presentations = collection_participantes.count_documents({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "ponente",
            "titulo_ponencia": {"$exists": True, "$ne": ""}
        })
        
        return {
            "total_registrations": total_registrations,
            "unique_participants": unique_participants,
            "total_presentations": total_presentations,
            "year": "DEV"
        }
        
    except Exception as e:
        print(f"Error al obtener estadísticas de desarrollo: {e}")
        return {
            "total_registrations": 0,
            "unique_participants": 0,
            "total_presentations": 0,
            "year": "DEV"
        }

def get_national_participants_dev():
    """Versión de desarrollo - obtiene participantes de cualquier año"""
    filtro_eventos = {
        "tipo": {"$ne": "Sesión Docente"},
        "estado_evento": {"$ne": "borrador"}
    }
    
    try:
        eventos_validos = list(collection_eventos.find(filtro_eventos, {"codigo": 1}))
        codigos_eventos = [evento["codigo"] for evento in eventos_validos]
        
        if not codigos_eventos:
            return []
        
        participantes = list(collection_participantes.find({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "participante"
        }))
        
        return participantes
        
    except Exception as e:
        print(f"Error al obtener participantes de desarrollo: {e}")
        return []

def get_national_events_dev():
    """Versión de desarrollo - obtiene eventos de cualquier año"""
    filtro_eventos = {
        "tipo": {"$ne": "Sesión Docente"},
        "estado_evento": {"$ne": "borrador"} 
    }
    
    try:
        eventos = list(collection_eventos.find(filtro_eventos))
        return eventos
        
    except Exception as e:
        print(f"Error al obtener eventos de desarrollo: {e}")
        return []

# Instrucciones para usar estas funciones:
print("""
INSTRUCCIONES PARA USAR ESTAS FUNCIONES EN DESARROLLO:

1. Copia estas funciones al final de app.py (antes de las rutas)

2. Modifica temporalmente la función tablero_metricas_nacional() para usar las versiones _dev:

@app.route('/tablero/metricas/nacional')
@login_required
def tablero_metricas_nacional():
    try:
        # VERSIÓN DE DESARROLLO - usar funciones _dev
        estadisticas = get_national_statistics_dev()
        participantes = get_national_participants_dev()
        eventos = get_national_events_dev()
        
        # El resto del código permanece igual...
        grafica_perfil = generar_grafica_perfil(participantes, "Desarrollo - Todos los años")
        # etc...
        
    except Exception as e:
        # manejo de errores...

3. Recuerda revertir estos cambios antes de subir a producción
""")