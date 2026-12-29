#!/usr/bin/env python3
"""
Script para generar datos de prueba para las métricas nacionales
Simula eventos y participantes del año 2025
"""

from pymongo import MongoClient
from datetime import datetime, timedelta
import random
import string
from config import config

# Configurar conexión a MongoDB
client = MongoClient(config.MONGO_URI)
db = client['certi_css']
collection_eventos = db['eventos']
collection_participantes = db['participantes']

def generate_nanoid(cedula, codigo_evento):
    """Genera un nanoid simple para pruebas"""
    combined = f"{cedula}{codigo_evento}"
    return ''.join(random.choices(string.ascii_letters + string.digits, k=8))

def generate_test_events():
    """Genera eventos de prueba para 2025"""
    eventos_test = []
    
    # Tipos de eventos
    tipos = ["Congreso", "Simposio", "Taller", "Conferencia", "Curso"]
    modalidades = ["Presencial", "Virtual", "Híbrida"]
    categorias = ["Medicina Interna", "Cirugía", "Pediatría", "Ginecología", "Cardiología"]
    
    for i in range(50):  # 50 eventos de prueba
        # Fecha aleatoria en 2025
        start_date = datetime(2025, 1, 1)
        end_date = datetime(2025, 12, 31)
        random_date = start_date + timedelta(
            days=random.randint(0, (end_date - start_date).days)
        )
        
        evento = {
            "codigo": f"TEST{i+1:03d}",
            "nombre": f"Evento de Prueba {i+1}",
            "tipo": random.choice(tipos),
            "modalidad": random.choice(modalidades),
            "categoria": random.choice(categorias),
            "fecha_inicio": random_date,
            "fecha_fin": random_date + timedelta(days=random.randint(1, 3)),
            "estado_evento": "publicado",
            "registro_abierto": False,
            "autor": "test_user"
        }
        eventos_test.append(evento)
    
    return eventos_test

def generate_test_participants(eventos):
    """Genera participantes de prueba"""
    participantes_test = []
    
    # Perfiles profesionales
    perfiles = [
        "Médico General", "Médico Especialista", "Enfermero/a", 
        "Técnico en Salud", "Administrador", "Otro"
    ]
    
    # Regiones de Panamá
    regiones = [
        "Panamá", "Panamá Oeste", "Coclé", "Colón", "Chiriquí", 
        "Veraguas", "Los Santos", "Herrera", "Darién", "Azuero"
    ]
    
    # Generar cédulas de prueba
    cedulas_base = []
    for i in range(2000):  # 2000 personas únicas
        cedula = f"8-{random.randint(100, 999)}-{random.randint(1000, 9999)}"
        cedulas_base.append(cedula)
    
    # Para cada evento, generar participantes
    for evento in eventos:
        num_participantes = random.randint(50, 200)  # Entre 50 y 200 participantes por evento
        
        # Seleccionar participantes aleatorios
        participantes_evento = random.sample(cedulas_base, min(num_participantes, len(cedulas_base)))
        
        for j, cedula in enumerate(participantes_evento):
            participante = {
                "nombres": f"Nombre{j+1}",
                "apellidos": f"Apellido{j+1}",
                "cedula": cedula,
                "rol": "participante",
                "perfil": random.choice(perfiles),
                "region": random.choice(regiones),
                "unidad": f"Unidad {random.randint(1, 50)}",
                "codigo_evento": evento["codigo"],
                "nanoid": generate_nanoid(cedula, evento["codigo"]),
                "timestamp": evento["fecha_inicio"],
                "indice_registro": evento["fecha_inicio"].strftime('%Y%m%d'),
                "tipo_evento": evento["modalidad"]
            }
            participantes_test.append(participante)
        
        # Agregar algunos ponentes
        num_ponentes = random.randint(3, 10)
        for k in range(num_ponentes):
            cedula_ponente = f"8-{random.randint(100, 999)}-{random.randint(1000, 9999)}"
            ponente = {
                "nombres": f"Ponente{k+1}",
                "apellidos": f"Apellido{k+1}",
                "cedula": cedula_ponente,
                "rol": "ponente",
                "perfil": random.choice(perfiles),
                "region": random.choice(regiones),
                "unidad": f"Unidad {random.randint(1, 50)}",
                "codigo_evento": evento["codigo"],
                "titulo_ponencia": f"Ponencia de Prueba {k+1}",
                "nanoid": generate_nanoid(cedula_ponente, evento["codigo"]),
                "timestamp": evento["fecha_inicio"],
                "indice_registro": evento["fecha_inicio"].strftime('%Y%m%d'),
                "tipo_evento": evento["modalidad"]
            }
            participantes_test.append(ponente)
    
    return participantes_test

def main():
    print("🚀 Generando datos de prueba para métricas nacionales...")
    
    # Limpiar datos existentes de prueba
    print("🧹 Limpiando datos de prueba anteriores...")
    collection_eventos.delete_many({"codigo": {"$regex": "^TEST"}})
    collection_participantes.delete_many({"codigo_evento": {"$regex": "^TEST"}})
    
    # Generar eventos
    print("📅 Generando eventos de prueba...")
    eventos = generate_test_events()
    collection_eventos.insert_many(eventos)
    print(f"✅ {len(eventos)} eventos creados")
    
    # Generar participantes
    print("👥 Generando participantes de prueba...")
    participantes = generate_test_participants(eventos)
    collection_participantes.insert_many(participantes)
    print(f"✅ {len(participantes)} participantes creados")
    
    # Estadísticas finales
    total_eventos = collection_eventos.count_documents({"codigo": {"$regex": "^TEST"}})
    total_participantes = collection_participantes.count_documents({"codigo_evento": {"$regex": "^TEST"}})
    total_ponentes = collection_participantes.count_documents({
        "codigo_evento": {"$regex": "^TEST"}, 
        "rol": "ponente"
    })
    
    print("\n📊 RESUMEN DE DATOS GENERADOS:")
    print(f"   • Eventos: {total_eventos}")
    print(f"   • Participantes: {total_participantes}")
    print(f"   • Ponentes: {total_ponentes}")
    print("\n🎉 ¡Datos de prueba generados exitosamente!")
    print("   Ahora puedes probar las métricas nacionales en: /tablero/metricas/nacional")

if __name__ == "__main__":
    main()