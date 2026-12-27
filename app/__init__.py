from flask import Flask, render_template, abort
from flask_login import current_user
from pymongo import MongoClient
from config import config
from datetime import datetime
from app.unidades_data import REGION_LABEL
from app.helpers import etiqueta_rol
# from app.auth import token_required
# from flask_login import login_required, current_user

# Inicializar Flask
app = Flask(__name__)
app.config.from_object(config)                  # importado de config.py

# Filtro personalizado para formatear fechas
def format_date(value, format='%d/%m/%y'):
    if not value:
        return ''
    if isinstance(value, str):
        try:
            # Intentar convertir de string a datetime
            value = datetime.strptime(value, '%Y-%m-%d')
        except (ValueError, TypeError):
            return value
    try:
        return value.strftime(format)
    except (AttributeError, ValueError):
        return value

# Registrar el filtro en la aplicación
app.jinja_env.filters['date'] = format_date                  # importado de config.py

# Texto enriquecido de la mensajería
from app.rich_text import sanitizar_html
app.jinja_env.filters['rich_text'] = sanitizar_html

app.jinja_env.globals['REGION_LABEL'] = REGION_LABEL
# Espejo para el objeto Flask de este paquete, que usan las pruebas; la app
# realmente servida se crea en app.py y registra el global allí.
app.jinja_env.globals['etiqueta_rol'] = etiqueta_rol

# Configuración de MongoDB
client = MongoClient(config.MONGO_URI)          # importado de config.py
db = client['certi_css']                         # importado de config.py

# Inicializar las colecciones
collection_eventos = db['eventos']              # importado de config.py
collection_usuarios = db['usuarios']            # importado de config.py
collection_participantes = db['participantes']  # importado de config.py
collection_eva = db['eva']
collection_progreso = db['progreso']
collection_tokens = db['tokens']
collection_qbanks = db['qbanks']
collection_qbanks_data = db['qbanks_data']
collection_exam_results = db['exam_results']
collection_tarea_entregas = db['tarea_entregas']
collection_nube = db['nube_archivos']
collection_unidades = db['unidades']
collection_renombramientos = db['renombramientos']
collection_posters = db['posters']
collection_evaluaciones_poster = db['evaluaciones_poster']
collection_certificados_externos = db['certificados_externos']
collection_mensajes = db['mensajes']
collection_listas_mensajes = db['listas_mensajes']
collection_paginas = db['paginas']
collection_posts = db['posts']
collection_categorias = db['categorias']
collection_convocatorias = db['convocatorias']
collection_multimedia = db['multimedia']

# Exportar variables necesarias
BASE_URL = config.BASE_URL                      # importado de config.py


@app.context_processor
def injectar_unidades():
    resultado = {
        'unidades_por_region': {},
        'unidades_por_region_usuario': {},
        'unidades_jerarquizadas': {},
    }
    try:
        from app.unidades_data import (
            unidades_por_region,
            unidades_por_region_usuario,
            opciones_jerarquizadas_por_region,
        )
    except Exception:
        return resultado
    try:
        resultado['unidades_por_region'] = unidades_por_region()
    except Exception:
        pass
    try:
        resultado['unidades_por_region_usuario'] = unidades_por_region_usuario()
    except Exception:
        pass
    try:
        resultado['unidades_jerarquizadas'] = opciones_jerarquizadas_por_region()
    except Exception:
        pass
    return resultado


def listar_participantes(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)

    cedula_usuario = str(getattr(current_user, "cedula", "") or "").strip()
    es_coorganizador = bool(collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": cedula_usuario,
        "rol": {"$in": ["organizador", "coorganizador"]}
    })) if cedula_usuario else False

    puede_editar = bool(
        current_user.rol == 'administrador' or
        current_user.rol == 'denadoi' or
        (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))) or
        es_coorganizador
    )

    role_order = {"organizador": 0, "coorganizador": 1, "ponente": 2, "tallerista": 2, "instructor": 2, "participante": 3}

    if evento.get('evento_padre'):
        eventos_hijos = list(collection_eventos.find({
            "codigo": {"$in": evento.get('eventos_hijos', [])}
        }).sort("fecha_inicio", 1))

        codigos_hijos = [h['codigo'] for h in eventos_hijos]
        todos_participantes = list(collection_participantes.find({
            "codigo_evento": {"$in": codigos_hijos},
            "rol": "participante"
        }))

        participantes_unicos = {}
        for p in todos_participantes:
            cedula = p['cedula']
            if cedula not in participantes_unicos:
                participantes_unicos[cedula] = {
                    'nombres': p['nombres'],
                    'apellidos': p['apellidos'],
                    'cedula': cedula,
                    'asistencia': {codigo: False for codigo in codigos_hijos},
                    'horas_asistidas': 0
                }
            participantes_unicos[cedula]['asistencia'][p['codigo_evento']] = True

        for cedula, data in participantes_unicos.items():
            for hijo in eventos_hijos:
                if data['asistencia'][hijo['codigo']]:
                    data['horas_asistidas'] += int(hijo.get('carga_horaria', 0))

        participantes_list = sorted(participantes_unicos.values(), key=lambda x: x['apellidos'])

        return render_template('participantes.html',
                               evento=evento,
                               participantes=participantes_list,
                               nombre_evento=evento['nombre'],
                               total_participantes=len(participantes_list),
                               total_ponentes=0,
                               codigo_evento=codigo_evento,
                               puede_editar=puede_editar,
                               es_organizador=es_coorganizador,
                               evento_padre=True,
                               eventos_hijos=eventos_hijos)

    participantes = list(collection_participantes.find(
        {"codigo_evento": codigo_evento}
    ))

    for participante in participantes:
        if isinstance(participante.get('timestamp'), str):
            try:
                participante['timestamp'] = datetime.fromisoformat(participante['timestamp'].replace('Z', '+00:00'))
            except (ValueError, AttributeError):
                participante['timestamp'] = datetime.now()

    def sort_key(p):
        fecha = p.get("fecha_evento")
        if not fecha:
            ts = p.get("timestamp")
            fecha = ts.strftime('%Y-%m-%d') if isinstance(ts, datetime) else (ts or "")
        return (role_order.get(p.get("rol", "participante"), 3), fecha)

    participantes.sort(key=sort_key)

    total_participantes = len([p for p in participantes if p.get('rol') == 'participante'])
    total_ponentes = len([p for p in participantes if p.get('rol') in ('ponente', 'tallerista', 'instructor')])

    return render_template('participantes.html',
                           evento=evento,
                           participantes=participantes,
                           nombre_evento=evento['nombre'],
                           total_participantes=total_participantes,
                           total_ponentes=total_ponentes,
                           codigo_evento=codigo_evento,
                           puede_editar=puede_editar,
                           es_organizador=es_coorganizador,
                           evento_padre=False,
                           eventos_hijos=[])