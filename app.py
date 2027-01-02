from flask import Flask, jsonify, request, render_template, redirect, url_for, flash, session, abort, send_from_directory, Response
from flask_login import LoginManager, login_user, UserMixin, logout_user, current_user, login_required
from pymongo import MongoClient
from flask_pymongo import PyMongo
from bson.objectid import ObjectId
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from datetime import datetime, timedelta
from PIL import Image
from markupsafe import Markup
from config import config
import os
import random
import string
import hashlib
import base64
from io import BytesIO, StringIO
import csv
from enum import Enum
from functools import wraps
from app.helpers import generate_otp, generate_nanoid, generar_codigo_evento, obtener_codigo_unico, allowed_file, es_mes_de_la_patria
from app.template_selection import determine_template_path, parse_event_date, is_legacy_event
from app.logs import get_logger
from app.analisis import analisis_bp, puede_editar_analisis
from app.unidades_data import resolver_unidad, nombres_equivalentes, REGION_A_CSS, REGION_LABEL

# Inicializar logger
logger = get_logger()

app = Flask(__name__)

app.register_blueprint(analisis_bp)

# Filtro personalizado de fecha para plantillas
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
app.jinja_env.filters['date'] = format_date

# Etiquetas legibles de roles para plantillas (la app servida es esta)
from app.helpers import etiqueta_rol
app.jinja_env.globals['etiqueta_rol'] = etiqueta_rol

# Etiquetas legibles de región para las plantillas (renombramientos, unidades).
app.jinja_env.globals['REGION_LABEL'] = REGION_LABEL

def nl2br(text):
    if not text:
        return ''
    return text.replace('\n', '<br>')

app.jinja_env.filters['nl2br'] = nl2br

# Texto enriquecido de la mensajería: saneado también al renderizar.
from app.rich_text import sanitizar_html
app.jinja_env.filters['rich_text'] = sanitizar_html

###
### Configuraciones comunes
###
app.config.from_object(config)                              # Cargar configuraciones desde config.py

app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)  # Configurar ProxyFix para forzar https cuando se está detrás de un proxy inverso

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)     # Crear la carpeta de subida si no existe

client = MongoClient(app.config['MONGO_URI'])               # Configurar MongoDB usando la URI de la configuración

###
### Configuraciones de MongoDB
###
db = client['certi_css']
collection_eventos = db['eventos']
collection_participantes = db['participantes']
collection_usuarios = db['usuarios']
collection_preregistro = db['preregistro']
collection_eva = db['eva']
collection_tokens = db['tokens']
collection_repositorio = db['repositorio']
collection_encuestas = db['encuestas']
collection_encuestas_v2 = db['encuestas_v2']
collection_qbanks = db['qbanks']
collection_qbanks_data = db['qbanks_data']
collection_exam_results = db['exam_results']
collection_tarea_entregas = db['tarea_entregas']
collection_participantes_temporales = db['participantes_temporales']
collection_posters = db['posters']
collection_evaluaciones_poster = db['evaluaciones_poster']
collection_eventos_metadata = db['eventos_metadata']
collection_especialidades = db['especialidades']
collection_progreso = db['progreso']
collection_unidades = db['unidades']
collection_otps = db['otps']
collection_failed_attempts = db['failed_login_attempts']
collection_certificados_externos = db['certificados_externos']

###
### Auth module initialization
###
from app.auth import auth_routes_bp, init_auth_services, init_token_services, init_rate_limit_services
init_auth_services(collection_usuarios)
init_token_services(collection_tokens)
init_rate_limit_services(collection_failed_attempts)
app.register_blueprint(auth_routes_bp)

###
### Events module initialization
###
from app.events import events_bp, init_events_services
from app.events.services import enrich_event_with_authors
init_events_services(collection_eventos, collection_participantes, collection_usuarios, collection_preregistro, collection_eva, collection_eventos_metadata=collection_eventos_metadata, collection_especialidades=collection_especialidades, collection_unidades=collection_unidades)
app.register_blueprint(events_bp)

###
### Roles de usuario
###
from app.auth import UserRole, ALLOWED_USER_ROLES

###
### Variables globales personalizadas
###
@app.context_processor                                      # Variable BASE_URL
def inject_base_url():
    return dict(BASE_URL=app.config['BASE_URL'])

@app.context_processor                                      # Cinta tricolor del hero (solo en noviembre)
def inject_mes_de_la_patria():
    return dict(mes_de_la_patria=es_mes_de_la_patria())

app.jinja_env.globals['now'] = datetime.now                 # Variable now para fecha actual

def load_version():                                         # Cargar la versión una sola vez al iniciar la aplicación
    try:
        with open("version.txt", "r") as f:
            return f.read().strip()
    except FileNotFoundError:
        return "Unknown"

VERSION = load_version()                                    # Variable global con la versión

@app.context_processor
def inject_version():
    return dict(version=VERSION)

@app.context_processor                                      # Variable global UMAMI
def inject_umami():
    return dict(UMAMI_URL=app.config.get('UMAMI_URL', ''))

@app.context_processor                                      # Selects de unidades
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

PERFILES_PROFESIONALES = [
    ('', 'Seleccione el perfil profesional'),
    ('medico_general', 'Médico General - Consulta Externa'),
    ('medico_urgencias', 'Médico General - Urgencias'),
    ('medico_administrativo', 'Médico Administrativo'),
    ('medico_especialista', 'Médico Especialista'),
    ('medico_investigador', 'Médico Investigador'),
    ('medico_residente', 'Médico Residente'),
    ('medico_interno', 'Médico Interno'),
    ('odontologo', 'Odontólogo(a)'),
    ('odontologo_especialista', 'Odontólogo(a) Especialista'),
    ('odontologo_interno', 'Odontólogo interno'),
    ('tao', 'Técnico en Asistencia Odontológica'),
    ('enfermera_especialista', 'Enfermera(o) Especializada(o)'),
    ('enfermero', 'Enfermera(o)'),
    ('tecnico_enfermeria', 'Técnico en Enfermería'),
    ('asistente_clinica', 'Asistente Clínica'),
    ('laboratorista', 'Laboratorista'),
    ('tecnico_laboratorio', 'Técnico de Laboratorio'),
    ('citologo', 'Citólogos'),
    ('histotecnologo', 'Histotecnólogo'),
    ('quimico', 'Químico'),
    ('farmaceutico', 'Farmacéutico(a)'),
    ('lic_um', 'Licenciado en Urgencias Médicas y Desastres'),
    ('tum', 'Técnico en Urgencias Médicas y Desastres'),
    ('lic_rx', 'Licenciado en Radiología e Imágenes Médicas'),
    ('tec_rx', 'Técnico en Radiología e Imágenes Médicas'),
    ('lic_sso', 'Licenciado en Salud y Seguridad Ocupacional'),
    ('tec_sso', 'Técnico en Salud y Seguridad Ocupacional'),
    ('lic_tx_so', 'Licenciado en Terapia Ocupacional'),
    ('ing_so', 'Ingeniero en Salud Ocupacional'),
    ('higienista', 'Higienista'),
    ('lic_tecnologia_ortopedica', 'Licenciado en Tecnología Ortopédica'),
    ('fisioterapeuta', 'Fisioterapeuta'),
    ('terapia_respiratoria', 'Terapia Respiratoria'),
    ('fonoaudiologo', 'Fonoaudiólogo(a)'),
    ('psicologo', 'Psicólogo(a)'),
    ('nutricionista', 'Nutricionista'),
    ('trabajador_social', 'Trabajador Social'),
    ('reges', 'Registros y Estadísticas de Salud'),
    ('estudiante_salud', 'Estudiante de Ciencias de la Salud'),
    ('administrativo', 'Personal administrativo'),
    ('otro', 'Otro no listado'),
]

@app.context_processor
def inject_perfiles_profesionales():
    return dict(perfiles_profesionales=PERFILES_PROFESIONALES)

###
### Login (importado desde usuarios.py)
###
from app.auth import User, load_user, roles_required, role_required

###
### Configurar Flask-Login
###
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.user_loader(load_user)

###
### Crear índice único para evitar duplicados
###
try:
    existing_indexes = collection_participantes.index_information()
    if "cedula_1_codigo_evento_1_titulo_ponencia_1_indice_registro_1" not in existing_indexes:
        collection_participantes.drop_indexes()
        collection_participantes.create_index([("cedula", 1), ("codigo_evento", 1), ("titulo_ponencia", 1), ("indice_registro", 1)], unique=True)
        logger.info("Índice único creado en collection_participantes")
except Exception as e:
    logger.error(f"Error al crear índice en collection_participantes: {e}")

###
### Crear índices para seguimiento de completitud de encuestas (encuestas_v2)
###
try:
    existing_indexes = collection_encuestas_v2.index_information()
    
    if "cedula_evento_unique" not in existing_indexes:
        collection_encuestas_v2.create_index(
            [("cedula", 1), ("codigo_evento", 1)], 
            unique=True,
            name="cedula_evento_unique"
        )
        logger.info("Índice cedula_evento_unique creado en collection_encuestas_v2")
    
    if "codigo_evento_idx" not in existing_indexes:
        collection_encuestas_v2.create_index("codigo_evento", name="codigo_evento_idx")
        logger.info("Índice codigo_evento_idx creado en collection_encuestas_v2")
    
    if "cedula_idx" not in existing_indexes:
        collection_encuestas_v2.create_index("cedula", name="cedula_idx")
        logger.info("Índice cedula_idx creado en collection_encuestas_v2")
    
except Exception as e:
    logger.error(f"Error al crear índices para encuestas_v2: {e}")

###
### Índice único de progreso por contenido (avance secuencial LMS)
###
try:
    existing_indexes = collection_progreso.index_information()
    if "progreso_unico" not in existing_indexes:
        collection_progreso.create_index(
            [("codigo_evento", 1), ("cedula_participante", 1), ("contenido_id", 1)],
            unique=True,
            name="progreso_unico",
        )
        logger.info("Índice progreso_unico creado en collection_progreso")
except Exception as e:
    logger.error(f"Error al crear índice en collection_progreso: {e}")

###
### Índices de agregación de Métricas Dinámicas
###
try:
    from app.metricas_dinamicas import asegurar_indices
    asegurar_indices(collection_eventos, collection_participantes)
    logger.info("Índices de Métricas Dinámicas asegurados")
except Exception as e:
    logger.error(f"Error al asegurar índices de Métricas Dinámicas: {e}")

###
### Crear índice TTL para OTPs (auto-expiración en MongoDB)
###
try:
    existing_indexes = collection_otps.index_information()
    if "valid_until_1" not in existing_indexes:
        collection_otps.create_index("valid_until", expireAfterSeconds=0)
        logger.info("Índice TTL creado en collection_otps")
except Exception as e:
    logger.error(f"Error al crear índice TTL en collection_otps: {e}")

###
### OTP dinámico
###
@app.route('/get-otp/<codigo_evento>')
def get_otp(codigo_evento):
    otp_doc = collection_otps.find_one({"_id": codigo_evento})
    if otp_doc and datetime.now() < otp_doc['valid_until']:
        otp_code = otp_doc['code']
    else:
        otp_code = generate_otp()
        collection_otps.update_one(
            {"_id": codigo_evento},
            {"$set": {
                "code": otp_code,
                "valid_until": datetime.now() + timedelta(seconds=90)
            }},
            upsert=True
        )

    return jsonify(otp=otp_code)

###
###
###
@app.route('/editar_participante/<nanoid>', methods=['GET', 'POST'])
def editar_participante(nanoid):

    participante = collection_participantes.find_one({"nanoid": nanoid})

    if not participante:
        abort(404)  # Si no se encuentra el participante, devuelve un error 404

    codigo_evento = participante['codigo_evento']
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    if request.method == 'POST':
        # Obtener los datos del formulario
        nombres = request.form.get('nombres')
        apellidos = request.form.get('apellidos')
        cedula = request.form.get('cedula')
        perfil = request.form.get('perfil_profesional')
        region = request.form.get('region')
        unidad = request.form.get('unidad')

        # Actualizar el participante en la base de datos
        collection_participantes.update_one(
            {"nanoid": nanoid},
            {"$set": {
                "nombres": nombres,
                "apellidos": apellidos,
                "cedula": cedula,
                "perfil": perfil,
                'region': region,
                'unidad': unidad,
            }}
        )

        return redirect(url_for('events.listar_participantes', codigo_evento=participante['codigo_evento']))

    return render_template('editar_participante.html', participante=participante, evento=evento)

###
###
###
@app.route('/editar_ponente/<nanoid>', methods=['GET', 'POST'])
def editar_ponente(nanoid):

    ponente = collection_participantes.find_one({"nanoid": nanoid})

    if not ponente:
        abort(404)  # Si no se encuentra el participante, devuelve un error 404

    codigo_evento = ponente['codigo_evento']
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    if request.method == 'POST':
        # Obtener los datos del formulario
        nombres = request.form.get('nombres', '').strip()
        apellidos = request.form.get('apellidos', '').strip()
        cedula = request.form.get('cedula', '').strip()
        perfil = request.form.get('perfil_profesional', '').strip()
        rol = request.form.get('rol', '').strip()
        titulo_ponencia = request.form.get('titulo_ponencia', '').strip()
        fecha_evento = request.form.get('fecha_evento')

        # Prepare update data
        update_data = {
            "nombres": nombres,
            "apellidos": apellidos,
            "cedula": cedula,
            "perfil": perfil,
            "titulo_ponencia": titulo_ponencia,
        }

        if rol in ('ponente', 'tallerista', 'instructor', 'coorganizador'):
            update_data["rol"] = rol

        # Handle fecha_evento
        if fecha_evento:
            update_data["fecha_evento"] = fecha_evento
            # Update indice_registro based on the new event date
            update_data["indice_registro"] = datetime.strptime(fecha_evento, '%Y-%m-%d').strftime('%Y%m%d')
        else:
            # For single-day events, use the event start date
            fecha_inicio = parse_event_date(evento.get('fecha_inicio'))
            if fecha_inicio:
                fecha_evento = fecha_inicio.strftime('%Y-%m-%d')
                update_data["fecha_evento"] = fecha_evento
                update_data["indice_registro"] = fecha_inicio.strftime('%Y%m%d')

        # Actualizar el participante en la base de datos
        collection_participantes.update_one(
            {"nanoid": nanoid},
            {"$set": update_data}
        )

        flash("Datos del ponente actualizados exitosamente.", "success")
        return redirect(url_for('events.listar_participantes', codigo_evento=ponente['codigo_evento']))

    # Get available dates for multi-day events
    fechas_disponibles = get_event_dates(evento)

    return render_template('editar_ponente.html', 
                         ponente=ponente, 
                         evento=evento, 
                         fechas_disponibles=fechas_disponibles)

###
### Home
###
@app.route('/')
def home():
    inicio_hoy = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    fin_hoy = inicio_hoy.replace(hour=23, minute=59, second=59, microsecond=999999)
    
    # Obtener eventos futuros y eventos en curso (que incluyen hoy entre fecha_inicio y fecha_fin)
    eventos_futuros = list(collection_eventos.find({
        "$or": [
            # Eventos que empiezan hoy o en el futuro
            {"fecha_inicio": {"$gte": inicio_hoy}},
            # Eventos en curso (hoy está entre fecha_inicio y fecha_fin)
            {
                "fecha_inicio": {"$lte": fin_hoy},
                "fecha_fin": {"$gte": inicio_hoy}
            }
        ],
        "estado_evento": {"$ne": "borrador"},
        'tipo': {'$ne': 'Sesión Docente'},
        'registro_abierto': {'$ne': True}
    }))
    
    mostrar_recientes = False

    if eventos_futuros:
        # Seleccionar 3 eventos aleatorios si hay más de 3
        if len(eventos_futuros) > 3:
            import random
            eventos_a_mostrar = random.sample(eventos_futuros, 3)
        else:
            eventos_a_mostrar = eventos_futuros
    else:
        # Si no hay futuros, buscar recientes (pasados)
        mostrar_recientes = True
        # Obtener los últimos 20 eventos pasados para sacar aleatorios de ahí
        eventos_pasados = list(collection_eventos.find({
            "fecha_fin": {"$lt": inicio_hoy},
            "estado_evento": {"$ne": "borrador"},
            'tipo': {'$ne': 'Sesión Docente'},
            'registro_abierto': {'$ne': True}
        }).sort("fecha_inicio", -1).limit(20))

        if len(eventos_pasados) > 3:
            import random
            eventos_a_mostrar = random.sample(eventos_pasados, 3)
        else:
            eventos_a_mostrar = eventos_pasados
    
    return render_template('home.html', eventos=eventos_a_mostrar, mostrar_recientes=mostrar_recientes)

###
### Catálogo eventos
###
@app.route('/catalogo/<int:page>', methods=['GET'])
def catalogo(page=1):
    per_page = 15  # Número máximo de eventos por página
    skip = (page - 1) * per_page

    # Filtro para excluir eventos con registro abierto
    filtro_catalogo = {
        "estado_evento": {"$ne": "borrador"},
        'registro_abierto': {'$ne': True},
        'tipo': {'$ne': 'Sesión Docente'}
    }

    # Contar total de eventos (excluyendo registro abierto)
    total_eventos = collection_eventos.count_documents(filtro_catalogo)
    total_pages = (total_eventos + per_page - 1) // per_page  # Calcular el total de páginas

    # Verificar si la página solicitada es válida
    if page < 1 or page > total_pages:
        abort(404)  # Forzar un error 404 si la página no existe

    # Obtener eventos paginados (excluyendo registro abierto)
    eventos = collection_eventos.find(filtro_catalogo).sort("fecha_inicio", -1).skip(skip).limit(per_page)

    return render_template('catalogo.html', eventos=eventos, page=page, total_pages=total_pages)

###
### Catálogo eventos abiertos
###
@app.route('/catalogo/abiertos')
@app.route('/catalogo/abiertos/<int:page>', methods=['GET'])
def catalogo_abiertos(page=1):
    per_page = 15  # Número máximo de eventos por página
    skip = (page - 1) * per_page

    # Filtro para eventos con registro abierto y estado publicado
    filtro_catalogo = {
        "registro_abierto": True,
        "estado_evento": "publicado"
    }

    # Filtros por metadatos
    especialidad = request.args.get('especialidad', '').strip()
    solo_nuevos = request.args.get('nuevo') == '1'
    solo_modulos = request.args.get('modulo') == '1'
    solo_destacados = request.args.get('destacado') == '1'

    if especialidad or solo_nuevos or solo_modulos or solo_destacados:
        filtro_meta = {}
        if especialidad:
            filtro_meta['especialidades'] = especialidad
        if solo_nuevos:
            filtro_meta['es_nuevo'] = True
        if solo_modulos:
            filtro_meta['es_modulo_aprendizaje'] = True
        if solo_destacados:
            filtro_meta['es_destacado'] = True
        codigos_filtrados = collection_eventos_metadata.distinct('codigo_evento', filtro_meta)
        filtro_catalogo['codigo'] = {'$in': codigos_filtrados}

    # Total + página en una sola consulta con orden Destacados > Nuevos > fecha desc
    pipeline = [
        {"$match": filtro_catalogo},
        {"$lookup": {
            "from": "eventos_metadata",
            "localField": "codigo",
            "foreignField": "codigo_evento",
            "as": "meta"
        }},
        {"$addFields": {
            "es_destacado": {"$ifNull": [{"$arrayElemAt": ["$meta.es_destacado", 0]}, False]},
            "es_nuevo": {"$ifNull": [{"$arrayElemAt": ["$meta.es_nuevo", 0]}, False]},
        }},
        {"$sort": {"es_destacado": -1, "es_nuevo": -1, "fecha_inicio": -1, "codigo": 1}},
        {"$facet": {
            "total": [{"$count": "n"}],
            "data": [{"$skip": skip}, {"$limit": per_page}],
        }},
    ]

    resultado = list(collection_eventos.aggregate(pipeline))[0]
    total_eventos = resultado['total'][0]['n'] if resultado['total'] else 0
    total_pages = (total_eventos + per_page - 1) // per_page

    if page < 1 or (total_pages > 0 and page > total_pages):
        abort(404)

    eventos = resultado['data']
    for e in eventos:
        e['metadata'] = (e.get('meta') or [{}])[0]

    especialidades_disponibles = sorted(
        collection_especialidades.distinct('nombre'),
        key=lambda n: (n or '').lower()
    )

    return render_template('catalogo_abiertos.html', eventos=eventos, page=page, total_pages=total_pages,
                           especialidades_disponibles=especialidades_disponibles,
                           filtro_especialidad=especialidad, filtro_nuevo=solo_nuevos, filtro_modulo=solo_modulos,
                           filtro_destacado=solo_destacados)

###
### Dashboard
###
@app.route('/tablero')
@login_required
# Ejemplo: restringir tablero a varios roles (ajustable según lógica de negocio)
@roles_required(
    UserRole.COORDINADOR_DEPARTAMENTAL,
    UserRole.COORDINADOR_LOCAL,
    UserRole.COORDINADOR_REGIONAL,
    UserRole.COORDINADOR_REGIONAL_ADMINISTRATIVO,
    UserRole.COORDINADOR_NACIONAL,
    UserRole.SUBDIRECTOR_DOCENCIA,
    UserRole.SECRETARIO_DOCENCIA,
    UserRole.COORDINADOR_ADMINISTRATIVO,
    UserRole.DENADOI,
    UserRole.SIMULACION,
    UserRole.ADMINISTRADOR,
)
def tablero_coordinadores():

    # Tarjetas (excluyendo eventos con registro abierto)
    total_usuarios = collection_usuarios.count_documents({"rol": {"$ne": UserRole.ADMINISTRADOR.value}})
    total_eventos = collection_eventos.count_documents({'registro_abierto': {'$ne': True}})
    total_ponentes = collection_participantes.count_documents({"rol": {"$in": ['ponente', 'tallerista', 'instructor']}})
    total_participantes = collection_participantes.count_documents({"rol": "participante"})

    ahora = datetime.now()

    # Mis próximos eventos: los que el usuario autorizó o coorganiza y aún no
    # han terminado. Los que están en curso se listan primero porque son los
    # más accionables; después los que aún no empiezan.
    # Se excluye registro abierto + LMS activo a la vez (igual que
    # "Eventos en curso").
    mis_eventos = []
    if current_user.rol != UserRole.ADMINISTRADOR.value:
        codigos_coorganizados = collection_participantes.distinct(
            'codigo_evento',
            {'cedula': str(current_user.cedula), 'rol': 'coorganizador'}
        )

        filtro_mis = {
            "$or": [
                {"autor": current_user.id},
                {"creado_por": current_user.id},
                {"codigo": {"$in": codigos_coorganizados}},
            ],
            "fecha_fin": {"$gte": ahora},
            "$nor": [
                {"registro_abierto": True, "lms_activo": True}
            ]
        }

        # En curso primero (termina antes primero), luego los que aún no
        # empiezan (empieza antes primero).
        #
        # Al ir los en curso delante, siempre quedan visibles mientras exista
        # alguno, en vez de ser desplazados por una lista larga de próximos.
        tope = 5
        en_curso = list(
            collection_eventos.find(dict(filtro_mis, fecha_inicio={"$lte": ahora}))
            .sort("fecha_fin", 1)
        )
        proximos = list(
            collection_eventos.find(dict(filtro_mis, fecha_inicio={"$gt": ahora}))
            .sort("fecha_inicio", 1)
        )

        mis_eventos = (en_curso + proximos)[:tope]

        for evento in mis_eventos:
            evento["es_organizador"] = True
            enrich_event_with_authors(evento, collection_usuarios, collection_participantes)

    num_mis_eventos = len(mis_eventos)

    # Mensajería interna reciente (panel "Notificaciones institucionales" del
    # tablero). Solo se muestran mensajes recibidos que aún no se han leído:
    # al leerlos desaparecen del panel y quedan disponibles en la bandeja,
    # donde el usuario puede archivarlos.
    from bson.objectid import ObjectId as _ObjectId
    collection_mensajes_tablero = db['mensajes']
    uid = str(current_user.id)
    query_mensajes_tablero = {
        "$or": [{"destinatarios": uid}, {"es_global": True}],
        "remitente_id": {"$ne": uid},
        "eliminado_para": {"$ne": uid},
        "archivado_para": {"$ne": uid},
        "leido_por": {"$ne": uid},
    }
    mensajes_recientes = list(collection_mensajes_tablero.find(query_mensajes_tablero)
                              .sort("fecha", -1).limit(5))
    ids_remitentes = list({m['remitente_id'] for m in mensajes_recientes})
    remitentes_map = {}
    if ids_remitentes:
        remitentes_map = {str(u['_id']): u for u in collection_usuarios.find(
            {"_id": {"$in": [_ObjectId(i) for i in ids_remitentes]}},
            {"nombres": 1, "apellidos": 1, "foto": 1})}
    for m in mensajes_recientes:
        m['remitente_info'] = remitentes_map.get(m['remitente_id'])
        m['no_leido'] = True
        m['total_adjuntos'] = len(m.get('adjuntos') or [])
    mensajes_sin_leer = collection_mensajes_tablero.count_documents(
        query_mensajes_tablero)

    return render_template('tablero.html',
        total_usuarios=total_usuarios,
        total_eventos=total_eventos,
        total_ponentes=total_ponentes,
        total_participantes=total_participantes,
        mis_eventos=mis_eventos,
        num_mis_eventos=num_mis_eventos,
        mensajes_recientes=mensajes_recientes,
        mensajes_sin_leer=mensajes_sin_leer
    )

###
### Formulario de registro de participantes
###
@app.route('/registrar_participante/<codigo_evento>')
def registrar_participante(codigo_evento):
    # Verificar si el código del evento existe en la base de datos
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    if evento is None:
        abort(404)

    if evento.get('evento_padre', False):
        flash("Este es un evento padre. Los participantes se registran en los eventos hijos.", "warning")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))

    modalidad = evento.get("modalidad", "")
    usa_otp = modalidad in ["Presencial", "Virtual sincrónica"]
    requiere_preregistro = modalidad == "Híbrida"
    sin_otp_activo = (
        bool(evento.get('sin_otp', False))
        and usa_otp
        and not evento.get('lms_activo', False)
    )

    # Verificar si el evento está cerrado
    if evento.get('estado_evento') == 'cerrado':
        return render_template('registrar.html',
            evento_cerrado=True,
            nombre_evento=evento['nombre'],
            afiche_url=url_for('static', filename='uploads/' + evento['afiche_750'].split('/')[-1])
        )

    # Plantilla diferente según el tipo de evento
    if usa_otp:
        # Eventos presenciales y virtual sincrónica usan OTP, salvo que el
        # organizador haya habilitado el registro sin OTP.
        otp_code = None
        if not sin_otp_activo:
            otp_doc = collection_otps.find_one({"_id": codigo_evento})
            if otp_doc and datetime.now() < otp_doc['valid_until']:
                otp_code = otp_doc['code']
            else:
                otp_code = generate_otp()
                collection_otps.update_one(
                    {"_id": codigo_evento},
                    {"$set": {
                        "code": otp_code,
                        "valid_until": datetime.now() + timedelta(minutes=1)
                    }},
                    upsert=True
                )

        return render_template('registrar_presencial.html',
            otp=otp_code,
            sin_otp_activo=sin_otp_activo,
            evento=evento,
            codigo_evento=codigo_evento,
            nombre_evento=evento['nombre'],
            afiche_url=evento.get('afiche_750') if evento.get('afiche_750') else None,
            programa_url=evento.get('programa_url')
        )
    else:
        # Eventos que requieren preregistro (híbrida, virtual asincrónica)
        return render_template('registrar_virtual.html',
            evento=evento,
            codigo_evento=codigo_evento,
            nombre_evento=evento['nombre'],
            afiche_url=evento.get('afiche_750') if evento.get('afiche_750') else None,
            programa_url=evento.get('programa_url'),
            requiere_preregistro=requiere_preregistro
        )

@app.route('/registrar', methods=['POST'])
def registrar():
    nombres = request.form['nombres']
    apellidos = request.form['apellidos']
    cedula = request.form['cedula']
    rol = request.form['rol']
    perfil = request.form['perfil_profesional']
    region = request.form['region']
    unidad = request.form['unidad']
    codigo_evento = request.form['codigo_evento']
    #otp_ingresado = request.form['otp']
    timestamp = datetime.now()

    # Obtener el evento
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    if evento is None:
        flash("El código del evento no es válido.", "error")
        return redirect(url_for('registrar_participante', codigo_evento=codigo_evento))

    if evento.get('evento_padre', False):
        flash("No se puede registrar directamente en un evento padre.", "error")
        return redirect(url_for('buscar_certificados'))

    modalidad = evento.get("modalidad", "")
    usa_otp = modalidad in ["Presencial", "Virtual sincrónica"]
    requiere_preregistro = modalidad == "Híbrida"
    sin_otp_activo = (
        bool(evento.get('sin_otp', False))
        and usa_otp
        and not evento.get('lms_activo', False)
    )

    # Verificar si el participante ya está registrado en este evento
    if collection_participantes.find_one({"cedula": cedula, "codigo_evento": codigo_evento, "rol": "participante", "indice_registro": datetime.now().strftime('%Y%m%d')}):
        flash("El participante ya está registrado en este evento.", "error")
        return redirect(url_for('registrar_participante', codigo_evento=codigo_evento))

    # Proceso según tipo de evento
    if usa_otp and not sin_otp_activo:
        # Eventos presenciales y virtual sincrónica usan OTP.
        # Se normaliza a mayúsculas: el código generado es A-Z/0-9 y el
        # error más frecuente es que el participante lo escriba en minúsculas.
        otp_ingresado = request.form.get('otp', '').strip().upper()

        otp_doc = collection_otps.find_one({"_id": codigo_evento})
        if not otp_doc or datetime.now() > otp_doc['valid_until'] or otp_ingresado != otp_doc['code']:
            flash("El OTP ha expirado o es incorrecto.", "error")
            return redirect(url_for('registrar_participante', codigo_evento=codigo_evento))
    elif sin_otp_activo:
        # Registro sin OTP habilitado por el organizador: no se exige OTP ni
        # preregistro (el organizador asume la verificación física).
        pass
    elif requiere_preregistro:
        # Para eventos híbridos, validamos contra preregistro
        preregistro = collection_preregistro.find_one({"codigo_evento": codigo_evento, "cedula": cedula})
        if preregistro is None:
            flash("Su cédula no está preregistrada para este evento híbrido.", "error")
            return redirect(url_for('registrar_participante', codigo_evento=codigo_evento))
    else:
        # Para eventos virtual asincrónica, validamos contra preregistro
        preregistro = collection_preregistro.find_one({"codigo_evento": codigo_evento, "cedula": cedula})
        if preregistro is None:
            flash("Su cédula no está preregistrada para este evento virtual.", "error")
            return redirect(url_for('registrar_participante', codigo_evento=codigo_evento))

    # Si llegamos aquí, todas las validaciones han pasado :)
    # Generar nanoid
    nanoid = generate_nanoid(cedula, codigo_evento)

    # Insertar datos en la colección de MongoDB
    collection_participantes.insert_one({
        'nombres': nombres,
        'apellidos': apellidos,
        'cedula': cedula,
        'rol': rol,
        'perfil': perfil,
        'region': region,
        'unidad': unidad,
        'codigo_evento': codigo_evento,
        'nanoid': nanoid,
        'timestamp': timestamp,
        'indice_registro': datetime.now().strftime('%Y%m%d'),
        'tipo_evento': 'Presencial' if usa_otp else ('Híbrida' if requiere_preregistro else 'Virtual')
    })

    # Mensaje de éxito
    flash("Registro exitoso. El certificado de participación se podrá descargar al finalizar el evento.", "success")
    return redirect(url_for('registrar_participante', codigo_evento=codigo_evento))

###
### Cache para cédulas de funcionarios CSS
###
_funcionarios_cache = None
_funcionarios_cache_timestamp = None

def cargar_funcionarios_css():
    """Carga las cédulas de funcionarios CSS desde MongoDB en un set para búsqueda rápida."""
    global _funcionarios_cache, _funcionarios_cache_timestamp
    
    try:
        # Obtener el timestamp de la última actualización en MongoDB
        ultima_actualizacion = db['planilla'].find_one({}, sort=[("timestamp", -1)])
        current_timestamp = ultima_actualizacion['timestamp'] if ultima_actualizacion else None
        
        # Si el cache no existe o la base de datos ha sido actualizada, recargar
        if _funcionarios_cache is None or _funcionarios_cache_timestamp != current_timestamp:
            funcionarios_set = set()
            
            # Cargar cédulas desde MongoDB
            for doc in db['planilla'].find({}, {"cedula": 1}):
                funcionarios_set.add(doc["cedula"])
            
            _funcionarios_cache = funcionarios_set
            _funcionarios_cache_timestamp = current_timestamp
            
            if len(funcionarios_set) == 0:
                logger.warning("Base de datos de funcionarios está vacía. Cargue la planilla desde /tablero/opciones")
            else:
                logger.info(f"Cache de funcionarios actualizado: {len(_funcionarios_cache)} cédulas cargadas")
        
        return _funcionarios_cache
        
    except Exception as e:
        logger.error(f"Error al cargar funcionarios desde MongoDB: {e}")
        return set()

###
### Validación de cédula para eventos abiertos
###
@app.route('/inscripcion/<codigo_evento>/validar-cedula', methods=['GET', 'POST'])
def validar_cedula(codigo_evento):
    
    # Verificar si el evento existe y tiene registro abierto
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        logger.warning(f"Evento no encontrado: {codigo_evento}")
        abort(404)
    
    # Verificar que el evento tenga registro abierto habilitado
    if not evento.get('registro_abierto', False):
        flash('Este evento no tiene registro abierto habilitado.', 'error')
        return redirect(url_for('home'))
    
    # Verificar si el evento está cerrado
    evento_cerrado = evento.get('estado_evento') == 'cerrado'
    
    if request.method == 'POST':
        if evento_cerrado:
            flash('Este evento está cerrado y no acepta más registros.', 'error')
            return redirect(url_for('validar_cedula', codigo_evento=codigo_evento))
        
        cedula = request.form.get('cedula', '').strip()
        
        if not cedula:
            flash('Por favor ingrese su cédula.', 'error')
            return redirect(url_for('validar_cedula', codigo_evento=codigo_evento))
        
        # Verificar cédula contra el cache de funcionarios CSS
        funcionarios_css = cargar_funcionarios_css()
        
        if not funcionarios_css:
            flash('La base de datos de funcionarios está vacía. Contacte al administrador para cargar la planilla de funcionarios.', 'error')
            return redirect(url_for('validar_cedula', codigo_evento=codigo_evento))
        
        if cedula not in funcionarios_css:
            flash('No encontramos sus datos en la base de datos de funcionarios de la CSS. Por favor verifique que esten correctamente escritos.', 'error')
            return redirect(url_for('validar_cedula', codigo_evento=codigo_evento))
        
        # Verificar si ya está registrado en el evento
        ya_registrado = collection_participantes.find_one({
            "cedula": cedula,
            "codigo_evento": codigo_evento,
            "rol": "participante"
        })
        
        if ya_registrado:
            # Ya está registrado: generar token y redirigir directo a la plataforma
            from app.auth import generate_token
            token = generate_token(cedula)
            return redirect(url_for('plataforma.ver_contenido',
                                   codigo_evento=codigo_evento,
                                   orden=1,
                                   cedula=cedula,
                                   token=token))
        else:
            # No está registrado: redirigir al formulario completo
            return redirect(url_for('registrar_abierto', codigo_evento=codigo_evento, cedula=cedula))
    
    # GET: mostrar formulario de validación de cédula
    nombre_evento = evento.get('nombre', 'Evento')
    afiche_url = evento.get('afiche_750', '')
    
    return render_template('validar_cedula.html',
                         evento=evento,
                         codigo_evento=codigo_evento,
                         nombre_evento=nombre_evento,
                         afiche_url=afiche_url,
                         evento_cerrado=evento_cerrado)


###
### Registro de participantes en eventos abiertos
###
@app.route('/inscripcion/<codigo_evento>', methods=['GET', 'POST'])
def registrar_abierto(codigo_evento):
    
    # Verificar si el evento existe y tiene registro abierto
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        logger.warning(f"Evento no encontrado: {codigo_evento}")
        abort(404)
    
    # Verificar que el evento tenga registro abierto habilitado
    if not evento.get('registro_abierto', False):
        flash('Este evento no tiene registro abierto habilitado.', 'error')
        return redirect(url_for('home'))
    
    # Verificar si el evento está cerrado
    evento_cerrado = evento.get('estado_evento') == 'cerrado'
    
    # Si es GET sin cédula, redirigir a la validación de cédula
    if request.method == 'GET' and not request.args.get('cedula'):
        return redirect(url_for('validar_cedula', codigo_evento=codigo_evento))
    
    if request.method == 'POST':
        if evento_cerrado:
            flash('Este evento está cerrado y no acepta más registros.', 'error')
            return redirect(url_for('registrar_abierto', codigo_evento=codigo_evento))
        
        # Obtener datos del formulario
        nombres = request.form['nombres'].strip()
        apellidos = request.form['apellidos'].strip()
        cedula = request.form['cedula'].strip()
        perfil_profesional = request.form['perfil_profesional']
        region = request.form['region']
        unidad = request.form['unidad']
        timestamp = datetime.now()
        
        logger.debug(f"Datos procesados - Cédula: {cedula}, Nombres: {nombres} {apellidos}")
        
        # Verificar si ya está registrado
        if collection_participantes.find_one({
            "cedula": cedula, 
            "codigo_evento": codigo_evento, 
            "rol": "participante"
        }):
            flash("Ya está registrado en esta actividad.", "error")
            return redirect(url_for('registrar_abierto', codigo_evento=codigo_evento))
        
        # Verificar cédula contra el cache de funcionarios CSS
        funcionarios_css = cargar_funcionarios_css()
        
        if not funcionarios_css:
            flash('La base de datos de funcionarios está vacía. Contacte al administrador para cargar la planilla de funcionarios.', 'error')
            return redirect(url_for('registrar_abierto', codigo_evento=codigo_evento))
        
        if cedula not in funcionarios_css:
            flash('No encontramos sus datos en la base de datos de funcionarios de la CSS. Por favor verifique que esten correctamente escritos.', 'error')
            return redirect(url_for('registrar_abierto', codigo_evento=codigo_evento))
        
        # Generar nanoid
        nanoid = generate_nanoid(cedula, codigo_evento)
        
        # Insertar datos en la colección de MongoDB
        collection_participantes.insert_one({
            'nombres': nombres,
            'apellidos': apellidos,
            'cedula': cedula,
            'rol': 'participante',
            'perfil': perfil_profesional,
            'region': region,
            'unidad': unidad,
            'codigo_evento': codigo_evento,
            'nanoid': nanoid,
            'timestamp': timestamp,
            'indice_registro': datetime.now().strftime('%Y%m%d'),
            'tipo_evento': 'Abierto',
            'origen': 'registro_abierto'
        })
        
        # Generar token para acceso a la plataforma
        token = generate_token(cedula)
        
        # Redirigir directamente a la plataforma de contenidos
        return redirect(url_for('plataforma.ver_contenido', 
                               codigo_evento=codigo_evento, 
                               orden=1, 
                               cedula=cedula, 
                               token=token))
    
    # Preparar datos para el template
    nombre_evento = evento.get('nombre', 'Evento')
    afiche_url = evento.get('afiche_750', '')
    
    return render_template('registrar_abierto.html', 
                         evento=evento,
                         codigo_evento=codigo_evento,
                         nombre_evento=nombre_evento,
                         afiche_url=afiche_url,
                         evento_cerrado=evento_cerrado)

###
### Redirección corta (solo registro de evento)
###
@app.route('/<codigo_evento>')
def redirigir_ruta_corta(codigo_evento):
    # Si el codigo es un evento existente, se conserva la redireccion corta
    # de registro (mismo destino y argumentos que antes).
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if evento:
        return redirect(url_for('registrar_participante', codigo_evento=codigo_evento))
    # Sin evento: puede ser una pagina raiz publicada del sistema de
    # publicaciones; si tampoco existe, render_pagina_publica aborta 404.
    from app.publicaciones.publico import render_pagina_publica
    return render_pagina_publica([codigo_evento])

###
### Check-in system for large events (100+ people)
###
@app.route('/tablero/asistencia-controlada/<codigo_evento>')
@login_required
def checkin_evento(codigo_evento):
    # Verificar si el evento existe
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar si el usuario tiene permisos para gestionar este evento
    if not (current_user.rol == 'administrador' or 
            current_user.rol == 'denadoi' or 
            (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))) or
            collection_participantes.find_one({
                "codigo_evento": codigo_evento,
                "cedula": str(current_user.cedula),
                "rol": "coorganizador"
            })):
        abort(403)
    
    # Obtener estadísticas del evento
    total_temporales = collection_participantes_temporales.count_documents({"codigo_evento": codigo_evento})
    total_confirmados = collection_participantes.count_documents({
        "codigo_evento": codigo_evento, 
        "rol": "participante",
        "origen": "checkin"
    })
    
    # Estadísticas de material educativo
    material_entregado = collection_participantes.count_documents({
        "codigo_evento": codigo_evento,
        "rol": "participante", 
        "origen": "checkin",
        "material_entregado": True
    })
    
    return render_template('checkin_evento.html', 
                         evento=evento, 
                         total_temporales=total_temporales,
                         total_confirmados=total_confirmados,
                         material_entregado=material_entregado)

@app.route('/tablero/asistencia-controlada/<codigo_evento>/upload', methods=['GET', 'POST'])
@login_required
def upload_participantes_csv(codigo_evento):
    # Verificar si el evento existe
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar permisos
    if not (current_user.rol == 'administrador' or 
            current_user.rol == 'denadoi' or 
            (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))) or
            collection_participantes.find_one({
                "codigo_evento": codigo_evento,
                "cedula": str(current_user.cedula),
                "rol": "coorganizador"
            })):
        abort(403)
    
    if request.method == 'POST':
        if 'csv_file' not in request.files:
            flash('No se seleccionó ningún archivo.', 'error')
            return redirect(request.url)
        
        file = request.files['csv_file']
        if file.filename == '':
            flash('No se seleccionó ningún archivo.', 'error')
            return redirect(request.url)
        
        if file and file.filename.lower().endswith('.csv'):
            try:
                # Leer el archivo CSV
                stream = StringIO(file.stream.read().decode("UTF8"), newline=None)
                csv_input = csv.DictReader(stream)
                
                participantes_insertados = 0
                participantes_duplicados = 0
                
                for row in csv_input:
                    # Validar campos requeridos
                    if not all(key in row and row[key].strip() for key in ['nombres', 'apellidos', 'cedula', 'perfil', 'region', 'unidad']):
                        continue
                    
                    # Verificar si ya existe
                    if collection_participantes_temporales.find_one({
                        "codigo_evento": codigo_evento,
                        "cedula": row['cedula'].strip()
                    }):
                        participantes_duplicados += 1
                        continue
                    
                    # Insertar participante temporal
                    collection_participantes_temporales.insert_one({
                        'nombres': row['nombres'].strip(),
                        'apellidos': row['apellidos'].strip(),
                        'cedula': row['cedula'].strip(),
                        'perfil': row['perfil'].strip(),
                        'region': row['region'].strip(),
                        'unidad': row['unidad'].strip(),
                        'codigo_evento': codigo_evento,
                        'timestamp': datetime.now(),
                        'asistencia_confirmada': False,
                        'material_entregado': False,
                        'fecha_checkin': None,
                        'origen_preregistro': 'csv'  # Para distinguir del manual
                    })
                    participantes_insertados += 1
                
                flash(f'Se cargaron {participantes_insertados} participantes. {participantes_duplicados} duplicados omitidos.', 'success')
                log_event(f"Usuario [{current_user.email}] cargó {participantes_insertados} participantes temporales para evento {codigo_evento}.")
                
            except Exception as e:
                flash(f'Error al procesar el archivo CSV: {str(e)}', 'error')
                
            return redirect(url_for('checkin_evento', codigo_evento=codigo_evento))
    
    return render_template('upload_csv.html', evento=evento)

@app.route('/tablero/asistencia-controlada/<codigo_evento>/validar', methods=['GET', 'POST'])
@login_required
def validar_asistencia(codigo_evento):
    # Verificar si el evento existe
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar permisos
    if not (current_user.rol == 'administrador' or 
            current_user.rol == 'denadoi' or 
            (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))) or
            collection_participantes.find_one({
                "codigo_evento": codigo_evento,
                "cedula": str(current_user.cedula),
                "rol": "coorganizador"
            })):
        abort(403)
    
    if request.method == 'POST':
        cedula = request.form.get('cedula', '').strip()
        material_entregado = request.form.get('material_entregado') == 'on'
        
        if not cedula:
            flash('Debe ingresar un número de cédula.', 'error')
            return redirect(request.url)
        
        # Buscar en participantes temporales
        participante_temporal = collection_participantes_temporales.find_one({
            "codigo_evento": codigo_evento,
            "cedula": cedula
        })
        
        if not participante_temporal:
            flash('Participante no encontrado en la lista de preregistrados.', 'error')
            return redirect(request.url)
        
        # Verificar si ya fue confirmado hoy
        hoy = datetime.now().strftime('%Y%m%d')
        participante_confirmado_hoy = collection_participantes.find_one({
            "codigo_evento": codigo_evento,
            "cedula": cedula,
            "indice_registro": hoy,
            "origen": "checkin"
        })
        
        if participante_confirmado_hoy:
            flash('Este participante ya confirmó su asistencia hoy.', 'warning')
            return redirect(request.url)
        
        # Verificar si ya recibió material educativo en días anteriores
        material_ya_entregado = collection_participantes.find_one({
            "codigo_evento": codigo_evento,
            "cedula": cedula,
            "origen": "checkin",
            "material_entregado": True
        })
        
        # Si ya recibió material, no permitir marcarlo nuevamente
        if material_ya_entregado:
            material_entregado = False  # Forzar a False porque ya lo recibió antes
        else:
            material_entregado = request.form.get('material_entregado') == 'on'
        
        # Generar nanoid
        nanoid = generate_nanoid(cedula, codigo_evento)
        
        # Insertar en participantes confirmados
        collection_participantes.insert_one({
            'nombres': participante_temporal['nombres'],
            'apellidos': participante_temporal['apellidos'],
            'cedula': participante_temporal['cedula'],
            'rol': 'participante',
            'perfil': participante_temporal['perfil'],
            'region': participante_temporal['region'],
            'unidad': participante_temporal['unidad'],
            'codigo_evento': codigo_evento,
            'nanoid': nanoid,
            'timestamp': datetime.now(),
            'indice_registro': hoy,
            'tipo_evento': 'Presencial',
            'origen': 'checkin',
            'material_entregado': material_entregado,
            'fecha_checkin': datetime.now()
        })
        
        # Actualizar participante temporal
        collection_participantes_temporales.update_one(
            {"_id": participante_temporal["_id"]},
            {"$set": {
                "asistencia_confirmada": True,
                "material_entregado": material_entregado,
                "fecha_checkin": datetime.now()
            }}
        )
        
        # Mensaje personalizado según entrega de material
        if material_ya_entregado:
            flash(f'Asistencia confirmada para {participante_temporal["nombres"]} {participante_temporal["apellidos"]}. Material educativo ya fue entregado anteriormente.', 'success')
        elif material_entregado:
            flash(f'Asistencia confirmada para {participante_temporal["nombres"]} {participante_temporal["apellidos"]}. Material educativo entregado.', 'success')
        else:
            flash(f'Asistencia confirmada para {participante_temporal["nombres"]} {participante_temporal["apellidos"]}.', 'success')
        
        log_event(f"Usuario [{current_user.email}] confirmó asistencia de {cedula} en evento {codigo_evento}. Material: {'Ya entregado' if material_ya_entregado else 'Entregado' if material_entregado else 'No entregado'}.")
        
        return redirect(request.url)
    
    return render_template('validar_asistencia.html', evento=evento)

@app.route('/tablero/asistencia-controlada/<codigo_evento>/listado-preregistro')
@login_required
def listar_participantes_temporales(codigo_evento):
    # Verificar si el evento existe
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar permisos
    if not (current_user.rol == 'administrador' or 
            current_user.rol == 'denadoi' or 
            (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))) or
            collection_participantes.find_one({
                "codigo_evento": codigo_evento,
                "cedula": str(current_user.cedula),
                "rol": "coorganizador"
            })):
        abort(403)
    
    # Obtener participantes temporales
    participantes_temporales = list(collection_participantes_temporales.find(
        {"codigo_evento": codigo_evento}
    ).sort("apellidos", 1))
    
    return render_template('participantes_temporales.html', 
                         evento=evento, 
                         participantes=participantes_temporales)

@app.route('/tablero/asistencia-controlada/<codigo_evento>/preregistro', methods=['GET', 'POST'])
@login_required
def preregistro_manual(codigo_evento):
    # Verificar si el evento existe
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar permisos
    if not (current_user.rol == 'administrador' or 
            current_user.rol == 'denadoi' or 
            (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))) or
            collection_participantes.find_one({
                "codigo_evento": codigo_evento,
                "cedula": str(current_user.cedula),
                "rol": "coorganizador"
            })):
        abort(403)
    
    if request.method == 'POST':
        nombres = request.form.get('nombres', '').strip()
        apellidos = request.form.get('apellidos', '').strip()
        cedula = request.form.get('cedula', '').strip()
        perfil = request.form.get('perfil_profesional', '').strip()
        region = request.form.get('region', '').strip()
        unidad = request.form.get('unidad', '').strip()
        
        # Validar campos requeridos
        if not all([nombres, apellidos, cedula, perfil, region, unidad]):
            flash('Todos los campos son requeridos.', 'error')
            return redirect(request.url)
        
        # Verificar si ya existe
        if collection_participantes_temporales.find_one({
            "codigo_evento": codigo_evento,
            "cedula": cedula
        }):
            flash('Este participante ya está preregistrado.', 'error')
            return redirect(request.url)
        
        # Insertar participante temporal
        collection_participantes_temporales.insert_one({
            'nombres': nombres,
            'apellidos': apellidos,
            'cedula': cedula,
            'perfil': perfil,
            'region': region,
            'unidad': unidad,
            'codigo_evento': codigo_evento,
            'timestamp': datetime.now(),
            'asistencia_confirmada': False,
            'material_entregado': False,
            'fecha_checkin': None,
            'origen_preregistro': 'manual'  # Para distinguir del CSV
        })
        
        flash(f'Participante {nombres} {apellidos} preregistrado exitosamente.', 'success')
        log_event(f"Usuario [{current_user.email}] preregistró manualmente a {cedula} en evento {codigo_evento}.")
        
        return redirect(request.url)
    
    return render_template('preregistro_manual.html', evento=evento)

@app.route('/api/checkin/<codigo_evento>/buscar/<cedula>')
@login_required
def buscar_participante_temporal(codigo_evento, cedula):
    # Verificar si el evento existe
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        return jsonify({"error": "Evento no encontrado"}), 404
    
    # Verificar permisos
    if not (current_user.rol == 'administrador' or 
            current_user.rol == 'denadoi' or 
            (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))) or
            collection_participantes.find_one({
                "codigo_evento": codigo_evento,
                "cedula": str(current_user.cedula),
                "rol": "coorganizador"
            })):
        return jsonify({"error": "Sin permisos"}), 403
    
    # Buscar participante temporal
    participante = collection_participantes_temporales.find_one({
        "codigo_evento": codigo_evento,
        "cedula": cedula
    })
    
    if not participante:
        return jsonify({"encontrado": False})
    
    # Verificar si ya fue confirmado hoy
    hoy = datetime.now().strftime('%Y%m%d')
    ya_confirmado_hoy = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": cedula,
        "indice_registro": hoy,
        "origen": "checkin"
    })
    
    # Verificar si ya recibió material educativo en cualquier día
    material_ya_entregado = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": cedula,
        "origen": "checkin",
        "material_entregado": True
    })
    
    return jsonify({
        "encontrado": True,
        "nombres": participante["nombres"],
        "apellidos": participante["apellidos"],
        "perfil": participante["perfil"],
        "region": participante["region"],
        "unidad": participante["unidad"],
        "ya_confirmado": bool(ya_confirmado_hoy),
        "material_ya_entregado": bool(material_ya_entregado),
        "asistencia_confirmada": participante.get("asistencia_confirmada", False)
    })

@app.route('/tablero/asistencia-controlada/<codigo_evento>/exportar')
@login_required
def export_checkin_data(codigo_evento):
    # Verificar si el evento existe
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar permisos
    if not (current_user.rol == 'administrador' or 
            current_user.rol == 'denadoi' or 
            (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))) or
            collection_participantes.find_one({
                "codigo_evento": codigo_evento,
                "cedula": str(current_user.cedula),
                "rol": "coorganizador"
            })):
        abort(403)
    
    # Obtener datos de check-in
    participantes_temporales = list(collection_participantes_temporales.find(
        {"codigo_evento": codigo_evento}
    ).sort("apellidos", 1))
    
    participantes_confirmados = list(collection_participantes.find({
        "codigo_evento": codigo_evento,
        "origen": "checkin"
    }).sort("apellidos", 1))
    
    # Crear CSV
    output = StringIO()
    writer = csv.writer(output)
    
    # Encabezados
    writer.writerow([
        'Nombres', 'Apellidos', 'Cedula', 'Perfil', 'Region', 'Unidad',
        'Estado', 'Material_Entregado', 'Fecha_Checkin', 'Fecha_Preregistro'
    ])
    
    # Crear diccionario de confirmados para búsqueda rápida
    confirmados_dict = {p['cedula']: p for p in participantes_confirmados}
    
    # Escribir datos
    for temp in participantes_temporales:
        confirmado = confirmados_dict.get(temp['cedula'])
        
        writer.writerow([
            temp['nombres'],
            temp['apellidos'],
            temp['cedula'],
            temp['perfil'],
            temp['region'],
            temp['unidad'],
            'Confirmado' if confirmado else 'Pendiente',
            'Sí' if confirmado and confirmado.get('material_entregado') else 'No',
            confirmado['fecha_checkin'].strftime('%Y-%m-%d %H:%M:%S') if confirmado and confirmado.get('fecha_checkin') else '',
            temp['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
        ])
    
    # Preparar respuesta
    output.seek(0)
    
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={
            'Content-Disposition': f'attachment; filename=checkin_{codigo_evento}_{datetime.now().strftime("%Y%m%d")}.csv'
        }
    )

@app.route('/api/checkin/<codigo_evento>/stats')
@login_required
def checkin_stats(codigo_evento):
    # Verificar si el evento existe
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        return jsonify({"error": "Evento no encontrado"}), 404
    
    # Verificar permisos
    if not (current_user.rol == 'administrador' or 
            current_user.rol == 'denadoi' or 
            (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))) or
            collection_participantes.find_one({
                "codigo_evento": codigo_evento,
                "cedula": str(current_user.cedula),
                "rol": "coorganizador"
            })):
        return jsonify({"error": "Sin permisos"}), 403
    
    # Obtener estadísticas
    total_temporales = collection_participantes_temporales.count_documents({"codigo_evento": codigo_evento})
    total_confirmados = collection_participantes.count_documents({
        "codigo_evento": codigo_evento, 
        "rol": "participante",
        "origen": "checkin"
    })
    
    # Estadísticas por día (últimos 7 días)
    stats_por_dia = []
    for i in range(7):
        fecha = datetime.now() - timedelta(days=i)
        indice = fecha.strftime('%Y%m%d')
        confirmados_dia = collection_participantes.count_documents({
            "codigo_evento": codigo_evento,
            "rol": "participante", 
            "origen": "checkin",
            "indice_registro": indice
        })
        stats_por_dia.append({
            "fecha": fecha.strftime('%Y-%m-%d'),
            "confirmados": confirmados_dia
        })
    
    return jsonify({
        "total_temporales": total_temporales,
        "total_confirmados": total_confirmados,
        "porcentaje_asistencia": round((total_confirmados / total_temporales * 100) if total_temporales > 0 else 0, 1),
        "stats_por_dia": stats_por_dia
    })

@app.route('/tablero/asistencia-controlada/<codigo_evento>/material')
@login_required
def listado_material_educativo(codigo_evento):
    # Verificar si el evento existe
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar permisos
    if not (current_user.rol == 'administrador' or 
            current_user.rol == 'denadoi' or 
            (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))) or
            collection_participantes.find_one({
                "codigo_evento": codigo_evento,
                "cedula": str(current_user.cedula),
                "rol": "coorganizador"
            })):
        abort(403)
    
    # Obtener participantes confirmados con información de material
    participantes_confirmados = list(collection_participantes.find({
        "codigo_evento": codigo_evento,
        "rol": "participante",
        "origen": "checkin"
    }).sort([("fecha_checkin", -1), ("apellidos", 1)]))
    
    # Estadísticas de material
    total_confirmados = len(participantes_confirmados)
    material_entregado = len([p for p in participantes_confirmados if p.get('material_entregado', False)])
    material_pendiente = total_confirmados - material_entregado
    
    return render_template('listado_material.html', 
                         evento=evento, 
                         participantes=participantes_confirmados,
                         total_confirmados=total_confirmados,
                         material_entregado=material_entregado,
                         material_pendiente=material_pendiente)

@app.route('/api/checkin/<codigo_evento>/marcar-material', methods=['POST'])
@login_required
def marcar_material_entregado(codigo_evento):
    # Verificar si el evento existe
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        return jsonify({"error": "Evento no encontrado"}), 404
    
    # Verificar permisos
    if not (current_user.rol == 'administrador' or 
            current_user.rol == 'denadoi' or 
            (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))) or
            collection_participantes.find_one({
                "codigo_evento": codigo_evento,
                "cedula": str(current_user.cedula),
                "rol": "coorganizador"
            })):
        return jsonify({"error": "Sin permisos"}), 403
    
    data = request.get_json()
    cedula = data.get('cedula')
    
    if not cedula:
        return jsonify({"error": "Cédula requerida"}), 400
    
    # Buscar y actualizar el participante
    result = collection_participantes.update_one(
        {
            "codigo_evento": codigo_evento,
            "cedula": cedula,
            "rol": "participante",
            "origen": "checkin"
        },
        {
            "$set": {
                "material_entregado": True
            }
        }
    )
    
    if result.modified_count > 0:
        # También actualizar en participantes temporales si existe
        collection_participantes_temporales.update_one(
            {
                "codigo_evento": codigo_evento,
                "cedula": cedula
            },
            {
                "$set": {
                    "material_entregado": True
                }
            }
        )
        
        log_event(f"Usuario [{current_user.email}] marcó material entregado para {cedula} en evento {codigo_evento}.")
        return jsonify({"success": True})
    else:
        return jsonify({"error": "Participante no encontrado"}), 404

###
### Formulario de preregistro
###
@app.route('/preregistro/<codigo_evento>', methods=['GET', 'POST'])
@login_required
def preregistro(codigo_evento):
    # Obtener cédulas existentes de la colección preregistros
    cedulas_guardadas = [registro["cedula"] for registro in collection_preregistro.find({"codigo_evento": codigo_evento}, {"cedula": 1, "_id": 0})]

    evento = collection_eventos.find_one({"codigo": codigo_evento})
    nombre_evento = evento['nombre'] if evento else "Evento no encontrado"
    fecha_inicio = evento.get('fecha_inicio') if evento else None

    if request.method == "POST":
        datos_formulario = request.form.get("cedulas", "")

        # Dividir el contenido usando la línea de guiones como separador
        partes = datos_formulario.split("-----")

        if len(partes) >= 2:
            # La primera parte contiene las cédulas existentes (posiblemente modificadas)
            cedulas_existentes_actualizadas = {c.strip() for c in partes[0].split("\n") if c.strip()}

            # Nuevas cédulas están después del separador
            nuevas_cedulas = {c.strip() for c in partes[1].split("\n") if c.strip()}

            # Identificar cédulas que fueron eliminadas
            cedulas_a_eliminar = set(cedulas_guardadas) - cedulas_existentes_actualizadas
            if cedulas_a_eliminar:
                for cedula in cedulas_a_eliminar:
                    collection_preregistro.delete_one({"codigo_evento": codigo_evento, "cedula": cedula})
                flash(f"Se han eliminado {len(cedulas_a_eliminar)} cédulas del registro.", "danger")

            # Insertar nuevas cédulas
            cedulas_a_insertar = [c for c in nuevas_cedulas if c not in cedulas_existentes_actualizadas]
            if cedulas_a_insertar:
                documentos = [{"codigo_evento": codigo_evento, "cedula": c} for c in cedulas_a_insertar]
                collection_preregistro.insert_many(documentos)
                flash(f"Se han preregistrado {len(cedulas_a_insertar)} nuevas cédulas.", "success")

        else:
            # Si no hay separador, consideramos todo como nuevas cédulas
            nuevas_cedulas = {c.strip() for c in datos_formulario.split("\n") if c.strip()}
            cedulas_a_insertar = [c for c in nuevas_cedulas if c not in cedulas_guardadas]

            if cedulas_a_insertar:
                documentos = [{"codigo_evento": codigo_evento, "cedula": c} for c in cedulas_a_insertar]
                collection_preregistro.insert_many(documentos)
                flash(f"Se han preregistrado {len(cedulas_a_insertar)} nuevas cédulas.", "success")
            else:
                flash("Todas las cédulas ingresadas ya están registradas.", "info")

        # Redireccionar para actualizar la lista
        return redirect(url_for('preregistro', codigo_evento=codigo_evento))

    # Actualizar la lista de cédulas guardadas después de posibles cambios
    cedulas_guardadas = [registro["cedula"] for registro in collection_preregistro.find({"codigo_evento": codigo_evento}, {"cedula": 1, "_id": 0})]

    cupos = evento.get('cupos') if evento else None
    total_registrados = collection_participantes.count_documents({"codigo_evento": codigo_evento, "rol": "participante"})
    total_preregistrados = len(cedulas_guardadas)

    return render_template('preregistro.html',
                           codigo_evento=codigo_evento,
                           nombre_evento=nombre_evento,
                           fecha_inicio=fecha_inicio,
                           cedulas_guardadas=cedulas_guardadas,
                           total_preregistrados=total_preregistrados,
                           cupos=cupos,
                           total_registrados=total_registrados)

###
### Formulario de registro de ponentes
###
@app.route('/registrar_ponente/<codigo_evento>', methods=['GET', 'POST'])
@login_required
def registrar_ponente(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    if evento is None:
        abort(404)

    if evento.get('evento_padre', False):
        flash("No se puede registrar directamente en un evento padre.", "error")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))

    afiche_750 = evento.get('afiche_750')
    afiche_url = url_for('static', filename='uploads/' + afiche_750.split('/')[-1]) if afiche_750 else None

    # Verificar si el evento está cerrado
    if evento.get('estado_evento') == 'cerrado':
        return render_template('registrar_ponente.html',
            evento_cerrado=True,
            nombre_evento=evento['nombre'],
            afiche_url=afiche_url
        )

    if request.method == 'POST':
        nombres = request.form['nombres']
        apellidos = request.form['apellidos']
        cedula = request.form['cedula']
        perfil = request.form['perfil_profesional']
        rol = request.form['rol']
        titulo_ponencia = request.form.get('titulo_ponencia', '').strip()
        fecha_evento = request.form.get('fecha_evento')

        # Generar nanoid. Para roles sin ponencia (tallerista/instructor) usar
        # el rol como semilla para evitar colisiones de nanoid.
        nanoid = generate_nanoid(cedula, codigo_evento, titulo_ponencia or rol)

        # Determine the date to use for registration
        if not fecha_evento:
            # For single-day events, use the event start date
            fecha_inicio = parse_event_date(evento.get('fecha_inicio'))
            fecha_evento = fecha_inicio.strftime('%Y-%m-%d') if fecha_inicio else datetime.now().strftime('%Y-%m-%d')

        # Create speaker record
        timestamp = datetime.now()
        speaker_record = {
            'nombres': nombres,
            'apellidos': apellidos,
            'cedula': cedula,
            'perfil': perfil,
            'rol': rol,
            'titulo_ponencia': titulo_ponencia,
            'codigo_evento': codigo_evento,
            'nanoid': nanoid,
            'timestamp': timestamp,
            'indice_registro': datetime.strptime(fecha_evento, '%Y-%m-%d').strftime('%Y%m%d'),
            'fecha_evento': fecha_evento  # Store the selected event date
        }

        # Insertar datos en la colección de MongoDB
        collection_participantes.insert_one(speaker_record)

        flash("Ponente registrado con éxito.", "success")
        log_event(f"Usuario [{current_user.email}] registró al {rol} {cedula} en el evento {codigo_evento} para la fecha {fecha_evento}.")
        return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))

    # Get available dates for multi-day events
    fechas_disponibles = get_event_dates(evento)

    return render_template('registrar_ponente.html',
        codigo_evento=codigo_evento,
        evento=evento,
        nombre_evento=evento['nombre'],
        afiche_url=afiche_url,
        fechas_disponibles=fechas_disponibles
    )

###
### Formulario de registro de organizadores
###
@app.route('/registrar_organizador/<codigo_evento>', methods=['GET', 'POST'])
@login_required
def registrar_organizador(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    if evento is None:
        abort(404)

    if evento.get('evento_padre', False):
        flash("No se puede registrar directamente en un evento padre.", "error")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))

    afiche_750 = evento.get('afiche_750')
    afiche_url = url_for('static', filename='uploads/' + afiche_750.split('/')[-1]) if afiche_750 else None

    # Verificar si el evento está cerrado
    if evento.get('estado_evento') == 'cerrado':
        return render_template('registrar_organizador.html',
            evento_cerrado=True,
            nombre_evento=evento['nombre'],
            afiche_url=afiche_url
        )

    if request.method == 'POST':
        nombres = request.form['nombres']
        apellidos = request.form['apellidos']
        cedula = request.form['cedula']
        rol = request.form['rol']

        # Un organizador/coorganizador se registra una sola vez por evento.
        # La restricción por fecha aplica solo a participantes, por lo que sin
        # esta validación la misma persona puede quedar registrada varias veces.
        ya_registrado = collection_participantes.find_one({
            'cedula': cedula,
            'codigo_evento': codigo_evento,
            'rol': rol
        })
        if ya_registrado:
            flash(f"La persona con cédula {cedula} ya está registrada como {rol} en este evento.", "error")
            return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))

        titulo_ponencia = rol                # hack para poder registrar

        # Generar nanoid
        nanoid = generate_nanoid(cedula, codigo_evento, titulo_ponencia)

        # Insertar datos en la colección de MongoDB
        collection_participantes.insert_one({
            'nombres': nombres,
            'apellidos': apellidos,
            'cedula': cedula,
            'rol': rol,
            'codigo_evento': codigo_evento,
            'nanoid': nanoid,
            'titulo_ponencia': titulo_ponencia,
            'indice_registro': datetime.now().strftime('%Y%m%d'),
            'timestamp': datetime.now()     # Almacenar timestamp actual
        })

        flash("Organizador registrado con éxito.", "success")
        log_event(f"Usuario [{current_user.email}] registró al {rol} {cedula} en el evento {codigo_evento}.")
        return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))

    return render_template('registrar_organizador.html',
        codigo_evento=codigo_evento,
        evento=evento,
        afiche_url=afiche_url
    )


###
### Edición de coorganizador
###
@app.route('/editar_coorganizador/<nanoid>', methods=['GET', 'POST'])
@login_required
def editar_coorganizador(nanoid):
    coorganizador = collection_participantes.find_one({"nanoid": nanoid, "rol": "coorganizador"})

    if not coorganizador:
        abort(404)

    codigo_evento = coorganizador['codigo_evento']
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    if not evento:
        abort(404)

    afiche_750 = evento.get('afiche_750')
    afiche_url = url_for('static', filename='uploads/' + afiche_750.split('/')[-1]) if afiche_750 else None

    if request.method == 'POST':
        nombres = request.form['nombres'].strip()
        apellidos = request.form['apellidos'].strip()
        cedula = request.form['cedula'].strip()

        collection_participantes.update_one(
            {"nanoid": nanoid},
            {"$set": {
                "nombres": nombres,
                "apellidos": apellidos,
                "cedula": cedula
            }}
        )

        flash("Datos del coorganizador actualizados exitosamente.", "success")
        log_event(f"Usuario [{current_user.email}] actualizó al coorganizador {cedula} en el evento {codigo_evento}.")
        return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))

    return render_template('editar_coorganizador.html',
        coorganizador=coorganizador,
        evento=evento,
        afiche_url=afiche_url
    )


###
### Funciones de extracción y validación de datos de formulario para registro extemporáneo
###

def extract_extemporaneous_form_data():
    """
    Extraer datos del formulario de registro extemporáneo.
    
    Returns:
        dict: Datos del formulario extraídos y limpiados
    """
    return {
        'nombres': request.form.get('nombres', '').strip(),
        'apellidos': request.form.get('apellidos', '').strip(),
        'cedula': request.form.get('cedula', '').strip(),
        'perfil_profesional': request.form.get('perfil_profesional', '').strip(),
        'region': request.form.get('region', '').strip(),
        'unidad': request.form.get('unidad', '').strip(),
        'fecha_evento': request.form.get('fecha_evento', '').strip(),
        'registro_extemporaneo': request.form.get('registro_extemporaneo') == 'true'
    }

def validate_extemporaneous_form_data(form_data, evento):
    """
    Validar datos del formulario de registro extemporáneo.
    
    Args:
        form_data (dict): Datos del formulario a validar
        evento (dict): Documento del evento desde MongoDB
        
    Returns:
        tuple: (es_valido, mensajes_error)
    """
    errors = []
    
    # Validar campos requeridos
    required_fields = ['nombres', 'apellidos', 'cedula', 'perfil_profesional', 'region', 'unidad']
    for field in required_fields:
        if not form_data.get(field):
            field_names = {
                'nombres': 'Nombres',
                'apellidos': 'Apellidos', 
                'cedula': 'Cédula',
                'perfil_profesional': 'Perfil profesional',
                'region': 'Región',
                'unidad': 'Unidad'
            }
            errors.append(f'{field_names[field]} es requerido.')
    
    # Validar formato de cédula usando patrones existentes
    if form_data.get('cedula'):
        cedula = form_data['cedula']
        # Patrón de la validación JavaScript de la plantilla
        import re
        cedula_pattern = r'^(PE|E|N|\d{1,2}(AV|PI)?)-\d{1,4}-\d{1,6}$|^[A-Z]{2}\d{6,20}$'
        if not re.match(cedula_pattern, cedula):
            errors.append('Formato de cédula inválido.')
    
    # Validar fecha para eventos de múltiples días
    if evento:
        fecha_inicio = parse_event_date(evento.get('fecha_inicio'))
        fecha_fin = parse_event_date(evento.get('fecha_fin'))
        
        if fecha_inicio and fecha_fin and fecha_inicio.date() != fecha_fin.date():
            # Evento de múltiples días - selección de fecha es requerida
            if not form_data.get('fecha_evento'):
                errors.append('Debe seleccionar una fecha para este evento de múltiples días.')
            else:
                # Validar que la fecha seleccionada esté dentro del rango del evento
                try:
                    selected_date = datetime.strptime(form_data['fecha_evento'], '%Y-%m-%d').date()
                    if selected_date < fecha_inicio.date() or selected_date > fecha_fin.date():
                        errors.append('La fecha seleccionada no está dentro del rango del evento.')
                except ValueError:
                    errors.append('Formato de fecha inválido.')
    
    return len(errors) == 0, errors

def check_duplicate_extemporaneous_registration(cedula, codigo_evento, fecha_evento=None):
    """
    Verificar registro extemporáneo duplicado considerando la fecha.
    
    Permite al mismo participante en diferentes fechas con la misma lógica de nanoid que el registro presencial.
    Previene duplicados verdaderos (mismo participante, mismo evento, misma fecha).
    
    Args:
        cedula (str): Cédula del participante
        codigo_evento (str): Código del evento
        fecha_evento (str): Fecha del evento en formato YYYY-MM-DD (opcional)
        
    Returns:
        tuple: (es_duplicado, mensaje_error)
    """
    # Para eventos de un solo día o cuando no se proporciona fecha específica, usar la fecha de hoy
    if not fecha_evento:
        fecha_evento = datetime.now().strftime('%Y-%m-%d')
    
    # Convertir fecha_evento a formato indice_registro para compatibilidad
    indice_registro = datetime.strptime(fecha_evento, '%Y-%m-%d').strftime('%Y%m%d')
    
    # Verificar registro existente con misma cédula, evento y fecha
    # Esta consulta verifica tanto el nuevo campo fecha_evento como el campo legacy indice_registro
    existing_registration = collection_participantes.find_one({
        "cedula": cedula,
        "codigo_evento": codigo_evento,
        "rol": "participante",
        "$or": [
            {"fecha_evento": fecha_evento},  # Nuevo campo específico de fecha
            {"indice_registro": indice_registro}  # Campo legacy de fecha para compatibilidad
        ]
    })
    
    if existing_registration:
        # Verificar si es la misma fecha - esto es un duplicado verdadero
        existing_fecha = existing_registration.get('fecha_evento')
        existing_indice = existing_registration.get('indice_registro')
        
        # Comparar fechas - ya sea a través de fecha_evento o indice_registro
        is_same_date = (
            existing_fecha == fecha_evento or 
            existing_indice == indice_registro
        )
        
        if is_same_date:
            return True, "El participante ya está registrado en este evento para la fecha seleccionada."
    
    # No es duplicado - el mismo participante puede registrarse para diferentes fechas
    return False, None

def get_event_dates(evento):
    """
    Generar lista de fechas disponibles para eventos de múltiples días.
    
    Args:
        evento: Documento del evento desde MongoDB
        
    Returns:
        Lista de cadenas de fechas para el menú desplegable de selección
    """
    fecha_inicio = parse_event_date(evento.get('fecha_inicio'))
    fecha_fin = parse_event_date(evento.get('fecha_fin'))
    
    if not fecha_inicio:
        return []
    
    if not fecha_fin or fecha_inicio.date() == fecha_fin.date():
        # Evento de un solo día
        return [fecha_inicio.strftime('%Y-%m-%d')]
    
    # Generar rango de fechas para evento de múltiples días
    dates = []
    current_date = fecha_inicio
    while current_date.date() <= fecha_fin.date():
        dates.append(current_date.strftime('%Y-%m-%d'))
        current_date += timedelta(days=1)
    
    return dates

###
### Formulario de registro extemporáneo
###
@app.route('/registrar_extemporaneo/<codigo_evento>', methods=['GET', 'POST'])
@login_required
def registrar_extemporaneo(codigo_evento):
    """
    Manejar registro extemporáneo para usuarios autorizados.
    
    GET: Mostrar formulario de registro
    POST: Procesar envío de registro
    """
    # Obtener información del evento
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        # Registrar intento de acceso a evento inexistente
        log_event(f"Usuario [{current_user.email}] intentó registro extemporáneo para evento inexistente: {codigo_evento}")

        flash('Evento no encontrado.', 'error')
        return redirect(url_for('home'))

    if evento.get('evento_padre', False):
        flash("No se puede registrar directamente en un evento padre.", "error")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))

    # Verificar si el usuario es organizador
    es_organizador = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": current_user.cedula,
        "rol": {"$in": ["organizador", "coorganizador"]}
    }) is not None
    
    # Verificar permisos: administrador, denadoi, autor del evento, u organizador (si el evento no está cerrado)
    puede_registrar = (
        current_user.rol == 'administrador' or
        (evento.get('estado_evento') != 'cerrado' and (
            current_user.rol == 'denadoi' or
            (current_user.id == evento.get('autor') or current_user.id == evento.get('creado_por')) or
            es_organizador
        ))
    )
    
    if not puede_registrar:
        # Registrar intento de acceso no autorizado
        log_event(f"Usuario [{current_user.email}] intentó acceso no autorizado a registro extemporáneo para evento {codigo_evento} - Rol: {current_user.rol}")
        
        flash('No tienes permiso para acceder a esta función.', 'error')
        return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))
    
    if request.method == 'GET':
        # Registrar acceso al formulario
        log_event(f"Usuario [{current_user.email}] accedió al formulario de registro extemporáneo para evento {codigo_evento}")
        
        # Mostrar el formulario de registro
        afiche_750 = evento.get('afiche_750')
        afiche_url = url_for('static', filename='uploads/' + afiche_750.split('/')[-1]) if afiche_750 else None
        
        # Obtener fechas disponibles para eventos de múltiples días
        fechas_disponibles = get_event_dates(evento)
        
        return render_template('registrar_extemporaneo.html',
            codigo_evento=codigo_evento,
            evento=evento,
            nombre_evento=evento['nombre'],
            afiche_url=afiche_url,
            evento_cerrado=False,  # Los administradores pueden registrar incluso cuando el evento está cerrado
            fechas_disponibles=fechas_disponibles
        )
    
    else:  # Solicitud POST - procesar registro
        try:
            # Extraer datos del formulario usando nueva función de extracción
            form_data = extract_extemporaneous_form_data()
            
            # Validar datos del formulario usando nueva función de validación
            is_valid, error_messages = validate_extemporaneous_form_data(form_data, evento)
            if not is_valid:
                # Registrar fallo de validación
                log_event(f"Usuario [{current_user.email}] falló registro extemporáneo para evento {codigo_evento} - Errores de validación: {'; '.join(error_messages)}")
                
                for error in error_messages:
                    flash(error, 'error')
                return redirect(url_for('registrar_extemporaneo', codigo_evento=codigo_evento))
            
            # Verificar registro duplicado considerando la fecha
            is_duplicate, duplicate_error = check_duplicate_extemporaneous_registration(
                form_data['cedula'], 
                codigo_evento, 
                form_data.get('fecha_evento')
            )
            if is_duplicate:
                # Registrar intento de registro duplicado
                log_event(f"Usuario [{current_user.email}] falló registro extemporáneo para evento {codigo_evento} - Registro duplicado: {form_data['nombres']} {form_data['apellidos']} ({form_data['cedula']}) en fecha {form_data.get('fecha_evento', 'N/A')}")
                
                flash(duplicate_error, 'error')
                return redirect(url_for('registrar_extemporaneo', codigo_evento=codigo_evento))
            
            # Generar nanoid
            nanoid = generate_nanoid(form_data['cedula'], codigo_evento)
            
            # Determinar la fecha a usar para el registro
            fecha_evento = form_data.get('fecha_evento')
            if not fecha_evento:
                # Para eventos de un solo día, usar la fecha de inicio del evento
                fecha_inicio = parse_event_date(evento.get('fecha_inicio'))
                fecha_evento = fecha_inicio.strftime('%Y-%m-%d') if fecha_inicio else datetime.now().strftime('%Y-%m-%d')
            
            # Crear registro de participante
            timestamp = datetime.now()
            participant_record = {
                'nombres': form_data['nombres'],
                'apellidos': form_data['apellidos'],
                'cedula': form_data['cedula'],
                'rol': 'participante',
                'perfil': form_data['perfil_profesional'],
                'region': form_data['region'],
                'unidad': form_data['unidad'],
                'codigo_evento': codigo_evento,
                'nanoid': nanoid,
                'timestamp': timestamp,
                'indice_registro': datetime.strptime(fecha_evento, '%Y-%m-%d').strftime('%Y%m%d'),
                'fecha_evento': fecha_evento,  # Nuevo campo para registro específico de fecha
                'tipo_evento': 'Extemporáneo',
                'registro_extemporaneo': True,
                'administrador_registro': current_user.email
            }
            
            # Guardar en base de datos
            collection_participantes.insert_one(participant_record)
            
            # Registrar registro exitoso con detalles completos
            log_event(f"Usuario [{current_user.email}] registró extemporáneamente a {form_data['nombres']} {form_data['apellidos']} ({form_data['cedula']}) para el evento {codigo_evento} en fecha {fecha_evento}. Nanoid: {nanoid}, Región: {form_data['region']}, Unidad: {form_data['unidad']}")
            
            # Respuesta de éxito
            flash(f'Participante {form_data["nombres"]} {form_data["apellidos"]} registrado exitosamente.', 'success')
            return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))
            
        except Exception as e:
            # Registrar errores del sistema durante el registro
            log_event(f"Usuario [{current_user.email}] falló registro extemporáneo para evento {codigo_evento} - Error del sistema: {str(e)}")
            
            flash('Error interno del sistema. Por favor, inténtelo de nuevo.', 'error')
            return redirect(url_for('registrar_extemporaneo', codigo_evento=codigo_evento))

### Routes moved to /app/events/ module

### Docencia continua
###
### Administración de Colección de Eventos
###
@app.route('/tablero/bases-de-datos')
@app.route('/tablero/bases-de-datos/page/<int:page>')
@login_required
def db_eventos(page=1):
    # Verificar si el usuario es administrador
    if current_user.rol != 'administrador':
        flash('No tienes permiso para acceder a esta página.', 'error')
        return redirect(url_for('home'))

    eventos_por_pagina = 50
    skip = (page - 1) * eventos_por_pagina

    # Obtener todos los eventos
    eventos = list(collection_eventos.find().sort("fecha_inicio", -1).skip(skip).limit(eventos_por_pagina))
    total_eventos = collection_eventos.count_documents({})
    total_paginas = (total_eventos + eventos_por_pagina - 1) // eventos_por_pagina

    # Obtener todos los campos posibles de la colección
    campos = set()
    for evento in eventos:
        campos.update(evento.keys())
    
    # Asegurar que campos importantes siempre estén presentes
    campos_importantes = ['codigo_evento', 'nombre', 'fecha_inicio', 'fecha_fin', 'estado_evento', 'unidad_ejecutora', 'tipo', 'modalidad', 'carga_horaria']
    campos.update(campos_importantes)
    
    campos = sorted(campos)  # ordenamos alfabéticamente para la tabla

    return render_template('bd.html',
        eventos=eventos,
        campos=campos,
        page=page,
        total_paginas=total_paginas,
        total_eventos=total_eventos)

###
### Actualizar campo de evento
###
@app.route('/actualizar_campo_evento', methods=['POST'])
@login_required
def actualizar_campo_evento():
    if current_user.rol != 'administrador':
        return jsonify({'success': False, 'error': 'No tienes permiso para realizar esta acción'})

    data = request.get_json()
    codigo_evento = data.get('codigo_evento')
    campo = data.get('campo')
    valor = data.get('valor', '')

    if not all([codigo_evento, campo]):
        return jsonify({'success': False, 'error': 'Faltan datos requeridos'})

    try:
        # Actualizar el campo específico
        result = collection_eventos.update_one(
            {'codigo': codigo_evento},  # Cambiado de codigo_evento a codigo
            {'$set': {campo: valor}}
        )

        if result.modified_count > 0 or result.matched_count > 0:
            return jsonify({'success': True})
        else:
            return jsonify({'success': False, 'error': 'No se pudo actualizar el campo'})

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

###
### Participantes huérfanos (sin evento asociado)
###
@app.route('/tablero/bases-de-datos/participantes-huerfanos')
@app.route('/tablero/bases-de-datos/participantes-huerfanos/page/<int:page>')
@login_required
def participantes_huerfanos(page=1):
    # Verificar si el usuario es administrador
    if current_user.rol != 'administrador':
        flash('No tienes permiso para acceder a esta página.', 'error')
        return redirect(url_for('home'))

    participantes_por_pagina = 50
    skip = (page - 1) * participantes_por_pagina

    # Obtener todos los códigos de eventos existentes
    codigos_eventos_existentes = set()
    for evento in collection_eventos.find({}, {"codigo": 1}):
        codigos_eventos_existentes.add(evento.get('codigo'))

    # Obtener participantes cuyo codigo_evento no existe en la colección de eventos
    participantes_huerfanos = []
    total_participantes = 0
    
    # Obtener todos los participantes
    todos_participantes = collection_participantes.find()
    
    for participante in todos_participantes:
        codigo_evento = participante.get('codigo_evento')
        if codigo_evento not in codigos_eventos_existentes:
            participantes_huerfanos.append(participante)
    
    total_participantes = len(participantes_huerfanos)
    
    # Aplicar paginación
    participantes_paginados = participantes_huerfanos[skip:skip + participantes_por_pagina]
    total_paginas = (total_participantes + participantes_por_pagina - 1) // participantes_por_pagina

    # Obtener todos los campos posibles
    campos = set()
    for participante in participantes_paginados:
        campos.update(participante.keys())
    
    campos = sorted(campos)

    return render_template('bd_huerfanos.html',
        participantes=participantes_paginados,
        campos=campos,
        page=page,
        total_paginas=total_paginas,
        total_participantes=total_participantes)

###
### Eliminar participantes huérfanos en lote
###
@app.route('/tablero/bases-de-datos/eliminar-huerfanos-lote', methods=['POST'])
@login_required
def eliminar_huerfanos_lote():
    if current_user.rol != 'administrador':
        return jsonify({'success': False, 'error': 'No tienes permiso para realizar esta acción'})

    try:
        # Obtener todos los códigos de eventos existentes
        codigos_eventos_existentes = set()
        for evento in collection_eventos.find({}, {"codigo": 1}):
            codigos_eventos_existentes.add(evento.get('codigo'))

        # Eliminar participantes cuyo codigo_evento no existe
        result = collection_participantes.delete_many({
            "codigo_evento": {"$nin": list(codigos_eventos_existentes)}
        })

        log_event(f"Usuario [{current_user.email}] eliminó {result.deleted_count} participantes huérfanos.")
        
        return jsonify({
            'success': True, 
            'deleted_count': result.deleted_count,
            'message': f'Se eliminaron {result.deleted_count} participantes huérfanos.'
        })

    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

###
### Colección de participantes de evento
###
@app.route("/tablero/bases-de-datos/<codigo_evento>")
def db_individual(codigo_evento):
    documentos = list(collection_participantes.find({"codigo_evento": codigo_evento}))
    total_registros = len(documentos)
    
    # Obtener el evento para mostrar su título
    evento = collection_eventos.find_one({"codigo_evento": codigo_evento})
    
    # Obtener todos los campos usados
    campos = set()
    for doc in documentos:
        campos.update(doc.keys())
    
    campos = sorted(campos)  # ordenamos alfabéticamente para la tabla
    
    return render_template("bd_individual.html", 
        codigo_evento=codigo_evento,
        campos=campos, 
        datos=documentos,
        total_registros=total_registros,
        evento=evento
    )

###
### Administración de Colección de Evaluaciones (EVA)
###
@app.route('/tablero/bases-de-datos/evaluaciones')
@app.route('/tablero/bases-de-datos/evaluaciones/page/<int:page>')
@login_required
def db_evaluaciones(page=1):
    # Verificar si el usuario es administrador
    if current_user.rol != 'administrador':
        flash('No tienes permiso para acceder a esta página.', 'error')
        return redirect(url_for('home'))

    evaluaciones_por_pagina = 50
    skip = (page - 1) * evaluaciones_por_pagina

    # Obtener todas las evaluaciones
    evaluaciones = list(collection_eva.find().sort("codigo_evento", -1).skip(skip).limit(evaluaciones_por_pagina))
    total_evaluaciones = collection_eva.count_documents({})
    total_paginas = (total_evaluaciones + evaluaciones_por_pagina - 1) // evaluaciones_por_pagina

    # Obtener todos los campos posibles de la colección
    campos = set()
    for evaluacion in evaluaciones:
        campos.update(evaluacion.keys())
    
    # Asegurar que campos importantes siempre estén presentes
    campos_importantes = ['codigo_evento', 'tipo', 'orden', 'titulo', 'descripcion', 'preguntas']
    campos.update(campos_importantes)
    
    campos = sorted(campos)  # ordenamos alfabéticamente para la tabla

    return render_template('bd_evaluaciones.html',
        evaluaciones=evaluaciones,
        campos=campos,
        page=page,
        total_paginas=total_paginas,
        total_evaluaciones=total_evaluaciones)

###
### Administración de Colección de Resultados de Exámenes
###
@app.route('/tablero/bases-de-datos/resultados-examenes')
@app.route('/tablero/bases-de-datos/resultados-examenes/page/<int:page>')
@login_required
def db_resultados_examenes(page=1):
    # Verificar si el usuario es administrador
    if current_user.rol != 'administrador':
        flash('No tienes permiso para acceder a esta página.', 'error')
        return redirect(url_for('home'))

    resultados_por_pagina = 50
    skip = (page - 1) * resultados_por_pagina

    # Obtener todos los resultados de exámenes
    resultados = list(collection_exam_results.find().sort("fecha_envio", -1).skip(skip).limit(resultados_por_pagina))
    total_resultados = collection_exam_results.count_documents({})
    total_paginas = (total_resultados + resultados_por_pagina - 1) // resultados_por_pagina

    # Obtener todos los campos posibles de la colección
    campos = set()
    for resultado in resultados:
        campos.update(resultado.keys())
    
    # Asegurar que campos importantes siempre estén presentes
    campos_importantes = ['codigo_evento', 'cedula_participante', 'orden_examen', 'calificacion', 'intento', 'fecha_envio']
    campos.update(campos_importantes)
    
    campos = sorted(campos)  # ordenamos alfabéticamente para la tabla

    return render_template('bd_resultados_examenes.html',
        resultados=resultados,
        campos=campos,
        page=page,
        total_paginas=total_paginas,
        total_resultados=total_resultados)

###
### Actualizar campo de evaluación
###
@app.route('/actualizar_campo_evaluacion', methods=['POST'])
@login_required
def actualizar_campo_evaluacion():
    if current_user.rol != 'administrador':
        return jsonify({'success': False, 'error': 'No tienes permiso para realizar esta acción'})

    data = request.get_json()
    evaluacion_id = data.get('evaluacion_id')
    campo = data.get('campo')
    valor = data.get('valor', '')

    if not all([evaluacion_id, campo]):
        return jsonify({'success': False, 'error': 'Faltan datos requeridos'})

    try:
        # Convertir el ID a ObjectId
        from bson import ObjectId
        object_id = ObjectId(evaluacion_id)
        
        # Actualizar el campo
        result = collection_eva.update_one(
            {'_id': object_id},
            {'$set': {campo: valor}}
        )
        
        if result.modified_count > 0:
            log_event(f"Usuario [{current_user.email}] actualizó el campo '{campo}' de la evaluación {evaluacion_id}")
            return jsonify({'success': True})
        else:
            return jsonify({'success': False, 'error': 'No se pudo actualizar el campo'})
            
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

###
### Actualizar campo de resultado de examen
###
@app.route('/actualizar_campo_resultado_examen', methods=['POST'])
@login_required
def actualizar_campo_resultado_examen():
    if current_user.rol != 'administrador':
        return jsonify({'success': False, 'error': 'No tienes permiso para realizar esta acción'})

    data = request.get_json()
    resultado_id = data.get('resultado_id')
    campo = data.get('campo')
    valor = data.get('valor', '')

    if not all([resultado_id, campo]):
        return jsonify({'success': False, 'error': 'Faltan datos requeridos'})

    try:
        # Convertir el ID a ObjectId
        from bson import ObjectId
        object_id = ObjectId(resultado_id)
        
        # Convertir valor numérico si es necesario
        if campo in ['calificacion', 'intento', 'orden_examen']:
            try:
                valor = float(valor) if campo == 'calificacion' else int(valor)
            except ValueError:
                return jsonify({'success': False, 'error': 'Valor numérico inválido'})
        
        # Actualizar el campo
        result = collection_exam_results.update_one(
            {'_id': object_id},
            {'$set': {campo: valor}}
        )
        
        if result.modified_count > 0:
            log_event(f"Usuario [{current_user.email}] actualizó el campo '{campo}' del resultado de examen {resultado_id}")
            return jsonify({'success': True})
        else:
            return jsonify({'success': False, 'error': 'No se pudo actualizar el campo'})
            
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

###
### Administración de Colección de Encuestas
###
@app.route('/tablero/bases-de-datos/encuestas')
@app.route('/tablero/bases-de-datos/encuestas/page/<int:page>')
@login_required
def db_encuestas(page=1):
    # Verificar si el usuario es administrador
    if current_user.rol != 'administrador':
        flash('No tienes permiso para acceder a esta página.', 'error')
        return redirect(url_for('home'))

    encuestas_por_pagina = 50
    skip = (page - 1) * encuestas_por_pagina

    # Obtener filtros desde los parámetros de la URL
    codigo_evento_filtro = request.args.get('codigo_evento', '').strip()
    year_filtro = request.args.get('year', '').strip()
    month_filtro = request.args.get('month', '').strip()
    
    # Construir el filtro de búsqueda
    filtro = {}
    if codigo_evento_filtro:
        filtro['codigo_evento'] = codigo_evento_filtro
    
    if year_filtro:
        try:
            year_int = int(year_filtro)
            filtro['fecha'] = {'$regex': f'^{year_int}'}
        except ValueError:
            pass
    
    if month_filtro and year_filtro:
        try:
            month_int = int(month_filtro)
            if 1 <= month_int <= 12:
                mes_str = f'{month_int:02d}'
                filtro['fecha'] = {'$regex': f'^{year_filtro}-{mes_str}'}
        except ValueError:
            pass

    # Obtener encuestas con filtro aplicado
    encuestas = list(collection_encuestas.find(filtro).sort("fecha", -1).skip(skip).limit(encuestas_por_pagina))
    total_encuestas = collection_encuestas.count_documents(filtro)
    total_paginas = (total_encuestas + encuestas_por_pagina - 1) // encuestas_por_pagina

    # Obtener todos los campos posibles de la colección de encuestas
    campos = set()
    for encuesta in encuestas:
        campos.update(encuesta.keys())
        # También incluir campos de las respuestas si existen
        if 'respuestas' in encuesta and isinstance(encuesta['respuestas'], dict):
            for key in encuesta['respuestas'].keys():
                campos.add(f"respuestas.{key}")
    
    # Asegurar que campos importantes siempre estén presentes
    campos_importantes = ['codigo_evento', 'fecha', 'respuestas']
    campos.update(campos_importantes)
    
    campos = sorted(campos)  # ordenamos alfabéticamente para la tabla

    # Expandir las respuestas para mostrarlas en la tabla
    encuestas_expandidas = []
    for encuesta in encuestas:
        encuesta_expandida = encuesta.copy()
        if 'respuestas' in encuesta and isinstance(encuesta['respuestas'], dict):
            for key, value in encuesta['respuestas'].items():
                encuesta_expandida[f"respuestas.{key}"] = value
        encuestas_expandidas.append(encuesta_expandida)

    # Obtener lista única de códigos de evento para el dropdown
    codigos_eventos = collection_encuestas.distinct('codigo_evento')
    codigos_eventos = sorted([codigo for codigo in codigos_eventos if codigo])  # Filtrar valores vacíos y ordenar

    # Obtener años disponibles desde la colección usando agregación
    # Maneja tanto fechas string como datetime
    pipeline = [
        {'$match': {'fecha': {'$exists': True, '$ne': None}}},
        {'$project': {
            'year': {
                '$year': {
                    '$cond': {
                        'if': {'$eq': [{'$type': '$fecha'}, 'string']},
                        'then': {'$dateFromString': {'dateString': '$fecha', 'onError': None}},
                        'else': '$fecha'
                    }
                }
            }
        }},
        {'$match': {'year': {'$ne': None}}},
        {'$group': {'_id': '$year'}},
        {'$sort': {'_id': -1}}
    ]
    years_result = list(collection_encuestas.aggregate(pipeline))
    years = [doc['_id'] for doc in years_result if doc.get('_id')]

    # Meses disponibles
    meses = [
        (1, 'Enero'), (2, 'Febrero'), (3, 'Marzo'), (4, 'Abril'),
        (5, 'Mayo'), (6, 'Junio'), (7, 'Julio'), (8, 'Agosto'),
        (9, 'Septiembre'), (10, 'Octubre'), (11, 'Noviembre'), (12, 'Diciembre')
    ]

    return render_template('bd_encuestas.html',
        encuestas=encuestas_expandidas,
        campos=campos,
        page=page,
        total_paginas=total_paginas,
        total_encuestas=total_encuestas,
        codigo_evento_filtro=codigo_evento_filtro,
        codigos_eventos=codigos_eventos,
        year_filtro=year_filtro,
        month_filtro=month_filtro,
        years=years,
        meses=meses)

###
### Descargar encuestas en CSV
###
@app.route('/tablero/bases-de-datos/encuestas/csv')
@login_required
def descargar_encuestas_csv():
    if current_user.rol != 'administrador':
        flash('No tienes permiso para acceder a esta página.', 'error')
        return redirect(url_for('home'))

    # Obtener filtros desde los parámetros de la URL
    codigo_evento_filtro = request.args.get('codigo_evento', '').strip()
    year_filtro = request.args.get('year', '').strip()
    month_filtro = request.args.get('month', '').strip()
    
    # Construir el filtro de búsqueda
    filtro = {}
    if codigo_evento_filtro:
        filtro['codigo_evento'] = codigo_evento_filtro
    
    if year_filtro:
        try:
            year_int = int(year_filtro)
            filtro['fecha'] = {'$regex': f'^{year_int}'}
        except ValueError:
            pass
    
    if month_filtro and year_filtro:
        try:
            month_int = int(month_filtro)
            if 1 <= month_int <= 12:
                mes_str = f'{month_int:02d}'
                filtro['fecha'] = {'$regex': f'^{year_filtro}-{mes_str}'}
        except ValueError:
            pass

    # Obtener todas las encuestas con filtro aplicado (sin paginación)
    encuestas = list(collection_encuestas.find(filtro).sort("fecha", -1))

    if not encuestas:
        flash('No hay encuestas para descargar con los filtros seleccionados.', 'warning')
        return redirect(url_for('db_encuestas', year=year_filtro, month=month_filtro, codigo_evento=codigo_evento_filtro))

    # Obtener todos los campos posibles
    campos = set()
    for encuesta in encuestas:
        campos.update(encuesta.keys())
        if 'respuestas' in encuesta and isinstance(encuesta['respuestas'], dict):
            for key in encuesta['respuestas'].keys():
                campos.add(f"respuestas.{key}")
    
    campos_importantes = ['_id', 'codigo_evento', 'fecha', 'cedula']
    for campo in campos_importantes:
        campos.add(campo)
    campos = sorted(campos)

    # Generar CSV
    import csv
    import io
    
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Encabezados
    writer.writerow(campos)
    
    # Filas
    for encuesta in encuestas:
        fila = []
        for campo in campos:
            if campo == '_id':
                valor = str(encuesta.get(campo, ''))
            elif campo.startswith('respuestas.'):
                respuesta_key = campo.replace('respuestas.', '')
                valor = encuesta.get('respuestas', {}).get(respuesta_key, '')
            else:
                valor = encuesta.get(campo, '')
            fila.append(str(valor) if valor is not None else '')
        writer.writerow(fila)
    
    output.seek(0)
    
    # Generar nombre de archivo
    nombre_archivo = 'encuestas'
    if year_filtro:
        nombre_archivo += f'_{year_filtro}'
    if month_filtro:
        nombre_archivo += f'_{month_filtro}'
    if codigo_evento_filtro:
        nombre_archivo += f'_{codigo_evento_filtro}'
    nombre_archivo += '.csv'
    
    return Response(
        output.getvalue(),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename={nombre_archivo}'}
    )

###
### Eliminar encuesta desde vista de BD
###
@app.route('/eliminar_encuesta_bd/<id_encuesta>', methods=['POST'])
@login_required
def eliminar_encuesta_bd(id_encuesta):
    if current_user.rol != 'administrador':
        flash('No tienes permisos para eliminar encuestas.', 'error')
        return redirect(url_for('db_encuestas'))

    try:
        encuesta = collection_encuestas.find_one({'_id': ObjectId(id_encuesta)})
    except Exception:
        encuesta = None
    
    if encuesta:
        codigo_evento = encuesta.get('codigo_evento', 'N/A')
        
        collection_encuestas.delete_one({'_id': ObjectId(id_encuesta)})
        
        log_event(f"Usuario [{current_user.email}] eliminó encuesta del evento {codigo_evento}.")
        flash('Encuesta eliminada correctamente.', 'success')
    else:
        flash('Encuesta no encontrada.', 'error')
    
    return redirect(url_for('db_encuestas'))

###
### Actualizar campo de participante
###
@app.route('/actualizar_campo_participante', methods=['POST'])
@login_required
def actualizar_campo_participante():
    if current_user.rol != 'administrador':
        return jsonify({'success': False, 'error': 'No tienes permiso para realizar esta acción'})

    try:
        data = request.get_json()
        if not data:
            return jsonify({'success': False, 'error': 'No se recibieron datos JSON'})

        nanoid = data.get('nanoid')
        campo = data.get('campo')
        valor = data.get('valor', '')

        print(f"Recibida solicitud para actualizar: nanoid={nanoid}, campo={campo}, valor={valor}")

        if not all([nanoid, campo]):
            return jsonify({'success': False, 'error': 'Faltan datos requeridos'})

        # Verificar si el participante existe
        participante = collection_participantes.find_one({'nanoid': nanoid})
        if not participante:
            return jsonify({'success': False, 'error': 'Participante no encontrado'})

        # Actualizar el campo específico
        result = collection_participantes.update_one(
            {'nanoid': nanoid},
            {'$set': {campo: valor}}
        )

        #print(f"Resultado de la actualización: modified={result.modified_count}, matched={result.matched_count}")

        if result.modified_count > 0 or result.matched_count > 0:
            return jsonify({'success': True})
        else:
            return jsonify({'success': False, 'error': 'No se pudo actualizar el campo'})

    except Exception as e:
        logger.error(f"Error en actualizar_campo_participante: {str(e)}")
        return jsonify({'success': False, 'error': str(e)})

###
### Eliminar participante desde vista de BD
###
@app.route('/eliminar_participante_bd/<codigo_evento>/<id_participante>', methods=['POST'])
@app.route('/eliminar_participante_bd/<codigo_evento>/<id_participante>/<origen>', methods=['POST'])
@login_required
def eliminar_participante_bd(codigo_evento, id_participante, origen=None):
    if current_user.rol != 'administrador':
        flash('No tienes permisos para eliminar participantes.', 'error')
        if origen == 'huerfanos':
            # Mantener la página actual si viene de huérfanos
            page = request.args.get('page', 1, type=int)
            return redirect(url_for('participantes_huerfanos', page=page))
        return redirect(url_for('db_individual', codigo_evento=codigo_evento))

    try:
        participante = collection_participantes.find_one({'_id': ObjectId(id_participante), 'codigo_evento': codigo_evento})
    except Exception:
        participante = None
    
    if participante:
        cedula = participante.get('cedula', '')
        rol = participante.get('rol', '')
        
        # Si es un presentador de póster, eliminar también sus pósters y evaluaciones
        if rol == 'presentador_poster':
            # Obtener todos los pósters del participante
            posters = list(collection_posters.find({
                "cedula": cedula,
                "codigo_evento": codigo_evento
            }))
            
            # Eliminar evaluaciones de todos los pósters
            nanoids_posters = [p['nanoid'] for p in posters]
            if nanoids_posters:
                result_evaluaciones = collection_evaluaciones_poster.delete_many({
                    "codigo_evento": codigo_evento,
                    "nanoid_poster": {"$in": nanoids_posters}
                })
                num_evaluaciones = result_evaluaciones.deleted_count
            else:
                num_evaluaciones = 0
            
            # Eliminar todos los pósters
            result_posters = collection_posters.delete_many({
                "cedula": cedula,
                "codigo_evento": codigo_evento
            })
            num_posters = result_posters.deleted_count
            
            if origen == 'huerfanos':
                log_event(f"Usuario [{current_user.email}] eliminó participante huérfano {participante.get('nombres', '')} {participante.get('apellidos', '')} del evento inexistente {codigo_evento}. Se eliminaron {num_posters} póster(es) y {num_evaluaciones} evaluación(es).")
            else:
                log_event(f"Usuario [{current_user.email}] eliminó participante {participante.get('nombres', '')} {participante.get('apellidos', '')} del evento {codigo_evento}. Se eliminaron {num_posters} póster(es) y {num_evaluaciones} evaluación(es).")
            flash(f'Participante eliminado correctamente. Se eliminaron {num_posters} póster(es) y {num_evaluaciones} evaluación(es).', 'success')
        else:
            if origen == 'huerfanos':
                log_event(f"Usuario [{current_user.email}] eliminó participante huérfano {participante.get('nombres', '')} {participante.get('apellidos', '')} del evento inexistente {codigo_evento}.")
            else:
                log_event(f"Usuario [{current_user.email}] eliminó participante {participante.get('nombres', '')} {participante.get('apellidos', '')} del evento {codigo_evento}.")
            flash('Participante eliminado correctamente.', 'success')
        
        collection_participantes.delete_one({'_id': ObjectId(id_participante), 'codigo_evento': codigo_evento})
    else:
        flash('Participante no encontrado.', 'error')
    
    # Redirigir según el origen
    if origen == 'huerfanos':
        # Mantener la página actual si viene de huérfanos
        page = request.args.get('page', 1, type=int)
        return redirect(url_for('participantes_huerfanos', page=page))
    return redirect(url_for('db_individual', codigo_evento=codigo_evento))

### Routes moved to /app/events/ module
    # Recuperar participantes registrados para el evento específico
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    # Consultar participantes (los ordenaremos en Python para mejor control)
    participantes_cursor = collection_participantes.find({"codigo_evento": codigo_evento})

    total_participantes = collection_participantes.count_documents({"codigo_evento": codigo_evento, "rol": "participante"})
    total_ponentes = collection_participantes.count_documents({"codigo_evento": codigo_evento, "rol": {"$in": ['ponente', 'tallerista', 'instructor']}})

    participantes = list(participantes_cursor)

    # Convertir el campo timestamp a datetime si es una cadena
    for participante in participantes:
        if isinstance(participante.get('timestamp'), str):
            try:
                participante['timestamp'] = datetime.fromisoformat(participante['timestamp'].replace('Z', '+00:00'))
            except (ValueError, AttributeError):
                # Si hay un error en la conversión, establecer la fecha actual
                participante['timestamp'] = datetime.now()

    # Ordenar participantes por fecha - priorizar fecha_evento para participantes extemporáneos
    def get_sort_date(participante):
        # Para participantes extemporáneos, usar fecha_evento
        if participante.get('fecha_evento'):
            try:
                return datetime.strptime(participante['fecha_evento'], '%Y-%m-%d')
            except (ValueError, TypeError):
                pass
        # Para participantes regulares o si falla el parseo de fecha_evento, usar timestamp
        return participante.get('timestamp', datetime.min)

    # Ordenar participantes por la fecha determinada
    participantes.sort(key=get_sort_date)

    estado_evento = evento.get('estado_evento', 'borrador')

    # Verificar permisos de edición
    puede_editar = False
    
    # Si el usuario es denadoi o administrador, puede editar sin restricciones
    if current_user.rol in ['denadoi', 'administrador']:
        puede_editar = True
    else:
        # Verificar si el usuario tiene rol de organizador, coorganizador o apoyo operativo en este evento
        participante_usuario = collection_participantes.find_one({
            "codigo_evento": codigo_evento,
            "cedula": str(current_user.cedula),
            "rol": {"$in": ["organizador", "coorganizador", "apoyo operativo"]}
        })
        puede_editar = participante_usuario is not None

    es_organizador = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": str(current_user.cedula),
        "rol": "coorganizador"
    }) is not None

    return render_template('participantes.html',
        participantes=participantes,
        total_participantes=total_participantes,
        total_ponentes=total_ponentes,
        evento=evento,
        nombre_evento=evento['nombre'],
        estado_evento=estado_evento,
        es_organizador=es_organizador,
        puede_editar=puede_editar,
    )

###
### Exportar participantes en CSV
###
from flask import make_response
import csv
import io

PERFILES_MAP = {
    "medico_general": "Médico General - Consulta Externa",
    "medico_urgencias": "Médico General - Urgencias",
    "medico_administrativo": "Médico Administrativo",
    "medico_especialista": "Médico Especialista",
    "medico_investigador": "Médico Investigador",
    "medico_residente": "Médico Residente",
    "medico_interno": "Médico Interno",
    "odontologo": "Odontólogo(a)",
    "odontologo_especialista": "Odontólogo(a) Especialista",
    "odontologo_interno": "Odontólogo interno",
    "tao": "Técnico en asistencia odontológica",
    "enfermera_especialista": "Enfermera(o) Especializada(o)",
    "enfermero": "Enfermera(o)",
    "tecnico_enfermeria": "Técnico en Enfermería",
    "asistente_clinica": "Asistente Clínica",
    "laboratorista": "Laboratorista",
    "tecnico_laboratorio": "Técnico de Laboratorio",
    "farmaceutico": "Farmacéutico(a)",
    "tecnico_farmacia": "Técnico de Farmacia",
    "reges": "Estadístico de Salud",
    "fisioterapeuta": "Fisioterapeuta",
    "fonoaudiologo": "Fonoaudiólogo(a)",
    "psicologo": "Psicólogo(a)",
    "nutricionista": "Nutricionista",
    "lic_tecnologia_ortopedica": "Licenciado en Tecnología Ortopédica",
    "estudiante_salud": "Estudiante",
    "citologo": "Citólogos",
    "histotecnologo": "Histotecnólogo",
    "quimico": "Químico",
    "lic_um": "Licenciado en Urgencias Médicas y Desastres",
    "tum": "Técnico en Urgencias Médicas y Desastres",
    "lic_rx": "Licenciado en Radiología e Imágenes Médicas",
    "tec_rx": "Técnico en Radiología e Imágenes Médicas",
    "lic_sso": "Licenciado en Salud y Seguridad Ocupacional",
    "tec_sso": "Técnico en Salud y Seguridad Ocupacional",
    "lic_tx_so": "Licenciado en Terapia Ocupacional",
    "ing_so": "Ingeniero en Salud Ocupacional",
    "higienista": "Higienista",
    "terapia_respiratoria": "Terapia Respiratoria",
    "trabajador_social": "Trabajador Social",
    "administrativo": "Administrativo",
    "otro": "Otro"
}

REGION_MAP = {
    "panama": "Panamá Metro",
    "sanmiguelito": "San Miguelito",
    "panamaoeste": "Panamá Oeste",
    "panamaeste": "Panamá Este",
    "bocasdeltoro": "Bocas del Toro",
    "cocle": "Coclé",
    "colon": "Colón",
    "chiriqui": "Chiriquí",
    "herrera": "Herrera",
    "lossantos": "Los Santos",
    "veraguas": "Veraguas"
}

### Routes moved to /app/events/ module

###
### Formulario de creación de evento
###
### Routes moved to /app/events/ module

###
### Copiar evento
###

def copiar_evento(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    
    if not evento:
        flash("Evento no encontrado", "danger")
        return redirect(url_for('listar_eventos'))
    
    campos_copiar = {
        'nombre': evento.get('nombre', ''),
        'region': evento.get('region', ''),
        'unidad_ejecutora': evento.get('unidad_ejecutora', ''),
        'lugar': evento.get('lugar', ''),
        'modalidad': evento.get('modalidad', ''),
        'tipo': evento.get('tipo', ''),
        'cupos': evento.get('cupos', ''),
        'carga_horaria': evento.get('carga_horaria', ''),
        'descripcion': evento.get('descripcion', ''),
    }
    
    return redirect(url_for('crear_evento', **campos_copiar))

###
### Ver detalles de evento
###

def ver_evento(codigo_evento):
    # Obtener el evento actual de la base de datos
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    
    # Verificar si el usuario es organizador
    es_organizador = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": str(current_user.cedula),
        "rol": "coorganizador"
    }) is not None
    evento["es_organizador"] = es_organizador

    autor_evento = None
    if evento.get("autor"):
        autor_evento = collection_usuarios.find_one(
            {"_id": ObjectId(evento["autor"])},
            {"nombres": 1, "apellidos": 1, "email": 1}
        )

    usuarios = None
    if current_user.rol == 'administrador':
        usuarios = list(collection_usuarios.find(
            {"rol": {"$ne": "administrador"}},
            {"nombres": 1, "apellidos": 1, "email": 1}
        ).sort([("nombres", 1), ("apellidos", 1)]))

    return render_template('ver_evento.html', evento=evento, validate_certificate_template=validate_certificate_template, validate_attendance_template=validate_attendance_template, usuarios=usuarios, autor_evento=autor_evento)

###
### Cambiar autor de evento
###
### Routes moved to /app/events/ module

###
### Editar evento
###
### Routes moved to /app/events/ module

###
### Eliminar archivos adjuntos del evento
###
@app.route('/eliminar_archivo_evento/<codigo_evento>/<tipo_archivo>', methods=['POST'])
@login_required
def eliminar_archivo_evento(codigo_evento, tipo_archivo):
    from app.events.services import check_user_can_edit_event
    # Obtener el evento actual de la base de datos
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    if not evento:
        flash("Evento no encontrado", "error")
        return redirect(url_for('events.listar_eventos'))

    if not check_user_can_edit_event(evento, current_user, collection_participantes):
        if evento.get('estado_evento') == 'cerrado':
            flash("Los eventos cerrados solo pueden ser editados por un administrador.", "error")
        else:
            flash("No tienes permisos para editar este evento", "error")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))

    # Determinar qué archivo eliminar basado en el tipo
    archivo_path = None
    campo_db = None
    
    if tipo_archivo == 'afiche':
        archivo_path = evento.get('afiche')
        archivo_750_path = evento.get('afiche_750')
        campo_db = 'afiche'
        campo_750_db = 'afiche_750'
    elif tipo_archivo == 'fondo':
        archivo_path = evento.get('fondo')
        campo_db = 'fondo'
    elif tipo_archivo == 'programa':
        archivo_path = evento.get('programa')
        campo_db = 'programa'
    elif tipo_archivo == 'certificado':
        archivo_path = evento.get('certificado')
        campo_db = 'certificado'
    elif tipo_archivo == 'constancia':
        archivo_path = evento.get('constancia')
        campo_db = 'constancia'
    else:
        flash("Tipo de archivo no válido", "error")
        return redirect(url_for('events.editar_evento', codigo_evento=codigo_evento))

    # Eliminar el archivo físico si existe
    if archivo_path and os.path.exists(archivo_path):
        try:
            os.remove(archivo_path)
            log_event(f"Usuario [{current_user.email}] ha eliminado el afiche de evento: {archivo_path}.")
        except Exception as e:
            flash(f"Error al eliminar el archivo: {str(e)}", "error")
            log_event(f"Error al eliminar archivo físico {archivo_path}: {str(e)}")
            return redirect(url_for('events.editar_evento', codigo_evento=codigo_evento))

    # Eliminar el archivo redimensionado si existe (solo para afiche)
    if tipo_archivo == 'afiche' and archivo_750_path and os.path.exists(archivo_750_path):
        try:
            os.remove(archivo_750_path)
            log_event(f"Usuario [{current_user.email}] ha eliminado el afiche de evento redimensionado: {archivo_750_path}.")
        except Exception as e:
            flash(f"Error al eliminar el archivo redimensionado: {str(e)}", "error")
            log_event(f"Error al eliminar archivo redimensionado {archivo_750_path}: {str(e)}")
            return redirect(url_for('events.editar_evento', codigo_evento=codigo_evento))

    # Actualizar la base de datos
    update_data = {campo_db: None}
    if tipo_archivo == 'afiche':
        update_data[campo_750_db] = None

    try:
        result = collection_eventos.update_one(
            {"codigo": codigo_evento},
            {"$set": update_data}
        )
        
        if result.modified_count == 0:
            flash("Error al actualizar la base de datos", "error")
            log_event(f"Error: No se pudo actualizar la base de datos para el evento {codigo_evento}")
            return redirect(url_for('events.editar_evento', codigo_evento=codigo_evento))
            
        log_event(f"Usuario [{current_user.email}] ha actualizado el evento {codigo_evento}: {update_data}.")
    except Exception as e:
        flash(f"Error al actualizar la base de datos: {str(e)}", "error")
        log_event(f"Error al actualizar la base de datos para el evento {codigo_evento}: {str(e)}")
        return redirect(url_for('events.editar_evento', codigo_evento=codigo_evento))

    flash(f"Archivo {tipo_archivo} eliminado exitosamente", "success")
    return redirect(url_for('events.editar_evento', codigo_evento=codigo_evento))

###
### Resumen de evento
###
@app.route('/resumen/<codigo_evento>')
def resumen_evento(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    if not evento:
        abort(404)

    enrich_event_with_authors(evento, collection_usuarios, collection_participantes)

    if evento.get("unidad_ejecutora"):
        unidad = collection_unidades.find_one({
            "nombre": evento["unidad_ejecutora"],
            "activo": True
        }, {"slug": 1, "categoria": 1})
        if unidad:
            evento["unidad_slug"] = unidad["slug"]
            evento["unidad_categoria"] = unidad.get("categoria", "")

    puede_editar = False
    if current_user.is_authenticated:
        if current_user.rol in ('administrador', 'denadoi'):
            puede_editar = True
        elif (str(current_user.id) == str(evento.get('autor', '')) or str(current_user.id) == str(evento.get('creado_por'))):
            puede_editar = True
        else:
            es_organizador = collection_participantes.find_one({
                "codigo_evento": codigo_evento,
                "cedula": str(current_user.cedula),
                "rol": {"$in": ["organizador", "coorganizador"]}
            })
            puede_editar = es_organizador is not None

    return render_template('resumen_evento.html', evento=evento, puede_editar=puede_editar)

###
### Descargar archivo ICS para calendario
###
@app.route('/resumen/<codigo_evento>.ics')
def descargar_ics(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    
    if not evento:
        abort(404)
    
    # Generar contenido ICS
    ics_content = generar_ics(evento)
    
    # Crear respuesta con el contenido ICS
    response = Response(ics_content, mimetype='text/calendar')
    response.headers['Content-Disposition'] = f'attachment; filename="{evento["codigo"]}.ics"'
    
    return response

def generar_ics(evento):
    """Genera el contenido del archivo ICS para un evento"""
    from datetime import datetime, timezone, timedelta, time
    import uuid
    
    # Obtener fechas del evento
    fecha_inicio = evento.get('fecha_inicio')
    fecha_fin = evento.get('fecha_fin', fecha_inicio)
    
    # Si las fechas son strings, convertirlas a datetime
    if isinstance(fecha_inicio, str):
        fecha_inicio = datetime.fromisoformat(fecha_inicio.replace('Z', '+00:00'))
    if isinstance(fecha_fin, str):
        fecha_fin = datetime.fromisoformat(fecha_fin.replace('Z', '+00:00'))
    
    # Definir zona horaria de Panamá (UTC-5)
    panama_tz = timezone(timedelta(hours=-5))
    
    # Si las fechas no tienen zona horaria (naive), asumimos que están en hora de Panamá
    if fecha_inicio.tzinfo is None:
        fecha_inicio = fecha_inicio.replace(tzinfo=panama_tz)
    if fecha_fin.tzinfo is None:
        fecha_fin = fecha_fin.replace(tzinfo=panama_tz)
    
    # Generar UID único
    uid = str(uuid.uuid4()) + '@certicss.css.gob.pa'
    
    # Timestamp actual
    dtstamp = datetime.now().strftime('%Y%m%dT%H%M%SZ')
    
    # Construir descripción completa
    descripcion_base = evento.get("descripcion", "")
    html_ics = 'X-ALT-DESC;FMTTYPE=text/html:<a href="https://docenciamedica.org/buscar_certificados">Descargar</a>'
    
    # Verificar si es un evento de múltiples días
    fecha_inicio_date = fecha_inicio.date()
    fecha_fin_date = fecha_fin.date()
    
    if fecha_inicio_date == fecha_fin_date:
        # Evento de un solo día
        dtstart = fecha_inicio.strftime('%Y%m%dT%H%M%S')
        dtend = fecha_fin.strftime('%Y%m%dT%H%M%S')
        
        ics_lines = [
            'BEGIN:VCALENDAR',
            'VERSION:2.0',
            'PRODID:-//CertiCSS//CertiCSS Event//ES',
            'CALSCALE:GREGORIAN',
            'METHOD:PUBLISH',
            'BEGIN:VTIMEZONE',
            'TZID:America/Panama',
            'BEGIN:STANDARD',
            'DTSTART:19700101T000000',
            'TZOFFSETFROM:-0500',
            'TZOFFSETTO:-0500',
            'TZNAME:EST',
            'END:STANDARD',
            'END:VTIMEZONE',
            'BEGIN:VEVENT',
            f'UID:{uid}',
            f'DTSTAMP:{dtstamp}',
            f'DTSTART;TZID=America/Panama:{dtstart}',
            f'DTEND;TZID=America/Panama:{dtend}',
            f'SUMMARY:{evento.get("nombre", "Evento CSS")}',
            f'DESCRIPTION:{descripcion_base}',
            f'X-ALT-DESC;FMTTYPE=text/html:{html_ics}',
            f'LOCATION:{evento.get("lugar", "Por determinar")}',
            f'URL:{app.config.get("BASE_URL", "")}resumen/{evento.get("codigo")}',
            'STATUS:CONFIRMED',
            'TRANSP:OPAQUE',
            'END:VEVENT',
            'END:VCALENDAR'
        ]
    else:
        # Evento de múltiples días - usar RRULE para repetir diariamente
        # El evento se repite cada día con el mismo horario
        
        # Crear el evento base con la hora de inicio y fin del primer día
        evento_inicio = datetime.combine(fecha_inicio_date, fecha_inicio.time()).replace(tzinfo=panama_tz)
        evento_fin = datetime.combine(fecha_inicio_date, fecha_fin.time()).replace(tzinfo=panama_tz)
        
        dtstart = evento_inicio.strftime('%Y%m%dT%H%M%S')
        dtend = evento_fin.strftime('%Y%m%dT%H%M%S')
        
        # Calcular el número de días del evento
        dias_evento = (fecha_fin_date - fecha_inicio_date).days + 1
        
        # Fecha final para RRULE (último día del evento)
        until_date = fecha_fin_date.strftime('%Y%m%d')
        
        ics_lines = [
            'BEGIN:VCALENDAR',
            'VERSION:2.0',
            'PRODID:-//CertiCSS//CertiCSS Event//ES',
            'CALSCALE:GREGORIAN',
            'METHOD:PUBLISH',
            'BEGIN:VTIMEZONE',
            'TZID:America/Panama',
            'BEGIN:STANDARD',
            'DTSTART:19700101T000000',
            'TZOFFSETFROM:-0500',
            'TZOFFSETTO:-0500',
            'TZNAME:EST',
            'END:STANDARD',
            'END:VTIMEZONE',
            'BEGIN:VEVENT',
            f'UID:{uid}',
            f'DTSTAMP:{dtstamp}',
            f'DTSTART;TZID=America/Panama:{dtstart}',
            f'DTEND;TZID=America/Panama:{dtend}',
            f'RRULE:FREQ=DAILY;UNTIL={until_date}T235959',
            f'SUMMARY:{evento.get("nombre", "Evento CSS")}',
            f'DESCRIPTION:{descripcion_base}',
            f'X-ALT-DESC;FMTTYPE=text/html:{html_ics}',
            f'LOCATION:{evento.get("lugar", "Por determinar")}',
            f'URL:{app.config.get("BASE_URL", "")}resumen/{evento.get("codigo")}',
            'STATUS:CONFIRMED',
            'TRANSP:OPAQUE',
            'END:VEVENT',
            'END:VCALENDAR'
        ]
    
    return '\r\n'.join(ics_lines)

### Routes moved to /app/events/ module

###
### Eliminar participante
###
@app.route('/eliminar_participante/<nanoid>', methods=['POST'])
@login_required
def eliminar_participante(nanoid):
    participante = collection_participantes.find_one({"nanoid": nanoid})

    if participante:
        codigo_evento = participante['codigo_evento']
        cedula = participante['cedula']
        rol = participante.get('rol', '')
        
        # Si es un presentador de póster, eliminar también sus pósters y evaluaciones
        if rol == 'presentador_poster':
            # Obtener todos los pósters del participante
            posters = list(collection_posters.find({
                "cedula": cedula,
                "codigo_evento": codigo_evento
            }))
            
            # Eliminar evaluaciones de todos los pósters
            nanoids_posters = [p['nanoid'] for p in posters]
            if nanoids_posters:
                result_evaluaciones = collection_evaluaciones_poster.delete_many({
                    "codigo_evento": codigo_evento,
                    "nanoid_poster": {"$in": nanoids_posters}
                })
                num_evaluaciones = result_evaluaciones.deleted_count
            else:
                num_evaluaciones = 0
            
            # Eliminar todos los pósters
            result_posters = collection_posters.delete_many({
                "cedula": cedula,
                "codigo_evento": codigo_evento
            })
            num_posters = result_posters.deleted_count
            
            log_event(f"Usuario [{current_user.email}] eliminó al {rol} {cedula} del evento {codigo_evento}. Se eliminaron {num_posters} póster(es) y {num_evaluaciones} evaluación(es).")
        else:
            log_event(f"Usuario [{current_user.email}] eliminó al {rol} {cedula} del evento {codigo_evento}.")
        
        result = collection_participantes.delete_one({"nanoid": nanoid})
        return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))

    else:
        log_event(f"Usuario [{current_user.email}] intentó eliminar un participante que no existe con nanoid {nanoid}")
        return redirect(url_for('events.listar_participantes', codigo_evento=''))

###
### Página de evento
###
@app.route('/evento/<codigo_evento>', methods=['GET'])
def mostrar_evento(codigo_evento):

    evento = collection_eventos.find_one({"codigo": codigo_evento})

    if evento:

        if not evento.get('evento_padre', False):
            qr_path = generate_qr_code(codigo_evento)

        usa_otp_evento = evento.get("modalidad", "") in ["Presencial", "Virtual sincrónica"]
        sin_otp_activo = (
            bool(evento.get('sin_otp', False))
            and usa_otp_evento
            and not evento.get('lms_activo', False)
        )
        otp_code = None
        if not sin_otp_activo:
            otp_doc = collection_otps.find_one({"_id": codigo_evento})
            if otp_doc and datetime.now() < otp_doc['valid_until']:
                otp_code = otp_doc['code']
            else:
                otp_code = generate_otp()
                collection_otps.update_one(
                    {"_id": codigo_evento},
                    {"$set": {
                        "code": otp_code,
                        "valid_until": datetime.now() + timedelta(minutes=1)
                    }},
                    upsert=True
                )

        return render_template('evento-individual.html', evento=evento,
                               otp=otp_code, sin_otp_activo=sin_otp_activo)
    else:
        return "Evento no encontrado", 404

###
### QR evento
###
import qrcode
from flask import send_file

def generate_qr_code(codigo_evento):
    qr_path = f"static/uploads/{codigo_evento}-qr.png"

    if not os.path.exists(qr_path):
        base_url = app.config['BASE_URL']
        url = f"{base_url}registrar_participante/{codigo_evento}"
        qr = qrcode.make(url)
        qr.save(qr_path)

    return qr_path

###
### Validación de certificados
###
@app.route('/validar_certificado', methods=['GET', 'POST'])
def validar_certificado():
    if request.method == 'POST':
        nanoid = request.form['nanoid']

        participante = collection_participantes.find_one({"nanoid": nanoid})

        if participante:

            evento = collection_eventos.find_one({"codigo": participante['codigo_evento']})

            if evento:
                # En el catálogo abierto la acreditación es por examen: se
                # muestra una sola fecha (aprobación), no la ventana de
                # inscripción inicio-fin.
                fecha_certificado = None
                if evento.get('registro_abierto'):
                    from app.pdf_utils import obtener_fecha_aprobacion
                    fecha_certificado = (
                        obtener_fecha_aprobacion(
                            evento, participante['cedula'],
                            participante['codigo_evento']
                        )
                        or parse_event_date(evento.get('fecha_fin'))
                        or parse_event_date(evento.get('fecha_inicio'))
                    )
                return render_template('certificado_valido.html',
                                       participante=participante,
                                       evento=evento,
                                       fecha_certificado=fecha_certificado)
            else:
                return render_template('certificado_invalido.html')
        else:
            return render_template('certificado_invalido.html', nanoid=nanoid)

    return render_template('validar.html')

###
### Función para ordenar eventos 
###
def obtener_fecha_ordenable(item):
    fecha = item.get('fecha_evento')
    if not fecha:
        return datetime.min  # Para que los eventos sin fecha aparezcan al inicio o final
        # Asume que la fecha está en formato string como '2023-04-15'
        # Ajustar formato según cómo estén almacenadas fechas
    try:
        return datetime.strptime(fecha, '%Y-%m-%d')
    except (ValueError, TypeError):
        return datetime.min

###
### listado de resultados 
###
from app.auth import generate_token, verify_token
from app.verifica_encuesta import has_completed_survey_v2, requires_survey_completion

@app.route('/buscar_certificados', methods=['GET', 'POST'])
def buscar_certificados():
    if request.method == 'GET':
        cedula = request.args.get('cedula', '').strip()
        token = request.args.get('token', '').strip()
        if cedula and token and verify_token(cedula, token):
            return _buscar_certificados_resultados(cedula, token)

    if request.method == 'POST':
        cedula = request.form.get('cedula')
        token = generate_token(cedula)
        return _buscar_certificados_resultados(cedula, token)

    return render_template('buscar.html')


def _buscar_certificados_resultados(cedula, token):
    # Buscar registros del participante
    participantes = list(collection_participantes.find({"cedula": cedula}))

    if not participantes:
        return render_template('lista_certificados.html', cedula=cedula, resultados=None)

    # Detectar eventos padres de los eventos hijos
    codigos_hijos = set(p['codigo_evento'] for p in participantes)
    eventos_padres = list(collection_eventos.find({
        "evento_padre": True,
        "eventos_hijos": {"$in": list(codigos_hijos)}
    }))

    for padre in eventos_padres:
        participantes_hijo = sorted(
            [p for p in participantes if p['codigo_evento'] in padre.get('eventos_hijos', [])],
            key=lambda x: x.get('timestamp', datetime.min),
            reverse=True
        )
        if participantes_hijo:
            participante_virtual = participantes_hijo[0].copy()
            participante_virtual['codigo_evento'] = padre['codigo']
            participante_virtual['es_evento_padre'] = True
            participantes.append(participante_virtual)

    resultados = []

    for participante in participantes:
        codigo_evento = participante.get('codigo_evento')
        evento = collection_eventos.find_one({"codigo": codigo_evento})

        tiene_archivos = collection_repositorio.count_documents({'codigo_evento': codigo_evento}) > 0

        if evento:
            fecha_evento = parse_event_date(evento.get('fecha_fin', None))

            # Verificar si el participante completó el examen
            examen_completado = False
            puntaje_examen = 0
            tiene_examen = False
            # Fechas de aprobación de evaluaciones y tareas (la actividad se
            # acredita el día en que se aprueba, no al cerrar el evento).
            fechas_aprobacion = []
            
            # Verificar si el evento tiene exámenes sumativos (no formativos)
            examenes_sumativos = list(collection_eva.find({
                'codigo_evento': codigo_evento,
                'tipo': 'examen'
            }))
            # Filtrar solo los que tienen qbank_config sin formativo=si
            from app.plataforma import parse_qbank_config, mejor_resultado_examen, _id_str
            from app.pdf_utils import _a_datetime
            examenes_sumativos = [
                ex for ex in examenes_sumativos
                if ex.get('qbank_config') and not parse_qbank_config(ex.get('qbank_config', ''))[3]
            ]

            if examenes_sumativos:
                tiene_examen = True
                # Mejor intento POR examen (FK estable examen_id + fallback a
                # orden para históricos). El certificado exige TODOS >=80.
                ids_sum = [_id_str(ex) for ex in examenes_sumativos]
                ords_sum = [ex.get('orden') for ex in examenes_sumativos]
                resultados_examen = list(collection_exam_results.find({
                    'codigo_evento': codigo_evento,
                    'cedula_participante': participante['cedula'],
                    'formativo': {'$ne': True},
                    '$or': [
                        {'examen_id': {'$in': ids_sum}},
                        {'examen_id': None, 'orden_examen': {'$in': ords_sum}},
                        {'examen_id': {'$exists': False}, 'orden_examen': {'$in': ords_sum}},
                    ],
                }))

                mejores = [
                    mejor_resultado_examen(resultados_examen, ex)
                    for ex in examenes_sumativos
                ]
                if all(m and m.get('calificacion', 0) >= 80 for m in mejores):
                    examen_completado = True
                    puntaje_examen = min(m.get('calificacion', 0) for m in mejores)
                elif any(mejores):
                    examen_completado = True
                    # Un examen sin intento cuenta como 0: el mínimo global no
                    # debe ignorar evaluaciones sin resolver.
                    puntaje_examen = min(
                        (m.get('calificacion', 0) if m else 0 for m in mejores),
                        default=0,
                    )
                # Sin ningún intento: examen_completado=False, puntaje 0

                # Fecha de aprobación de cada sumativa aprobada.
                for mejor in mejores:
                    if mejor and mejor.get('calificacion', 0) >= 80:
                        fecha_ex = _a_datetime(mejor.get('fecha_envio'))
                        if fecha_ex:
                            fechas_aprobacion.append(fecha_ex)

            # Tareas manuales: cuentan igual que las sumativas (>=80).
            # La plantilla bloquea con `not examen_completado or puntaje < 80`,
            # así que el puntaje es el mínimo global y sin todas las tareas
            # calificadas el certificado queda bloqueado.
            tareas_evento = list(collection_eva.find({
                'codigo_evento': codigo_evento,
                'tipo': 'tarea'
            }))
            if tareas_evento:
                tiene_examen = True
                ids_tareas = [_id_str(t) for t in tareas_evento]
                ords_tareas = [t.get('orden') for t in tareas_evento]
                entregas_tareas = list(collection_tarea_entregas.find({
                    'codigo_evento': codigo_evento,
                    'cedula_participante': participante['cedula'],
                    '$or': [
                        {'tarea_id': {'$in': ids_tareas}},
                        {'tarea_id': None, 'orden_tarea': {'$in': ords_tareas}},
                        {'tarea_id': {'$exists': False}, 'orden_tarea': {'$in': ords_tareas}},
                    ],
                }))
                notas_tareas = []
                for t in tareas_evento:
                    tid = _id_str(t)
                    ent = next(
                        (e for e in entregas_tareas
                         if e.get('tarea_id') and str(e.get('tarea_id')) == tid),
                        None,
                    )
                    if ent is None:
                        ent = next(
                            (e for e in entregas_tareas
                             if not e.get('tarea_id') and e.get('orden_tarea') == t.get('orden')),
                            None,
                        )
                    if ent and ent.get('calificacion') is not None:
                        notas_tareas.append(ent.get('calificacion', 0))
                        if ent.get('calificacion', 0) >= 80:
                            fecha_t = _a_datetime(ent.get('fecha_calificacion'))
                            if fecha_t:
                                fechas_aprobacion.append(fecha_t)
                todas_calificadas = len(notas_tareas) == len(tareas_evento)
                if notas_tareas:
                    if examenes_sumativos and 'mejores' in locals() and any(mejores):
                        puntaje_examen = min([puntaje_examen] + notas_tareas)
                    elif not examenes_sumativos:
                        puntaje_examen = min(notas_tareas)
                        examen_completado = True
                if not todas_calificadas:
                    examen_completado = False

            # Check survey completion status
            requires_survey = requires_survey_completion(evento)
            survey_completed = False
            survey_url = ''
            
            if requires_survey:
                survey_completed = has_completed_survey_v2(cedula, codigo_evento)
                # Generate survey URL with cedula as query parameter
                survey_url = url_for('encuesta_satisfaccion', codigo_evento=codigo_evento) + f'?cedula={cedula}'

            # Verificar si el usuario tiene un rol exento (ponente/organizador/coorganizador)
            # ya sea en este registro o en otro registro del mismo evento
            es_exento = participante.get('rol') in ['ponente', 'tallerista', 'instructor', 'organizador', 'coorganizador']
            if not es_exento:
                registro_exento = collection_participantes.find_one({
                    'cedula': cedula,
                    'codigo_evento': codigo_evento,
                    'rol': {'$in': ['ponente', 'tallerista', 'instructor', 'organizador', 'coorganizador']}
                })
                if registro_exento:
                    es_exento = True

            # Prorrateo para participantes en eventos multi-día.
            # En eventos con LMS la acreditación es por evaluación, no por
            # asistencia diaria: se refleja la carga horaria total de la
            # actividad (igual que en el certificado).
            carga_prorrateada = None
            if participante.get('rol') == 'participante':
                fi_evento = evento.get('fecha_inicio')
                ff_evento = evento.get('fecha_fin')
                if fi_evento and ff_evento:
                    if isinstance(fi_evento, str):
                        fi_evento = datetime.strptime(fi_evento, '%Y-%m-%d %H:%M:%S')
                    if isinstance(ff_evento, str):
                        ff_evento = datetime.strptime(ff_evento, '%Y-%m-%d %H:%M:%S')
                    # Denominador: días programados de actividad, no días
                    # calendario (un finde sin actividad no penaliza).
                    programados = obtener_dias_programados(evento, fi_evento, ff_evento)
                    if len(programados) > 1:
                        indices = collection_participantes.distinct(
                            "indice_registro", {
                                "cedula": participante['cedula'],
                                "codigo_evento": codigo_evento,
                                "rol": "participante",
                                "indice_registro": {
                                    "$gte": fi_evento.strftime('%Y%m%d'),
                                    "$lte": ff_evento.strftime('%Y%m%d')
                                }
                            })
                        fechas_asistidas = []
                        for indice in indices:
                            try:
                                fechas_asistidas.append(
                                    datetime.strptime(str(indice), '%Y%m%d').date())
                            except (ValueError, TypeError):
                                continue
                        count = len(dias_efectivos_asistencia(fechas_asistidas, programados))
                        programados_asistidos = len(
                            dias_asistidos_programados(fechas_asistidas, programados))
                        horas_calc, prorrateado = calcular_horas_certificado(
                            evento, evento.get('carga_horaria', 0), count, len(programados),
                            dias_programados_asistidos=programados_asistidos
                        )
                        if prorrateado and 0 < count and programados_asistidos < len(programados):
                            carga_prorrateada = horas_calc

            # Datos de contacto del organizador (autor del evento) para el mensaje
            # "Contacte al organizador" cuando falte la constancia.
            autor_info = None
            if evento.get("autor"):
                autor_info = collection_usuarios.find_one(
                    {"_id": ObjectId(evento["autor"])},
                    {"nombres": 1, "apellidos": 1, "phone": 1}
                )
            if autor_info:
                autor_nombre = f"{autor_info.get('nombres', '')} {autor_info.get('apellidos', '')}".strip()
                autor_phone = autor_info.get('phone') or ''
                autor_whatsapp = autor_phone.replace('+', '').replace('-', '').replace(' ', '')
            else:
                autor_nombre = ''
                autor_whatsapp = ''

            # Disponibilidad de plantillas. Los eventos legacy usan la plantilla antigua
            # (membrete legacy) automáticamente; los modernos requieren plantilla custom.
            es_legacy = is_legacy_event(evento.get('fecha_inicio'))
            constancia_custom = evento.get('constancia')
            certificado_custom = evento.get('certificado')
            constancia_plantilla = es_legacy or bool(constancia_custom and constancia_custom.strip())
            certificado_plantilla = bool(certificado_custom and certificado_custom.strip())

            if certificado_plantilla and evento.get('certificado_solo_expositores', False):
                roles_permitidos = ['ponente', 'tallerista', 'instructor']
                if participante.get('rol') not in roles_permitidos:
                    registro_permitido = collection_participantes.find_one({
                        'cedula': cedula,
                        'codigo_evento': codigo_evento,
                        'rol': {'$in': roles_permitidos}
                    })
                    if not registro_permitido:
                        certificado_plantilla = False

            # Catálogo abierto: la acreditación es por examen, así que la
            # lista muestra una sola fecha (la de aprobación) en lugar de la
            # ventana de inscripción inicio-fin.
            fecha_aprobacion = None
            if evento.get('registro_abierto'):
                from app.pdf_utils import obtener_fecha_aprobacion
                fecha_aprobacion = (
                    obtener_fecha_aprobacion(evento, participante['cedula'], codigo_evento)
                    or fecha_evento
                    or parse_event_date(evento.get('fecha_inicio'))
                )

            # Fecha con la que la actividad suma horas al perfil. La
            # acreditación ocurre el día de aprobación: en eventos con
            # evaluación solo acredita quien aprobó todas (>=80), y con la
            # fecha de la última aprobación. Sin evaluación, o rol exento de
            # evaluación, se mantiene la fecha de fin del evento.
            if es_exento or not tiene_examen:
                fecha_acreditacion = fecha_evento
            elif examen_completado and puntaje_examen >= 80:
                fecha_acreditacion = (
                    max(fechas_aprobacion) if fechas_aprobacion else fecha_evento
                )
            else:
                fecha_acreditacion = None  # no aprobó: no acredita horas

            resultado = {
                'nombres': participante['nombres'],
                'apellidos': participante['apellidos'],
                'cedula': participante['cedula'],
                'nanoid': participante['nanoid'],
                'rol': participante['rol'],
                'ponencia': participante.get('titulo_ponencia', 'N/A'),
                'codigo_evento': codigo_evento,
                'certificado_evento': evento.get('certificado', None),
                'constancia_plantilla': constancia_plantilla,
                'certificado_plantilla': certificado_plantilla,
                'titulo_evento': evento.get('nombre', 'Título no disponible'),
                'fecha_evento': fecha_evento,
                'fecha_inicio': parse_event_date(evento.get('fecha_inicio', None)),
                'fecha_aprobacion': fecha_aprobacion,
                'fecha_acreditacion': fecha_acreditacion,
                'modalidad_evento': evento.get('modalidad', 'No disponible'),
                'lms_activo': evento.get('lms_activo', evento.get('modalidad') != 'Presencial'),
                'es_lms_asincronico': es_evento_lms_asincronico(evento),
                'tipo_evento': evento.get('tipo', 'General'),
                'carga_horaria': evento.get('carga_horaria', '0'),
                'carga_prorrateada': carga_prorrateada,
                'tiene_archivos': tiene_archivos,
                'hora_inicio': evento.get('hora_inicio', 8),
                'hora_fin': evento.get('hora_fin', 15),
                'registro_abierto': evento.get('registro_abierto', False),
                'examen_completado': examen_completado,
                'puntaje_examen': puntaje_examen,
                'tiene_examen': tiene_examen,
                'requires_survey': requires_survey,
                'survey_completed': survey_completed,
                'survey_url': survey_url,
                'es_exento': es_exento,
                'autor_nombre': autor_nombre,
                'autor_whatsapp': autor_whatsapp,
                'evento_padre': evento.get('evento_padre', False),
            }
            resultados.append(resultado)
        else:
            resultado = {
                'nombres': participante.get('nombres', 'N/A'),
                'apellidos': participante.get('apellidos', 'N/A'),
                'cedula': participante['cedula'],
                'nanoid': participante['nanoid'],
                'rol': participante.get('rol', 'participante'),
                'ponencia': participante.get('titulo_ponencia', 'N/A'),
                'codigo_evento': codigo_evento,
                'certificado_evento': None,
                'titulo_evento': 'Evento no encontrado',
                'fecha_evento': None,
                'fecha_inicio': None,
                'fecha_acreditacion': None,
                'modalidad_evento': 'No disponible',
                'tipo_evento': 'General',  # Agregar tipo de evento por defecto
                'carga_horaria': '0',
                'carga_prorrateada': None,
                'tiene_archivos': False,
                'hora_inicio': 8,
                'hora_fin': 15,
                'registro_abierto': False,
                'examen_completado': False,
                'puntaje_examen': 0,
                'tiene_examen': False,
                'requires_survey': False,
                'survey_completed': False,
                'survey_url': '',
                'es_exento': False,
            }
            resultados.append(resultado)

    # ========= FILTRAR DUPLICADOS DE PARTICIPANTE ==========
    filtrados = []
    unicos_participantes = {}

    for r in resultados:
        if r['rol'] == 'participante':
            clave = (r['cedula'], r['codigo_evento'], r['rol'])
            if clave not in unicos_participantes:
                unicos_participantes[clave] = r
        else:
            filtrados.append(r)

    # Añadir los únicos registros de participante
    filtrados.extend(unicos_participantes.values())
    resultados = filtrados
    # ========================================================

    # Ordenar por fecha del evento
    fecha_actual = datetime.now().date()
    hora_actual = datetime.now().time()
    fecha_hora_actual = datetime.now()

    def obtener_fecha_ordenable(item):
        fecha = item.get('fecha_evento')
        return fecha or datetime.min

    resultados.sort(key=obtener_fecha_ordenable, reverse=True)

    # Calcular sumatoria de horas por rol en períodos académicos (sep - ago)
    if fecha_actual.month >= 9:
        inicio_actual = datetime(fecha_actual.year, 9, 1).date()
        fin_actual = datetime(fecha_actual.year + 1, 8, 31).date()
    else:
        inicio_actual = datetime(fecha_actual.year - 1, 9, 1).date()
        fin_actual = datetime(fecha_actual.year, 8, 31).date()

    inicio_anterior = datetime(inicio_actual.year - 1, 9, 1).date()
    fin_anterior = datetime(inicio_actual.year, 8, 31).date()

    def _calcular_sumas(resultados, inicio, fin):
        eventos_vistos = set()
        sumas = {}
        for r in resultados:
            # Las horas se acreditan el día de aprobación de la actividad
            # (fecha_acreditacion), no al cerrar el evento. Sin aprobación
            # no hay acreditación.
            fecha = r.get('fecha_acreditacion')
            if isinstance(fecha, datetime):
                fecha = fecha.date()
            if not (fecha and inicio <= fecha <= fin):
                continue
            codigo = r.get('codigo_evento')
            if codigo in eventos_vistos:
                continue
            eventos_vistos.add(codigo)
            tipo = r.get('tipo_evento', 'General')
            try:
                carga_prorrateada = r.get('carga_prorrateada')
                if carga_prorrateada is not None:
                    carga = float(carga_prorrateada)
                else:
                    carga_horaria_val = r.get('carga_horaria', 0)
                    if carga_horaria_val is None or carga_horaria_val == '':
                        carga = 0
                    else:
                        carga = float(carga_horaria_val)
            except (ValueError, TypeError):
                carga = 0
            sumas[tipo] = sumas.get(tipo, 0) + carga
        return sumas

    sumas_actual = _calcular_sumas(resultados, inicio_actual, fin_actual)
    sumas_anterior = _calcular_sumas(resultados, inicio_anterior, fin_anterior)

    # Integrar certificados externos aprobados
    externos_raw = list(collection_certificados_externos.find({
        "cedula": cedula,
        "status": "aprobado"
    }))
    externos_actividades = []
    for ext in externos_raw:
        fi = ext.get('fecha_inicio') or ext.get('fecha')
        ff = ext.get('fecha_fin') or ext.get('fecha')
        hext = float(ext.get('horas', 0))
        if isinstance(ff, datetime):
            ff_date = ff.date() if hasattr(ff, 'date') else ff
        else:
            ff_date = None
        if ff_date and inicio_actual <= ff_date <= fin_actual:
            sumas_actual['Actividades externas'] = sumas_actual.get('Actividades externas', 0) + hext
        if ff_date and inicio_anterior <= ff_date <= fin_anterior:
            sumas_anterior['Actividades externas'] = sumas_anterior.get('Actividades externas', 0) + hext
        externos_actividades.append({
            'es_externo': True,
            'nombres': ext.get('nombres', ''),
            'apellidos': ext.get('apellidos', ''),
            'cedula': ext.get('cedula', cedula),
            'titulo_evento': ext.get('titulo', 'Actividad externa'),
            'fecha_evento': ff,
            'fecha_inicio': fi,
            'rol': ext.get('rol', 'participante'),
            'carga_horaria': hext,
            'externo_id': str(ext['_id']),
            'archivo': ext.get('archivo'),
            'archivo_original': ext.get('archivo_original'),
            'tipo_evento': 'Actividades externas',
            'status': ext.get('status'),
        })

    # Certificados no aprobados (rechazados y pendientes) para mostrar al participante
    externos_no_aprobados = list(collection_certificados_externos.find({
        "cedula": cedula,
        "status": {"$ne": "aprobado"},
        "$or": [
            {"adjunto_eliminado": {"$ne": True}},
            {"adjunto_eliminado": {"$exists": False}}
        ]
    }))
    externos_rechazados = []
    externos_pendientes = []
    for ext in externos_no_aprobados:
        fi = ext.get('fecha_inicio') or ext.get('fecha')
        ff = ext.get('fecha_fin') or ext.get('fecha')
        hext = float(ext.get('horas', 0))
        item = {
            'es_externo': True,
            'nombres': ext.get('nombres', ''),
            'apellidos': ext.get('apellidos', ''),
            'cedula': ext.get('cedula', cedula),
            'titulo_evento': ext.get('titulo', 'Actividad externa'),
            'fecha_evento': ff,
            'fecha_inicio': fi,
            'rol': ext.get('rol', 'participante'),
            'carga_horaria': hext,
            'externo_id': str(ext['_id']),
            'archivo': ext.get('archivo'),
            'archivo_original': ext.get('archivo_original'),
            'tipo_evento': 'Actividades externas',
            'status': ext.get('status'),
            'motivo_rechazo': ext.get('motivo_rechazo'),
        }
        if ext.get('status') == 'rechazado':
            externos_rechazados.append(item)
        else:
            externos_pendientes.append(item)

    periodos = [
        {
            'id': 'actual',
            'label': f'1 sep {inicio_actual.year} - 31 ago {fin_actual.year}',
            'sumas_por_rol': sumas_actual,
            'total': sum(sumas_actual.values()),
            'inicio': inicio_actual,
            'fin': fin_actual,
        },
        {
            'id': 'anterior',
            'label': f'1 sep {inicio_anterior.year} - 31 ago {fin_anterior.year}',
            'sumas_por_rol': sumas_anterior,
            'total': sum(sumas_anterior.values()),
            'inicio': inicio_anterior,
            'fin': fin_anterior,
        },
    ]

    total_externos = len(externos_actividades) + len(externos_rechazados) + len(externos_pendientes)

    return render_template(
        'lista_certificados.html',
        cedula=cedula,
        resultados=resultados,
        fecha_actual=fecha_actual,
        hora_actual=hora_actual,
        fecha_hora_actual=fecha_hora_actual,
        token=token,
        periodos=periodos,
        externos_actividades=externos_actividades,
        externos_rechazados=externos_rechazados,
        externos_pendientes=externos_pendientes,
        total_externos=total_externos,
    )

    return render_template('buscar.html')

###
### Plantilla varias
###
@app.route('/tablero/plantillas')
@login_required
def plantillas():
    return render_template('plantillas.html', active_section='plantillas')

###
### Herramientas
###
@app.route('/tablero/herramientas')
@login_required
def herramientas():
    return render_template('herramientas.html', active_section='herramientas')

###
### Mockups de diseño (demo interna, solo usuarios autenticados)
###
@app.route('/mockups/<path:filename>')
@login_required
def mockups_demo(filename):
    permitidas = ('.html', '.png', '.css', '.js', '.svg', '.jpg', '.jpeg')
    if not filename.lower().endswith(permitidas):
        abort(404)
    return send_from_directory('mockups', filename)

###
### Tablero de Métricas
###
@app.route('/tablero/metricas')
@app.route('/tablero/metricas/page/<int:page>')
@login_required
def tablero_metricas(page=1):

    # Obtener el número total de usuarios
    total_usuarios = collection_usuarios.count_documents({"rol": {"$ne": "administrador"}})
    # Obtener el número total de eventos (excluyendo registro abierto y sesiones docentes)
    total_eventos = collection_eventos.count_documents({'registro_abierto': {'$ne': True}, 'tipo': {'$ne': 'Sesión Docente'}})
    # Obtener el número total de eventos cerrados (excluyendo registro abierto y sesiones docentes)
    filtro_cerrados = {
        "$or": [
            {"estado_evento": "cerrado"},
            {"estado_evento": "publicado", "fecha_fin": {"$lte": datetime.now()}}
        ],
        'registro_abierto': {'$ne': True},
        'tipo': {'$ne': 'Sesión Docente'}
    }
    total_eventos_cerrados = collection_eventos.count_documents(filtro_cerrados)    # Contar el número total de ponentes
    total_ponentes = collection_participantes.count_documents({"rol": {"$in": ['ponente', 'tallerista', 'instructor']}})
    # Contar el número total de participantes
    total_participantes = collection_participantes.count_documents({"rol": "participante"})

    ## Tablero de Métricas de Eventos
    eventos_por_pagina = 20
    total_paginas = (total_eventos_cerrados + eventos_por_pagina - 1) // eventos_por_pagina

    # Obtener los eventos finalizados y cerrados para la página actual (excluyendo registro abierto y sesiones docentes)
    eventos_cursor = collection_eventos.find(filtro_cerrados).sort("fecha_inicio", -1).skip((page - 1) * eventos_por_pagina).limit(eventos_por_pagina)
    
    eventos = list(eventos_cursor)

    # Verificar si el usuario es organizador en cada evento
    for evento in eventos:
        es_organizador = collection_participantes.find_one({
            "codigo_evento": evento["codigo"],
            "cedula": str(current_user.cedula),
            "rol": "coorganizador"
        }) is not None 

        evento["es_organizador"] = es_organizador

        # Añade métricas específicas de cada evento
        codigo_evento = evento["codigo"]
        
        # Total de participantes en este evento
        evento["total_participantes"] = collection_participantes.count_documents({
            "codigo_evento": codigo_evento,
            "rol": "participante"
        })
        
        # Total de ponentes en este evento
        evento["total_ponentes"] = collection_participantes.count_documents({
            "codigo_evento": codigo_evento, 
            "rol": {"$in": ['ponente', 'tallerista', 'instructor']}
        })

        instrumento = evento.get('instrumento', evento.get('instrumento_encuesta', 'legacy'))
        if instrumento == 'encuesta_v2':
            evento["total_encuestas"] = collection_encuestas_v2.count_documents({
                "codigo_evento": codigo_evento,
                "respuestas": {"$exists": True, "$ne": {}}
            })
        else:
            evento["total_encuestas"] = collection_encuestas.count_documents({
                "codigo_evento": codigo_evento,
                "respuestas": {"$exists": True, "$ne": {}}
            })

        evento["instrumento"] = instrumento

    return render_template(
        'metricas.html',
        active_section='metricas',
        page=page,
        total_paginas=total_paginas,
        total_usuarios=total_usuarios,
        total_eventos=total_eventos,
        total_eventos_cerrados=total_eventos_cerrados,
        total_ponentes=total_ponentes,
        total_participantes=total_participantes,
        eventos=eventos,
    )

###
### Métricas personalizadas - selección por código de evento
###
@app.route('/tablero/metricas/personalizadas')
@login_required
def metricas_personalizadas():
    if current_user.rol not in ('administrador', 'denadoi'):
        abort(403)

    eventos_param = request.args.get('eventos', '').strip()

    if not eventos_param:
        todos_eventos = list(collection_eventos.find(
            {'registro_abierto': {'$ne': True}, 'tipo': {'$ne': 'Sesión Docente'}},
            {'nombre': 1, 'codigo': 1, 'tipo': 1, 'modalidad': 1, 'fecha_inicio': 1, 'fecha_fin': 1}
        ).sort('fecha_inicio', -1))
        return render_template(
            'metricas_personalizadas.html',
            active_section='metricas',
            modo='seleccion',
            eventos_disponibles=todos_eventos,
            codigos_seleccionados=[],
        )

    codigos = [c.strip().upper() for c in eventos_param.split(',') if c.strip()]
    codigos_unicos = list(dict.fromkeys(codigos))

    eventos = list(collection_eventos.find({'codigo': {'$in': codigos_unicos}}))

    orden_map = {codigo: i for i, codigo in enumerate(codigos_unicos)}
    eventos.sort(key=lambda e: orden_map.get(e['codigo'], 999))

    for evento in eventos:
        codigo = evento['codigo']

        evento['total_participantes'] = collection_participantes.count_documents({
            'codigo_evento': codigo, 'rol': 'participante'
        })

        evento['total_ponentes'] = collection_participantes.count_documents({
            'codigo_evento': codigo, 'rol': 'ponente'
        })

        instrumento = evento.get('instrumento', evento.get('instrumento_encuesta', 'legacy'))
        filtro_encuesta = {'codigo_evento': codigo, 'respuestas': {'$exists': True, '$ne': {}}}
        if instrumento == 'encuesta_v2':
            evento['total_encuestas'] = collection_encuestas_v2.count_documents(filtro_encuesta)
        else:
            evento['total_encuestas'] = collection_encuestas.count_documents(filtro_encuesta)
        evento['instrumento'] = instrumento

        cupos_raw = evento.get('cupos', 0)
        try:
            cupos = int(cupos_raw) if cupos_raw else 0
        except (ValueError, TypeError):
            cupos = 0
        evento['cupos'] = cupos
        evento['porcentaje_participacion'] = round(
            (evento['total_participantes'] / cupos * 100) if cupos > 0 else 0, 1
        )
        evento['porcentaje_encuestados'] = round(
            (evento['total_encuestas'] / evento['total_participantes'] * 100)
            if evento['total_participantes'] > 0 else 0, 1
        )

    total_participantes = sum(e['total_participantes'] for e in eventos)
    total_ponentes = sum(e['total_ponentes'] for e in eventos)
    total_encuestas = sum(e['total_encuestas'] for e in eventos)
    promedio_encuestados = round(
        (total_encuestas / total_participantes * 100) if total_participantes > 0 else 0, 1
    )
    promedio_participacion = round(
        sum(e['porcentaje_participacion'] for e in eventos) / len(eventos), 1
    ) if eventos else 0

    return render_template(
        'metricas_personalizadas.html',
        active_section='metricas',
        modo='resultados',
        eventos=eventos,
        codigos_seleccionados=codigos_unicos,
        total_participantes=total_participantes,
        total_ponentes=total_ponentes,
        total_encuestas=total_encuestas,
        promedio_encuestados=promedio_encuestados,
        promedio_participacion=promedio_participacion,
    )

###
### Métrica dinámica: estadísticas construibles por filtros
###
def _metricas_dinamicas_datos(filtros):
    from app.metricas_dinamicas import (
        construir_pipeline_grupos,
        construir_pipeline_kpis_eventos,
        construir_match_eventos,
        construir_pipeline_kpis_participantes,
        procesar_series,
        totalizar_kpis_eventos,
        totalizar_kpis_participantes,
    )

    aliases_unidad = None
    if filtros.get('unidad_ejecutora'):
        doc_unidad = resolver_unidad(
            filtros['unidad_ejecutora'], filtros.get('region') or None)
        if doc_unidad is not None:
            aliases_unidad = nombres_equivalentes(doc_unidad)

    etiquetas_perfil = {
        codigo: nombre for codigo, nombre in PERFILES_PROFESIONALES if codigo
    }

    # Códigos de los eventos que cumplen el filtro: las agregaciones de
    # participantes arrancan desde ahí en vez de recorrer todo el historial
    # con el $lookup (causaba timeout del worker en producción).
    codigos_eventos = None
    try:
        match_eventos = construir_match_eventos(filtros, aliases_unidad)
        codigos_eventos = [
            evento['codigo']
            for evento in collection_eventos.find(
                match_eventos, {'_id': 0, 'codigo': 1})
            if evento.get('codigo')
        ]
    except Exception as e:
        logger.error(
            f"Error obteniendo códigos de eventos (métrica dinámica): {e}")

    try:
        kpis_eventos = totalizar_kpis_eventos(list(collection_eventos.aggregate(
            construir_pipeline_kpis_eventos(filtros, aliases_unidad),
            maxTimeMS=30000)))
    except Exception as e:
        logger.error(f"Error en KPIs de eventos (métrica dinámica): {e}")
        kpis_eventos = {'total_eventos': 0, 'total_cupos': 0}

    try:
        kpis_participantes = totalizar_kpis_participantes(
            list(collection_participantes.aggregate(
                construir_pipeline_kpis_participantes(
                    filtros, aliases_unidad,
                    codigos_eventos=codigos_eventos),
                maxTimeMS=30000)))
    except Exception as e:
        logger.error(f"Error en KPIs de participantes (métrica dinámica): {e}")
        kpis_participantes = {
            'total_inscripciones': 0, 'total_personas_unicas': 0}

    try:
        documentos = list(collection_participantes.aggregate(
            construir_pipeline_grupos(
                filtros, aliases_unidad,
                codigos_eventos=codigos_eventos),
            maxTimeMS=30000))
    except Exception as e:
        logger.error(f"Error en serie (métrica dinámica): {e}")
        documentos = []

    serie = procesar_series(
        documentos,
        agrupacion=filtros['agrupacion'],
        metrica=filtros['metrica'],
        etiquetas=etiquetas_perfil,
    )
    cupos = kpis_eventos['total_cupos']
    ocupacion = (
        round(kpis_participantes['total_inscripciones'] / cupos * 100, 1)
        if cupos > 0 else 0
    )
    kpis = {
        **kpis_eventos,
        **kpis_participantes,
        'ocupacion_promedio': ocupacion,
    }
    return kpis, serie


@app.route('/tablero/metricas/metrica-dinamica')
@login_required
def metrica_dinamica():
    from app.metricas_dinamicas import (
        AGRUPACIONES,
        ANIO_MINIMO,
        METRICAS,
        MODALIDADES,
        REPRESENTACIONES,
        ROLES,
        TIPOS_EVENTO,
        generar_grafica_dinamica,
        normalizar_filtros,
    )
    from app.unidades_data import REGION_LABEL

    filtros = normalizar_filtros(request.args)
    kpis, serie = _metricas_dinamicas_datos(filtros)

    titulo = (
        f"{METRICAS[filtros['metrica']]} por "
        f"{AGRUPACIONES[filtros['agrupacion']].lower()} · "
        f"{filtros['anio_desde']}–{filtros['anio_hasta']}"
    )
    grafica = generar_grafica_dinamica(
        serie, titulo, METRICAS[filtros['metrica']], filtros['representacion'])

    try:
        unidades_disponibles = [
            unidad['nombre']
            for unidad in collection_unidades.find(
                {'activo': True}, {'nombre': 1}).sort('nombre', 1)
            if unidad.get('nombre')
        ]
    except Exception as e:
        logger.error(f"Error listando unidades (métrica dinámica): {e}")
        unidades_disponibles = []

    anio_actual = datetime.now().year
    return render_template(
        'metrica_dinamica.html',
        active_section='metricas',
        filtros=filtros,
        kpis=kpis,
        serie=serie,
        grafica=grafica,
        titulo_grafica=titulo,
        metricas=METRICAS,
        agrupaciones=AGRUPACIONES,
        representaciones=REPRESENTACIONES,
        tipos_evento=TIPOS_EVENTO,
        modalidades=MODALIDADES,
        roles=ROLES,
        regiones=REGION_LABEL,
        perfiles_profesionales=PERFILES_PROFESIONALES,
        anios_disponibles=list(range(ANIO_MINIMO, anio_actual + 1)),
        current_year=anio_actual,
        unidades_disponibles=unidades_disponibles,
    )


@app.route('/tablero/metricas/metrica-dinamica/exportar_csv')
@login_required
def metrica_dinamica_exportar_csv():
    from app.metricas_dinamicas import construir_csv, normalizar_filtros

    filtros = normalizar_filtros(request.args)
    _kpis, serie = _metricas_dinamicas_datos(filtros)
    contenido = construir_csv(serie)
    nombre = (
        f"metricas_dinamicas_{filtros['anio_desde']}_"
        f"{filtros['anio_hasta']}.csv"
    )
    return Response(
        contenido.encode('utf-8-sig'),
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename={nombre}'},
    )


###
### Tablero de métricas propias
###
@app.route('/tablero/metricas/mias')
@app.route('/tablero/metricas/mias/page/<int:page>')
@login_required
def mis_metricas(page=1):
    filtro_usuario = {
        "$or": [
            {"autor": current_user.id},
            {"creado_por": current_user.id},
        ],
        'registro_abierto': {'$ne': True},
        'tipo': {'$ne': 'Sesión Docente'}
    }

    total_usuarios = collection_usuarios.count_documents({"rol": {"$ne": "administrador"}})
    total_eventos = collection_eventos.count_documents(filtro_usuario)

    filtro_cerrados = {
        "$and": [
            filtro_usuario,
            {
                "$or": [
                    {"estado_evento": "cerrado"},
                    {"estado_evento": "publicado", "fecha_fin": {"$lte": datetime.now()}}
                ]
            },
        ]
    }

    total_eventos_cerrados = collection_eventos.count_documents(filtro_cerrados)

    eventos_usuario = list(collection_eventos.find(filtro_usuario, {"codigo": 1}))
    codigos_eventos_usuario = [evento["codigo"] for evento in eventos_usuario]

    total_ponentes = collection_participantes.count_documents({
        "codigo_evento": {"$in": codigos_eventos_usuario},
        "rol": {"$in": ['ponente', 'tallerista', 'instructor']}
    })
    total_participantes = len(collection_participantes.distinct(
        "cedula",
        {"codigo_evento": {"$in": codigos_eventos_usuario}, "rol": "participante"}
    ))

    eventos_por_pagina = 20
    total_paginas = (total_eventos_cerrados + eventos_por_pagina - 1) // eventos_por_pagina

    eventos_cursor = collection_eventos.find(filtro_cerrados).sort("fecha_inicio", -1).skip((page - 1) * eventos_por_pagina).limit(eventos_por_pagina)
    eventos = list(eventos_cursor)

    for evento in eventos:
        es_organizador = collection_participantes.find_one({
            "codigo_evento": evento["codigo"],
            "cedula": str(current_user.cedula),
            "rol": "coorganizador"
        }) is not None

        evento["es_organizador"] = es_organizador
        codigo_evento = evento["codigo"]

        evento["total_participantes"] = len(collection_participantes.distinct(
            "cedula",
            {"codigo_evento": codigo_evento, "rol": "participante"}
        ))

        instrumento = evento.get('instrumento', evento.get('instrumento_encuesta', 'legacy'))
        if instrumento == 'encuesta_v2':
            evento["total_encuestas"] = collection_encuestas_v2.count_documents({
                "codigo_evento": codigo_evento,
                "respuestas": {"$exists": True, "$ne": {}}
            })
        else:
            evento["total_encuestas"] = collection_encuestas.count_documents({
                "codigo_evento": codigo_evento,
                "respuestas": {"$exists": True, "$ne": {}}
            })

        evento["instrumento"] = instrumento

        evento["total_ponentes"] = collection_participantes.count_documents({
            "codigo_evento": codigo_evento,
            "rol": {"$in": ['ponente', 'tallerista', 'instructor']}
        })

    return render_template(
        'metricas_usuario.html',
        active_section='metricas',
        page=page,
        total_paginas=total_paginas,
        total_usuarios=total_usuarios,
        total_eventos=total_eventos,
        total_eventos_cerrados=total_eventos_cerrados,
        total_ponentes=total_ponentes,
        total_participantes=total_participantes,
        eventos=eventos,
    )

###
### Funciones de agregación de datos nacionales
###
def get_national_statistics(year=None, region=None, unidad=None):
    """
    Obtiene estadísticas nacionales agregadas para el año especificado.
    Excluye eventos de tipo "Sesión Docente" y estado "borrador".
    
    Args:
        year (int): Año para el cual obtener estadísticas. Si es None, usa el año actual.
        region (str): Región específica para filtrar. Si es None, incluye todas las regiones.
        unidad (str): Unidad ejecutora específica para filtrar. Si es None, incluye todas las unidades.
    
    Returns:
        dict: Diccionario con estadísticas nacionales
    """
    from datetime import datetime
    
    # Usar año actual si no se especifica
    if year is None:
        year = datetime.now().year
    
    # Definir rango de fechas para el año especificado
    inicio_year = datetime(year, 1, 1)
    fin_year = datetime(year, 12, 31, 23, 59, 59)
    
    # Filtros para eventos válidos
    filtro_eventos = {
        "fecha_inicio": {"$gte": inicio_year, "$lte": fin_year},
        "tipo": {"$ne": "Sesión Docente"},
        "estado_evento": {"$ne": "borrador"}
    }
    
    # Agregar filtro de región si se especifica
    if region:
        filtro_eventos["region"] = region
    
    # Agregar filtro de unidad si se especifica
    # Si la unidad resuelve a un documento canónico, se usan sus aliases
    # históricos (nombres_anteriores) además del nombre y se restringe por región.
    if unidad:
        doc_unidad = resolver_unidad(unidad, region)
        if doc_unidad is not None:
            filtro_eventos["unidad_ejecutora"] = {"$in": nombres_equivalentes(doc_unidad)}
            if not region and doc_unidad.get('region'):
                filtro_eventos["region"] = doc_unidad['region']
        else:
            # No resuelve (desconocida o ambigua): mantener el valor escalar
            filtro_eventos["unidad_ejecutora"] = unidad
    
    try:
        # Obtener códigos de eventos válidos
        eventos_validos = list(collection_eventos.find(filtro_eventos, {"codigo": 1}))
        codigos_eventos = [evento["codigo"] for evento in eventos_validos]
        
        if not codigos_eventos:
            return {
                "total_registrations": 0,
                "unique_participants": 0,
                "total_presentations": 0,
                "eventos_con_ponencias": 0,
                "total_events": 0,
                "participantes_recurrentes": 0,
                "tasa_recurrencia": 0.0,
                "year": str(year)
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
        
        # Contar total de ponencias (presentaciones)
        total_presentations = collection_participantes.count_documents({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "ponente",
            "titulo_ponencia": {"$exists": True, "$ne": ""}
        })
        
        # Contar eventos que tienen al menos una ponencia
        pipeline_eventos_con_ponencias = [
            {"$match": {
                "codigo_evento": {"$in": codigos_eventos},
                "rol": "ponente",
                "titulo_ponencia": {"$exists": True, "$ne": ""}
            }},
            {"$group": {"_id": "$codigo_evento"}},
            {"$count": "eventos_con_ponencias"}
        ]
        
        eventos_con_ponencias_result = list(collection_participantes.aggregate(pipeline_eventos_con_ponencias))
        eventos_con_ponencias = eventos_con_ponencias_result[0]["eventos_con_ponencias"] if eventos_con_ponencias_result else 0
        
        # Contar total de eventos válidos
        total_events = len(eventos_validos)
        
        # Calcular tasa de recurrencia
        # Contar participantes que han asistido a más de un evento
        pipeline_recurrencia = [
            {"$match": {
                "codigo_evento": {"$in": codigos_eventos},
                "rol": "participante"
            }},
            {"$group": {
                "_id": "$cedula",
                "eventos_asistidos": {"$addToSet": "$codigo_evento"}
            }},
            {"$addFields": {
                "num_eventos": {"$size": "$eventos_asistidos"}
            }},
            {"$match": {
                "num_eventos": {"$gt": 1}
            }},
            {"$count": "participantes_recurrentes"}
        ]
        
        recurrencia_result = list(collection_participantes.aggregate(pipeline_recurrencia))
        participantes_recurrentes = recurrencia_result[0]["participantes_recurrentes"] if recurrencia_result else 0
        
        # Calcular tasa de recurrencia como porcentaje
        tasa_recurrencia = (participantes_recurrentes / unique_participants * 100) if unique_participants > 0 else 0
        
        return {
            "total_registrations": total_registrations,
            "unique_participants": unique_participants,
            "total_presentations": total_presentations,
            "eventos_con_ponencias": eventos_con_ponencias,
            "total_events": total_events,
            "participantes_recurrentes": participantes_recurrentes,
            "tasa_recurrencia": round(tasa_recurrencia, 1),
            "year": str(year)
        }
        
    except Exception as e:
        logger.error(f"Error al obtener estadísticas nacionales: {e}")
        return {
            "total_registrations": 0,
            "unique_participants": 0,
            "total_presentations": 0,
            "eventos_con_ponencias": 0,
            "total_events": 0,
            "participantes_recurrentes": 0,
            "tasa_recurrencia": 0.0,
            "year": str(year)
        }

def get_national_participants(year=None, region=None, unidad=None):
    """
    Obtiene todos los participantes de eventos válidos del año especificado.
    
    Args:
        year (int): Año para el cual obtener participantes. Si es None, usa el año actual.
        region (str): Región específica para filtrar. Si es None, incluye todas las regiones.
        unidad (str): Unidad ejecutora específica para filtrar. Si es None, incluye todas las unidades.
    
    Returns:
        list: Lista de documentos de participantes
    """
    from datetime import datetime
    
    # Usar año actual si no se especifica
    if year is None:
        year = datetime.now().year
    
    # Definir rango de fechas para el año especificado
    inicio_year = datetime(year, 1, 1)
    fin_year = datetime(year, 12, 31, 23, 59, 59)
    
    # Filtros para eventos válidos
    filtro_eventos = {
        "fecha_inicio": {"$gte": inicio_year, "$lte": fin_year},
        "tipo": {"$ne": "Sesión Docente"},
        "estado_evento": {"$ne": "borrador"}
    }
    
    # Agregar filtro de región si se especifica
    if region:
        filtro_eventos["region"] = region
    
    # Agregar filtro de unidad si se especifica
    # Si la unidad resuelve a un documento canónico, se usan sus aliases
    # históricos (nombres_anteriores) además del nombre y se restringe por región.
    if unidad:
        doc_unidad = resolver_unidad(unidad, region)
        if doc_unidad is not None:
            filtro_eventos["unidad_ejecutora"] = {"$in": nombres_equivalentes(doc_unidad)}
            if not region and doc_unidad.get('region'):
                filtro_eventos["region"] = doc_unidad['region']
        else:
            # No resuelve (desconocida o ambigua): mantener el valor escalar
            filtro_eventos["unidad_ejecutora"] = unidad
    
    try:
        # Obtener códigos de eventos válidos
        eventos_validos = list(collection_eventos.find(filtro_eventos, {"codigo": 1}))
        codigos_eventos = [evento["codigo"] for evento in eventos_validos]
        
        if not codigos_eventos:
            return []
        
        # Obtener participantes de eventos válidos
        participantes = list(collection_participantes.find({
            "codigo_evento": {"$in": codigos_eventos},
            "rol": "participante"
        }))
        
        return participantes
        
    except Exception as e:
        logger.error(f"Error al obtener participantes nacionales: {e}")
        return []

def get_national_events(year=None, region=None, unidad=None):
    """
    Obtiene todos los eventos válidos del año especificado.
    
    Args:
        year (int): Año para el cual obtener eventos. Si es None, usa el año actual.
        region (str): Región específica para filtrar. Si es None, incluye todas las regiones.
        unidad (str): Unidad ejecutora específica para filtrar. Si es None, incluye todas las unidades.
    
    Returns:
        list: Lista de documentos de eventos
    """
    from datetime import datetime
    
    # Usar año actual si no se especifica
    if year is None:
        year = datetime.now().year
    
    # Definir rango de fechas para el año especificado
    inicio_year = datetime(year, 1, 1)
    fin_year = datetime(year, 12, 31, 23, 59, 59)
    
    # Filtros para eventos válidos
    filtro_eventos = {
        "fecha_inicio": {"$gte": inicio_year, "$lte": fin_year},
        "tipo": {"$ne": "Sesión Docente"},
        "estado_evento": {"$ne": "borrador"}
    }
    
    # Agregar filtro de región si se especifica
    if region:
        filtro_eventos["region"] = region
    
    # Agregar filtro de unidad si se especifica
    # Si la unidad resuelve a un documento canónico, se usan sus aliases
    # históricos (nombres_anteriores) además del nombre y se restringe por región.
    if unidad:
        doc_unidad = resolver_unidad(unidad, region)
        if doc_unidad is not None:
            filtro_eventos["unidad_ejecutora"] = {"$in": nombres_equivalentes(doc_unidad)}
            if not region and doc_unidad.get('region'):
                filtro_eventos["region"] = doc_unidad['region']
        else:
            # No resuelve (desconocida o ambigua): mantener el valor escalar
            filtro_eventos["unidad_ejecutora"] = unidad
    
    try:
        eventos = list(collection_eventos.find(filtro_eventos))
        return eventos
        
    except Exception as e:
        logger.error(f"Error al obtener eventos nacionales: {e}")
        return []

###
### Métricas Nacionales
###
@app.route('/tablero/metricas/nacional')
@app.route('/tablero/metricas/nacional/<int:year>')
@app.route('/tablero/metricas/nacional/<int:year>/<string:region>')
@login_required
def tablero_metricas_nacional(year=None, region=None):
    from datetime import datetime
    
    # Obtener el año actual si no se especifica
    current_year = datetime.now().year
    if year is None:
        year = current_year
    
    # Validar que el año esté en el rango permitido (desde 2025 hasta año actual)
    if year < 2025 or year > current_year:
        year = current_year
    
    # Definir regiones disponibles
    regiones_disponibles = {
        'todas': 'Todas las regiones',
        'bocasdeltoro': 'Bocas del Toro',
        'cocle': 'Coclé',
        'colon': 'Colón',
        'chiriqui': 'Chiriquí',
        'herrera': 'Herrera',
        'lossantos': 'Los Santos',
        'veraguas': 'Veraguas',
        'panamaoeste': 'Panamá Oeste',
        'panamaeste': 'Panamá Este',
        'panama': 'Panamá Metro',
        'sanmiguelito': 'San Miguelito'
    }
    
    # Validar región
    if region is None or region not in regiones_disponibles:
        region = 'todas'
    
    try:
        # Obtener estadísticas nacionales agregadas para el año y región especificados
        estadisticas = get_national_statistics(year, region if region != 'todas' else None)
        
        # Obtener datos de participantes y eventos para gráficas
        participantes = get_national_participants(year, region if region != 'todas' else None)
        eventos = get_national_events(year, region if region != 'todas' else None)
        
        # Determinar título según región
        titulo_region = regiones_disponibles.get(region, 'Nacional')
        if region == 'todas':
            titulo_base = f"Departamento Nacional de Docencia e Investigación - {year}"
        else:
            titulo_base = f"Región de {titulo_region} - {year}"
                
        # Generar gráficas usando funciones existentes y nuevas
        grafica_perfil = generar_grafica_perfil(participantes, titulo_base)
        grafica_region = generar_grafica_region(participantes, titulo_base)
        
        # Generar nuevas gráficas de eventos
        grafica_modalidad = generar_grafica_modalidad(eventos, titulo_base, "Distribución de Eventos por Modalidad")
        grafica_categoria = generar_grafica_categoria(eventos, titulo_base, "Distribución de Eventos por Categoría")
        grafica_mensual = generar_grafica_mensual(eventos, titulo_base, "Distribución Mensual de Eventos")
        grafica_eventos_provincia = generar_grafica_eventos_provincia(eventos, titulo_base, "Distribución de Eventos por Provincia")
        grafica_horas_registro = generar_histograma_horas_registro(eventos, titulo_base, "Distribución de Registros por Hora del Día")
        
        print(f"DEBUG: Gráficas generadas - modalidad: {'Sí' if grafica_modalidad else 'No'}, categoria: {'Sí' if grafica_categoria else 'No'}, mensual: {'Sí' if grafica_mensual else 'No'}, provincia: {'Sí' if grafica_eventos_provincia else 'No'}, horas: {'Sí' if grafica_horas_registro else 'No'}")
        
        print(f"DEBUG: Gráficas generadas - perfil: {'Sí' if grafica_perfil else 'No'}, región: {'Sí' if grafica_region else 'No'}")
                
        # Generar lista de años disponibles (desde 2025 hasta año actual)
        years_available = list(range(2025, current_year + 1))
        
        return render_template('metrica_nacional.html', 
                             active_section='metricas',
                             estadisticas=estadisticas,
                             grafica_perfil=grafica_perfil,
                             grafica_region=grafica_region,
                             grafica_modalidad=grafica_modalidad,
                             grafica_categoria=grafica_categoria,
                             grafica_mensual=grafica_mensual,
                             grafica_eventos_provincia=grafica_eventos_provincia,
                             grafica_horas_registro=grafica_horas_registro,
                             current_year=current_year,
                             selected_year=year,
                             selected_region=region,
                             regiones_disponibles=regiones_disponibles,
                             titulo_region=titulo_region,
                             years_available=years_available)
    
    except Exception as e:
        logger.error(f"Error en métricas nacionales: {e}")
        import traceback
        traceback.print_exc()
        # En caso de error, mostrar template con datos vacíos
        estadisticas_vacias = {
            "total_registrations": 0,
            "unique_participants": 0,
            "total_presentations": 0,
            "total_events": 0,
            "participantes_recurrentes": 0,
            "tasa_recurrencia": 0.0,
            "year": str(year)
        }
        years_available = list(range(2025, current_year + 1))
        return render_template('metrica_nacional.html', 
                             active_section='metricas',
                             estadisticas=estadisticas_vacias,
                             grafica_perfil=None,
                             grafica_region=None,
                             grafica_modalidad=None,
                             grafica_categoria=None,
                             grafica_mensual=None,
                             grafica_eventos_provincia=None,
                             grafica_horas_registro=None,
                             current_year=current_year,
                             selected_year=year,
                             selected_region=region,
                             regiones_disponibles=regiones_disponibles,
                             titulo_region=titulo_region if region else 'Nacional',
                             years_available=years_available)

###
### Métricas - Mi región
###
@app.route('/tablero/metricas/mi-region')
@app.route('/tablero/metricas/mi-region/<int:year>')
@app.route('/tablero/metricas/mi-region/<int:year>/<unidad>')
@login_required
def tablero_metricas_regional(year=None, unidad=None):
    from datetime import datetime
    
    # Verificar que el usuario tenga rol de coordinador regional
    if current_user.rol != 'coordinador-regional':
        flash('No tienes permiso para acceder a esta página.', 'error')
        return redirect(url_for('tablero_coordinadores'))
    
    # Verificar que el usuario tenga una región asignada
    if not current_user.region:
        flash('No tienes una región asignada. Contacta al administrador.', 'error')
        return redirect(url_for('tablero_coordinadores'))
    
    # Obtener el año actual si no se especifica
    current_year = datetime.now().year
    if year is None:
        year = current_year
    
    # Validar que el año esté en el rango permitido (desde 2025 hasta año actual)
    if year < 2025 or year > current_year:
        year = current_year
    
    # Mapeo de códigos CSS a slugs de región (usados en eventos)
    CSS_TO_REGION_SLUG = {
        "css01": "bocasdeltoro",
        "css02": "cocle",
        "css03": "colon",
        "css04": "chiriqui",
        "css06": "herrera",
        "css07": "lossantos",
        "css09": "veraguas",
        "css13": "panamaoeste",
        "css082": "panamaeste",
        "css081": "panama",
        "css088": "sanmiguelito"
    }
    
    # Mapeo de slugs de región a nombres legibles
    REGION_SLUG_TO_NAME = {
        "panama": "Panamá Metro",
        "sanmiguelito": "San Miguelito",
        "panamaoeste": "Panamá Oeste",
        "panamaeste": "Panamá Este",
        "bocasdeltoro": "Bocas del Toro",
        "cocle": "Coclé",
        "colon": "Colón",
        "chiriqui": "Chiriquí",
        "herrera": "Herrera",
        "lossantos": "Los Santos",
        "veraguas": "Veraguas"
    }
    
    # Obtener la región del usuario (código CSS como css04)
    region_css_code = current_user.region
    
    # Convertir código CSS a slug de región
    region_usuario = CSS_TO_REGION_SLUG.get(region_css_code)
    
    if not region_usuario:
        flash(f'Código de región no válido: {region_css_code}. Contacta al administrador.', 'error')
        return redirect(url_for('tablero_coordinadores'))
    
    # Obtener nombre legible de la región
    titulo_region = REGION_SLUG_TO_NAME.get(region_usuario, region_usuario.title())
    
    # Decodificar el parámetro de unidad si existe (viene URL-encoded)
    if unidad:
        from urllib.parse import unquote
        unidad = unquote(unidad)
    
    try:
        # Obtener estadísticas regionales agregadas para el año especificado
        estadisticas = get_national_statistics(year, region_usuario, unidad)
        
        # Obtener datos de participantes y eventos para gráficas
        participantes = get_national_participants(year, region_usuario, unidad)
        eventos = get_national_events(year, region_usuario, unidad)
        
        # Determinar título según región y unidad
        if unidad:
            titulo_base = f"{unidad} - {year}"
        else:
            titulo_base = f"Coordinación Regional de {titulo_region} - {year}"
        
        # Generar gráficas usando funciones existentes
        grafica_perfil = generar_grafica_perfil(participantes, titulo_base)
        grafica_region = generar_grafica_region(participantes, titulo_base)
        
        # Generar gráficas de eventos
        grafica_modalidad = generar_grafica_modalidad(eventos, titulo_base, "Distribución de Eventos por Modalidad")
        grafica_categoria = generar_grafica_categoria(eventos, titulo_base, "Distribución de Eventos por Categoría")
        grafica_mensual = generar_grafica_mensual(eventos, titulo_base, "Distribución Mensual de Eventos")
        # Para métricas regionales, usar gráfica por unidad ejecutora en lugar de provincia
        grafica_eventos_provincia = generar_grafica_eventos_unidad(eventos, titulo_base, "Distribución de Eventos por Unidad Ejecutora")
        grafica_horas_registro = generar_histograma_horas_registro(eventos, titulo_base, "Distribución de Registros por Hora del Día")
        
        # Generar lista de años disponibles (desde 2025 hasta año actual)
        years_available = list(range(2025, current_year + 1))
        
        return render_template('metrica_region.html', 
                             active_section='metricas',
                             estadisticas=estadisticas,
                             grafica_perfil=grafica_perfil,
                             grafica_region=grafica_region,
                             grafica_modalidad=grafica_modalidad,
                             grafica_categoria=grafica_categoria,
                             grafica_mensual=grafica_mensual,
                             grafica_eventos_provincia=grafica_eventos_provincia,
                             grafica_horas_registro=grafica_horas_registro,
                             current_year=current_year,
                             selected_year=year,
                             selected_unidad=unidad,
                             titulo_region=titulo_region,
                             region_css_code=region_css_code,
                             years_available=years_available)
    
    except Exception as e:
        logger.error(f"Error en métricas regionales: {e}")
        import traceback
        traceback.print_exc()
        # En caso de error, mostrar template con datos vacíos
        estadisticas_vacias = {
            "total_registrations": 0,
            "unique_participants": 0,
            "total_presentations": 0,
            "total_events": 0,
            "participantes_recurrentes": 0,
            "tasa_recurrencia": 0.0,
            "year": str(year)
        }
        years_available = list(range(2025, current_year + 1))
        return render_template('metrica_region.html', 
                             active_section='metricas',
                             estadisticas=estadisticas_vacias,
                             grafica_perfil=None,
                             grafica_region=None,
                             grafica_modalidad=None,
                             grafica_categoria=None,
                             grafica_mensual=None,
                             grafica_eventos_provincia=None,
                             grafica_horas_registro=None,
                             current_year=current_year,
                             selected_year=year,
                             selected_unidad=unidad,
                             titulo_region=titulo_region,
                             region_css_code=region_css_code,
                             years_available=years_available)

###
### LMS Metrics Dashboard - General
###
@app.route('/tablero/metricas/lms')
@app.route('/tablero/metricas/lms/page/<int:page>')
@login_required
def tablero_metricas_lms(page=1):
    
    # Filtrar eventos con LMS activado (excluyendo registro abierto)
    eventos_lms_query = {
        "lms_activo": True,
        'registro_abierto': {'$ne': True}
    }
    
    # Obtener métricas generales de LMS (excluyendo registro abierto)
    total_eventos_lms = collection_eventos.count_documents(eventos_lms_query)
    total_eventos_lms_cerrados = collection_eventos.count_documents({
        **eventos_lms_query, 
        "estado_evento": "cerrado"
    })
    
    # Contar participantes en eventos LMS (excluyendo registro abierto)
    eventos_lms = list(collection_eventos.find(eventos_lms_query, {"codigo": 1}))
    codigos_eventos_lms = [evento["codigo"] for evento in eventos_lms]
    
    total_participantes_lms = collection_participantes.count_documents({
        "codigo_evento": {"$in": codigos_eventos_lms},
        "rol": "participante"
    })
    
    # Contar exámenes realizados
    total_examenes_realizados = collection_exam_results.count_documents({
        "codigo_evento": {"$in": codigos_eventos_lms}
    })
    
    # Calcular promedio de intentos por examen
    pipeline_intentos = [
        {"$match": {"codigo_evento": {"$in": codigos_eventos_lms}}},
        {"$group": {
            "_id": None,
            "promedio_intentos": {"$avg": "$numero_intento"}
        }}
    ]
    resultado_intentos = list(collection_exam_results.aggregate(pipeline_intentos))
    promedio_intentos = round(resultado_intentos[0]["promedio_intentos"], 2) if resultado_intentos else 0
    
    # Calcular promedio de calificaciones
    pipeline_calificaciones = [
        {"$match": {"codigo_evento": {"$in": codigos_eventos_lms}}},
        {"$group": {
            "_id": None,
            "promedio_calificacion": {"$avg": "$calificacion"}
        }}
    ]
    resultado_calificaciones = list(collection_exam_results.aggregate(pipeline_calificaciones))
    promedio_calificacion = round(resultado_calificaciones[0]["promedio_calificacion"], 2) if resultado_calificaciones else 0
    
    # Paginación para eventos LMS
    eventos_por_pagina = 20
    total_paginas = (total_eventos_lms + eventos_por_pagina - 1) // eventos_por_pagina
    
    # Obtener todos los eventos con LMS activo para la página actual
    eventos_cursor = collection_eventos.find(
        eventos_lms_query
    ).sort("fecha_inicio", -1).skip((page - 1) * eventos_por_pagina).limit(eventos_por_pagina)
    
    eventos = list(eventos_cursor)
    
    # Añadir métricas específicas para cada evento
    for evento in eventos:
        codigo_evento = evento["codigo"]
        
        # Verificar si el usuario es organizador
        es_organizador = collection_participantes.find_one({
            "codigo_evento": codigo_evento,
            "cedula": str(current_user.cedula),
            "rol": "coorganizador"
        }) is not None
        evento["es_organizador"] = es_organizador
        
        # Métricas de participantes
        evento["total_participantes"] = collection_participantes.count_documents({
            "codigo_evento": codigo_evento,
            "rol": "participante"
        })
        
        # Métricas de exámenes
        evento["total_examenes"] = collection_eva.count_documents({
            "codigo_evento": codigo_evento,
            "tipo": "examen"
        })
        
        evento["total_resultados_examenes"] = collection_exam_results.count_documents({
            "codigo_evento": codigo_evento
        })
        
        # Promedio de calificación para este evento
        pipeline_evento = [
            {"$match": {"codigo_evento": codigo_evento}},
            {"$group": {
                "_id": None,
                "promedio": {"$avg": "$calificacion"}
            }}
        ]
        resultado_evento = list(collection_exam_results.aggregate(pipeline_evento))
        evento["promedio_calificacion"] = round(resultado_evento[0]["promedio"], 2) if resultado_evento else 0
    
    return render_template(
        'metricas_lms.html',
        active_section='metricas',
        page=page,
        total_paginas=total_paginas,
        total_eventos_lms=total_eventos_lms,
        total_eventos_lms_cerrados=total_eventos_lms_cerrados,
        total_participantes_lms=total_participantes_lms,
        total_examenes_realizados=total_examenes_realizados,
        promedio_intentos=promedio_intentos,
        promedio_calificacion=promedio_calificacion,
        eventos=eventos,
    )

###
### LMS Metrics Dashboard - Specific Event
###
@app.route('/tablero/metricas/lms/<codigo_evento>')
@login_required
def tablero_metricas_lms_evento(codigo_evento):
    
    # Verificar que el evento existe y tiene LMS activado. Se usa el
    # predicado compartido (con fallback legacy por modalidad) para que
    # los eventos abiertos creados antes del campo `lms_activo` no
    # respondan 404 desde los enlaces «Ver Métricas LMS».
    evento = collection_eventos.find_one({
        "codigo": codigo_evento,
    })

    if not evento or not es_evento_lms(evento):
        abort(404)
    
    # Verificar si el usuario es organizador
    es_organizador = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": str(current_user.cedula),
        "rol": "coorganizador"
    }) is not None
    
    # Métricas generales del evento
    total_participantes = collection_participantes.count_documents({
        "codigo_evento": codigo_evento,
        "rol": "participante"
    })
    
    # Obtener exámenes y filtrar solo evaluables
    from app.plataforma import parse_qbank_config
    examenes_raw = list(collection_eva.find({
        "codigo_evento": codigo_evento,
        "tipo": "examen"
    }).sort("orden", 1))
    
    examenes = []
    ordenes_evaluables = []
    for ex in examenes_raw:
        qbank_config = ex.get('qbank_config', '')
        if qbank_config:
            _, _, _, _, _, evaluable = parse_qbank_config(qbank_config)
        else:
            evaluable = True
        if evaluable:
            ordenes_evaluables.append(ex["orden"])
            examenes.append(ex)
    
    total_examenes = len(examenes)

    # Match evaluable con FK estable examen_id + fallback a orden para
    # históricos (ver mejor_resultado_examen en app/plataforma.py).
    ids_evaluables = [str(ex["_id"]) for ex in examenes]
    match_evaluable = {"codigo_evento": codigo_evento}
    if ordenes_evaluables:
        match_evaluable["$or"] = [
            {"examen_id": {"$in": ids_evaluables}},
            {"examen_id": None, "orden_examen": {"$in": ordenes_evaluables}},
            {"examen_id": {"$exists": False}, "orden_examen": {"$in": ordenes_evaluables}},
        ]
    
    total_resultados = collection_exam_results.count_documents(match_evaluable)
    
    # Métricas de calificaciones
    pipeline_calificaciones = [
        {"$match": match_evaluable},
        {"$group": {
            "_id": None,
            "promedio": {"$avg": "$calificacion"},
            "maximo": {"$max": "$calificacion"},
            "minimo": {"$min": "$calificacion"}
        }}
    ]
    resultado_calificaciones = list(collection_exam_results.aggregate(pipeline_calificaciones))
    
    if resultado_calificaciones:
        promedio_calificacion = round(resultado_calificaciones[0]["promedio"], 1)
        calificacion_maxima = round(resultado_calificaciones[0]["maximo"], 1)
        calificacion_minima = round(resultado_calificaciones[0]["minimo"], 1)
    else:
        promedio_calificacion = 0
        calificacion_maxima = 0
        calificacion_minima = 0
    
    # Distribución de calificaciones
    pipeline_distribucion = [
        {"$match": match_evaluable},
        {"$bucket": {
            "groupBy": "$calificacion",
            "boundaries": [0, 60, 70, 80, 90, 100],
            "default": "100+",
            "output": {"count": {"$sum": 1}}
        }}
    ]
    distribucion_calificaciones = list(collection_exam_results.aggregate(pipeline_distribucion))
    
    # Obtener todos los participantes del evento con sus datos
    participantes_raw = collection_participantes.find({
        "codigo_evento": codigo_evento,
        "rol": "participante"
    }).sort("apellidos", 1)
    
    participantes_por_cedula = {}
    for p in participantes_raw:
        cedula = p.get("cedula", "")
        if cedula not in participantes_por_cedula:
            participantes_por_cedula[cedula] = p
    
    participantes_lista = list(participantes_por_cedula.values())

    # Obtener resultados de exámenes por cédula y por examen (solo evaluables).
    # La clave de agrupación prefiere examen_id (estable) con fallback a orden.
    pipeline_intentos = [
        {"$match": match_evaluable},
        {"$group": {
            "_id": {"cedula": "$cedula_participante", "orden": "$orden_examen", "eid": "$examen_id"},
            "total_intentos": {"$max": "$numero_intento"},
            "mejor_calificacion": {"$max": "$calificacion"}
        }}
    ]
    resultados_raw = list(collection_exam_results.aggregate(pipeline_intentos))

    eid_a_orden = {str(ex["_id"]): ex.get("orden") for ex in examenes}
    resultados_por_cedula = {}
    for r in resultados_raw:
        cedula = r["_id"]["cedula"]
        orden = eid_a_orden.get(str(r["_id"].get("eid") or "")) or r["_id"]["orden"]
        if cedula not in resultados_por_cedula:
            resultados_por_cedula[cedula] = {}
        actual = resultados_por_cedula[cedula].get(orden)
        nuevo = {
            "total_intentos": r.get("total_intentos", 0),
            "mejor_calificacion": round(r.get("mejor_calificacion", 0), 1),
        }
        # Si el mismo examen aparece por ambas claves (remap parcial),
        # conservar el mejor.
        if actual is None or nuevo["mejor_calificacion"] > actual["mejor_calificacion"]:
            resultados_por_cedula[cedula][orden] = nuevo
    
    # Combinar datos de participantes con resultados de exámenes
    datos_participantes = []
    for p in participantes_lista:
        cedula = p.get("cedula", "")
        res_por_examen = resultados_por_cedula.get(cedula, {})
        datos_participantes.append({
            "cedula": cedula,
            "nombres": p.get("nombres", ""),
            "apellidos": p.get("apellidos", ""),
            "resultados": res_por_examen,
        })
    
    total_intentos_lista = [
        sum(r.get("total_intentos", 0) for r in p["resultados"].values())
        for p in datos_participantes
    ]
    promedio_intentos = round(sum(total_intentos_lista) / len(total_intentos_lista), 2) if total_intentos_lista else 0
    participantes_con_examenes = sum(1 for t in total_intentos_lista if t > 0)

    # Gráfica de perfil profesional (igual que la Gráfica No 1 de
    # informe_v2): solo en eventos con registro abierto. Por cada perfil
    # añade columnas extra con cuántos aprobaron el examen (>= 80%) y
    # cuántos necesitaron más de un intento para aprobar.
    grafica_perfil = None
    aprobados_examen = 0
    aprobados_por_perfil = {}
    reintentos_por_perfil = {}
    if evento.get("registro_abierto"):
        perfiles_por_cedula = {
            str(p.get("cedula") or "").strip(): p.get("perfil", "otro")
            for p in participantes_lista
        }
        cedulas_aprobadas = {
            str(p.get("cedula") or "").strip()
            for p in datos_participantes
            if any(
                r.get("mejor_calificacion", 0) >= 80
                for r in p["resultados"].values()
            )
        }
        aprobados_examen = len(cedulas_aprobadas)
        for cedula in cedulas_aprobadas:
            perfil = perfiles_por_cedula.get(cedula, "otro")
            aprobados_por_perfil[perfil] = aprobados_por_perfil.get(perfil, 0) + 1

        # Primer intento aprobado por participante: si es > 1, necesitó
        # más de un intento para aprobar.
        intento_aprobado = {}
        for doc in collection_exam_results.find(
            match_evaluable,
            {"cedula_participante": 1, "numero_intento": 1,
             "calificacion": 1, "_id": 0},
        ):
            if (doc.get("calificacion") or 0) < 80:
                continue
            cedula = str(doc.get("cedula_participante") or "").strip()
            intento = int(doc.get("numero_intento") or 1)
            actual = intento_aprobado.get(cedula)
            if actual is None or intento < actual:
                intento_aprobado[cedula] = intento
        for cedula, intento in intento_aprobado.items():
            if intento > 1:
                perfil = perfiles_por_cedula.get(cedula, "otro")
                reintentos_por_perfil[perfil] = (
                    reintentos_por_perfil.get(perfil, 0) + 1
                )

        grafica_perfil = generar_grafica_perfil(
            participantes_lista,
            evento.get('nombre', 'Evento'),
            aprobados_examen=aprobados_examen,
            participantes_con_examenes=participantes_con_examenes,
            aprobados_por_perfil=aprobados_por_perfil,
            reintentos_por_perfil=reintentos_por_perfil,
            total_participantes=len(participantes_lista),
        )
    
    # Añadir estadísticas por examen (match por examen_id + fallback a orden)
    for examen in examenes:
        match_un_examen = {
            "codigo_evento": codigo_evento,
            "$or": [
                {"examen_id": str(examen["_id"])},
                {"examen_id": None, "orden_examen": examen["orden"]},
                {"examen_id": {"$exists": False}, "orden_examen": examen["orden"]},
            ],
        }
        examen_resultados = collection_exam_results.count_documents(match_un_examen)
        examen["total_resultados"] = examen_resultados

        # Media de intentos por participante para este examen
        pipeline_media_intentos = [
            {"$match": match_un_examen},
            {"$group": {
                "_id": "$cedula_participante",
                "max_intento": {"$max": "$numero_intento"}
            }},
            {"$group": {
                "_id": None,
                "media": {"$avg": "$max_intento"}
            }}
        ]
        resultado_media = list(collection_exam_results.aggregate(pipeline_media_intentos))
        examen["media_intentos"] = round(resultado_media[0]["media"], 2) if resultado_media else 0
        
        # Promedio de calificación para este examen específico
        pipeline_examen = [
            {"$match": match_un_examen},
            {"$group": {
                "_id": None,
                "promedio": {"$avg": "$calificacion"}
            }}
        ]
        resultado_examen = list(collection_exam_results.aggregate(pipeline_examen))
        examen["promedio_calificacion"] = round(resultado_examen[0]["promedio"], 1) if resultado_examen else 0
        
        # Promedio solo primer intento
        pipeline_inicial = [
            {"$match": {**match_un_examen, "numero_intento": 1}},
            {"$group": {
                "_id": None,
                "promedio": {"$avg": "$calificacion"}
            }}
        ]
        resultado_inicial = list(collection_exam_results.aggregate(pipeline_inicial))
        examen["promedio_inicial"] = round(resultado_inicial[0]["promedio"], 1) if resultado_inicial else 0
        
        # Boxplot stats
        calificaciones_raw = list(collection_exam_results.find(
            match_un_examen,
            {"calificacion": 1}
        ))
        calificaciones = sorted([r["calificacion"] for r in calificaciones_raw])
        if calificaciones:
            examen["boxplot"] = {
                "min": round(calificaciones[0], 1),
                "q1": round(float(np.percentile(calificaciones, 25)), 1),
                "median": round(float(np.percentile(calificaciones, 50)), 1),
                "q3": round(float(np.percentile(calificaciones, 75)), 1),
                "max": round(calificaciones[-1], 1),
            }
        else:
            examen["boxplot"] = None
        
        # Boxplot stats (solo primer intento)
        calificaciones_inicial_raw = list(collection_exam_results.find(
            {**match_un_examen, "numero_intento": 1},
            {"calificacion": 1}
        ))
        calificaciones_inicial = sorted([r["calificacion"] for r in calificaciones_inicial_raw])
        if calificaciones_inicial:
            examen["boxplot_inicial"] = {
                "min": round(calificaciones_inicial[0], 1),
                "q1": round(float(np.percentile(calificaciones_inicial, 25)), 1),
                "median": round(float(np.percentile(calificaciones_inicial, 50)), 1),
                "q3": round(float(np.percentile(calificaciones_inicial, 75)), 1),
                "max": round(calificaciones_inicial[-1], 1),
            }
        else:
            examen["boxplot_inicial"] = None
    
    # Swarm plot por examen
    bell_curve_img = None
    if examenes and any(e.get("boxplot") for e in examenes):
        colors = ['#3b82f6', '#ef4444', '#10b981', '#f59e0b', '#8b5cf6', '#ec4899', '#06b6d4']
        rows = []
        exam_stats = []
        for i, examen in enumerate(examenes):
            if not examen.get("boxplot"):
                continue
            titulo = examen.get("titulo", f"Examen {examen['orden']}")
            match_swarm = {
                "codigo_evento": codigo_evento,
                "$or": [
                    {"examen_id": str(examen["_id"])},
                    {"examen_id": None, "orden_examen": examen["orden"]},
                    {"examen_id": {"$exists": False}, "orden_examen": examen["orden"]},
                ],
            }
            calificaciones_raw = list(collection_exam_results.find(
                match_swarm,
                {"calificacion": 1}
            ))
            calificaciones = [r["calificacion"] for r in calificaciones_raw]
            if len(set(calificaciones)) < 2:
                continue
            for r in calificaciones_raw:
                rows.append({"Calificación": r["calificacion"], "Examen": titulo})
            color = colors[i % len(colors)]
            media = np.mean(calificaciones)
            desviacion = np.std(calificaciones, ddof=1)
            exam_stats.append({"media": media, "desviacion": desviacion, "color": color, "titulo": titulo, "n": len(calificaciones)})

        if rows:
            df = pd.DataFrame(rows)
            exam_order = [s["titulo"] for s in exam_stats]
            df["Examen"] = pd.Categorical(df["Examen"], categories=exam_order, ordered=True)
            palette = [s["color"] for s in exam_stats]
            n_exams = len(exam_order)
            fig, ax = plt.subplots(figsize=(max(6, n_exams * 1.8), 4))
            fig.patch.set_facecolor('white')
            ax.set_facecolor('white')

            sns.boxplot(data=df, x="Examen", y="Calificación", ax=ax,
                        palette=palette, width=0.5, linewidth=1, fliersize=0,
                        boxprops=dict(alpha=0.25),
                        whiskerprops=dict(color='none'),
                        capprops=dict(color='none'),
                        medianprops=dict(color="#374151", linewidth=1.5))

            if len(df) > 500:
                sns.stripplot(data=df, x="Examen", y="Calificación", palette=palette, ax=ax, size=3, alpha=0.5, jitter=0.3)
            else:
                sns.swarmplot(data=df, x="Examen", y="Calificación", palette=palette, ax=ax, size=4, alpha=0.7)

            for i, stat in enumerate(exam_stats):
                x_pos = i
                color = stat["color"]
                media = stat["media"]
                desviacion = stat["desviacion"]
                ax.plot(x_pos, media, 'D', color=color, markersize=6, zorder=5)

            ax.set_ylabel('Calificación', fontsize=9)
            ax.set_ylim(0, 105)
            ax.set_yticks(range(0, 101, 10))
            ax.tick_params(labelsize=8)
            for spine in ['top', 'right']:
                ax.spines[spine].set_visible(False)
            ax.grid(True, axis='y', alpha=0.3)

            from matplotlib.lines import Line2D
            legend_elements = [
                Line2D([0], [0], marker='D', color='w', markerfacecolor=s['color'],
                       markersize=6, label=f"{s['titulo']}  \u00b5 = {s['media']:.1f} / n = {s['n']}")
                for s in exam_stats
            ]
            ax.legend(handles=legend_elements, fontsize=7, loc='upper left', bbox_to_anchor=(1.02, 1),
                      framealpha=0.8)

            buf = io.BytesIO()
            fig.savefig(buf, format='png', dpi=120, bbox_inches='tight', transparent=False)
            buf.seek(0)
            bell_curve_img = base64.b64encode(buf.getvalue()).decode('utf-8')
            plt.close(fig)

    boxplot_mins = [e["boxplot"]["min"] for e in examenes if e.get("boxplot")] + [e["boxplot_inicial"]["min"] for e in examenes if e.get("boxplot_inicial")]
    boxplot_maxs = [e["boxplot"]["max"] for e in examenes if e.get("boxplot")] + [e["boxplot_inicial"]["max"] for e in examenes if e.get("boxplot_inicial")]
    if boxplot_mins and boxplot_maxs:
        global_min = min(boxplot_mins)
        global_max = max(boxplot_maxs)
        padding = max((global_max - global_min) * 0.05, 5)
        boxplot_view_min = max(0, global_min - padding)
        boxplot_view_max = min(100, global_max + padding)
    else:
        boxplot_view_min = 0
        boxplot_view_max = 100

    return render_template(
        'metricas_lms_evento.html',
        active_section='metricas',
        evento=evento,
        es_organizador=es_organizador,
        total_participantes=total_participantes,
        total_examenes=total_examenes,
        total_resultados=total_resultados,
        promedio_calificacion=promedio_calificacion,
        calificacion_maxima=calificacion_maxima,
        calificacion_minima=calificacion_minima,
        distribucion_calificaciones=distribucion_calificaciones,
        grafica_perfil=grafica_perfil,
        aprobados_examen=aprobados_examen,
        total_participantes_unicos=len(participantes_lista),
        promedio_intentos=promedio_intentos,
        participantes_con_examenes=participantes_con_examenes,
        examenes=examenes,
        datos_participantes=datos_participantes,
        boxplot_view_min=boxplot_view_min,
        boxplot_view_max=boxplot_view_max,
        bell_curve_img=bell_curve_img
    )

###
### Eventos Abiertos - Con Registro Abierto
###

def listar_eventos_abiertos(page=1):
    
    # Filtrar eventos que tienen registro abierto habilitado
    eventos_query = {
        "registro_abierto": True
    }
    
    # Paginación
    eventos_por_pagina = 20
    total_eventos = collection_eventos.count_documents(eventos_query)
    total_paginas = (total_eventos + eventos_por_pagina - 1) // eventos_por_pagina
    
    # Obtener eventos para la página actual
    eventos_cursor = collection_eventos.find(eventos_query).sort("fecha_inicio", -1).skip((page - 1) * eventos_por_pagina).limit(eventos_por_pagina)
    eventos = list(eventos_cursor)
    
    # Añadir información adicional para cada evento
    for evento in eventos:
        codigo_evento = evento["codigo"]
        
        # Verificar si el usuario es organizador
        es_organizador = collection_participantes.find_one({
            "codigo_evento": codigo_evento,
            "cedula": str(current_user.cedula),
            "rol": "coorganizador"
        }) is not None
        evento["es_organizador"] = es_organizador
        
        # Contar participantes
        evento["total_participantes"] = collection_participantes.count_documents({
            "codigo_evento": codigo_evento,
            "rol": "participante"
        })
        
        # Contar contenidos LMS (mantener para compatibilidad)
        evento["total_contenidos"] = collection_eva.count_documents({
            "codigo_evento": codigo_evento
        })
        
        # Contar exámenes (mantener para compatibilidad)
        evento["total_examenes"] = collection_eva.count_documents({
            "codigo_evento": codigo_evento,
            "tipo": "examen"
        })
        
        # Verificar si tiene contenidos LMS (mantener para compatibilidad)
        evento["tiene_lms"] = evento["total_contenidos"] > 0
        
        # Verificar si tiene registro abierto habilitado
        evento["registro_abierto"] = evento.get("registro_abierto", False)
    
    return render_template(
        'docencia_abiertas.html',
        active_section='eventos',
        page=page,
        total_paginas=total_paginas,
        total_eventos=total_eventos,
        eventos=eventos,
    )

###
### Política de privacidad y protección de datos personales
###
@app.route('/politica-privacidad', methods=['GET'])
def politica_privacidad():
    return render_template('politica_privacidad.html')

###
### Contacto
###
@app.route('/contacto', methods=['GET'])
def contacto():
    return render_template('contacto.html')

###
### La imagen del médico (submenú de Nosotros)
###
@app.route('/nosotros/imagen-del-medico', methods=['GET'])
def imagen_del_medico():
    return render_template('imagen_del_medico.html')

###
### Visión y misión del odontólogo (submenú de Nosotros)
###
@app.route('/nosotros/vision-mision-odontologo', methods=['GET'])
def vision_mision_odontologo():
    return render_template('vision_mision_odontologo.html')

###
### Docencia (sección principal)
###
@app.context_processor
def tarjetas_docencia_contexto():
    """Tarjetas de /docencia disponibles en todas las plantillas (navbar).

    Si el contenido publicado no puede consultarse, ninguna tarjeta se muestra.
    """
    try:
        from app.publicaciones.services import tarjetas_docencia
        return {'tarjetas': tarjetas_docencia()}
    except Exception:
        return {'tarjetas': {'normativa_url': None, 'convocatorias_url': None}}


@app.route('/docencia')
def docencia():
    return render_template('docencia.html')

###
### Investigación (sección principal)
###
@app.context_processor
def tarjetas_investigacion_contexto():
    """Tarjetas de /investigacion disponibles en todas las plantillas.

    Si el contenido publicado no puede consultarse, ninguna tarjeta se muestra.
    """
    try:
        from app.publicaciones.services import tarjetas_investigacion
        return {'tarjetas_investigacion': tarjetas_investigacion()}
    except Exception:
        return {'tarjetas_investigacion': {'normativa_url': None}}


@app.context_processor
def menu_publico_contexto():
    """Páginas publicadas marcadas para el menú del navbar.

    Si el contenido publicado no puede consultarse, el menú queda vacío.
    """
    try:
        from app.publicaciones.services import menu_publico
        return {'menu_nav': menu_publico()}
    except Exception:
        return {'menu_nav': {
            'raiz': [],
            'secciones': {'docencia': [], 'investigacion': []},
            'pie': [],
        }}


@app.context_processor
def permisos_publicaciones_contexto():
    """Expone si el usuario actual puede editar contenido de publicaciones."""
    try:
        from app.publicaciones.decoradores import usuario_puede_editar_publicaciones
        return {'puede_editar_publicaciones': usuario_puede_editar_publicaciones()}
    except Exception:
        return {'puede_editar_publicaciones': False}


@app.route('/investigacion')
def investigacion():
    return render_template('investigacion.html')

###
### Nosotros
###
@app.route('/nosotros')
def nosotros():
    # Obtener los datos del jefe y subjefe desde la base de datos
    jefe = collection_usuarios.find_one({"jefe": True}, {"nombres": 1, "apellidos": 1, "foto": 1, "cargo": 1})
    subjefe = collection_usuarios.find_one({"subjefe": True}, {"nombres": 1, "apellidos": 1, "foto": 1, "cargo": 1})

    denadoi_users = list(collection_usuarios.find(
        {"rol": "denadoi", "jefe": {"$ne": True}, "subjefe": {"$ne": True}},
        {"nombres": 1, "apellidos": 1, "foto": 1, "cargo": 1}
    ))

    # Construir las URLs de las fotos o usar una imagen predeterminada
    jefe_foto_url = f"/static/usuarios/{jefe['foto']}" if jefe and jefe.get('foto') else "/static/assets/user-avatar.png"
    subjefe_foto_url = f"/static/usuarios/{subjefe['foto']}" if subjefe and subjefe.get('foto') else "/static/assets/user-avatar.png"

    # Generar URLs de fotos para los usuarios "denadoi"
    for usuario in denadoi_users:
        usuario["foto_url"] = f"/static/usuarios/{usuario['foto']}" if usuario.get("foto") else "/static/assets/user-avatar.png"

    return render_template('nosotros.html',
        jefe=jefe,
        subjefe=subjefe,
        jefe_foto_url=jefe_foto_url,
        subjefe_foto_url=subjefe_foto_url,
        denadoi_users=denadoi_users,
    )

###
### Coordinadores
###
@app.route('/coordinadores-docentes')
def docentes_redirect():
    # URL antigua: redirige a la nueva bajo /nosotros para no romper enlaces compartidos.
    return redirect(url_for('docentes'), code=301)


@app.route('/nosotros/coordinadores-docentes')
def docentes():
    # Obtener coordinadores con los roles específicos
    coordinadores_roles = ['coordinador-regional', 'subdirector-docencia', 'coordinador-local']
    
    coordinadores = list(collection_usuarios.find(
        {
            "rol": {"$in": coordinadores_roles},
            "activo": True
        },
        {
            "nombres": 1, 
            "apellidos": 1, 
            "foto": 1, 
            "unidad_ejecutora": 1,
            "rol": 1
        }
    ))
    
    # Obtener todas las unidades para hacer el mapeo de ordenamiento
    unidades_dict = {}
    unidades = list(collection_unidades.find({}, {"nombre": 1, "nivel_asistencial": 1, "nivel_complejidad": 1, "tipo": 1}))
    for unidad in unidades:
        unidades_dict[unidad['nombre']] = {
            'nivel_asistencial': unidad.get('nivel_asistencial', 0),
            'nivel_complejidad': unidad.get('nivel_complejidad', 0),
            'tipo': unidad.get('tipo', '')
        }
    
    # Agregar datos de ordenamiento y foto URL a cada coordinador
    for coordinador in coordinadores:
        # Generar URL de foto o usar imagen predeterminada
        coordinador["foto_url"] = f"/static/usuarios/{coordinador['foto']}" if coordinador.get("foto") else "/static/assets/user-avatar.png"
        
        # Agregar nombre legible del rol
        rol_legible = {
            'coordinador-departamental': 'Coordinador de Docencia de Servicio',
            'coordinador-local': 'Coordinador Local de Docencia e Investigación',
            'coordinador-regional': 'Coordinador Regional de Docencia e Investigación',
            'coordinador-nacional': 'Coordinador Nacional de Docencia',
            'subdirector-docencia': 'Subdirector de Docencia e Investigación',
            'coordinador-administrativo': 'Coordinador de Docencia de Unidad Administrativa',
            'denadoi': 'DENADOI',
            'simulacion': 'Centro de Simulación Avanzada'
        }.get(coordinador.get('rol', ''), coordinador.get('rol', 'Rol no especificado'))
        
        coordinador['rol_legible'] = rol_legible
        
        # Agregar datos de la unidad para ordenamiento
        unidad_nombre = coordinador.get('unidad_ejecutora', '')
        if unidad_nombre in unidades_dict:
            coordinador['nivel_asistencial'] = unidades_dict[unidad_nombre]['nivel_asistencial']
            coordinador['nivel_complejidad'] = unidades_dict[unidad_nombre]['nivel_complejidad']
            coordinador['tipo_unidad'] = unidades_dict[unidad_nombre]['tipo']
        else:
            coordinador['nivel_asistencial'] = 0
            coordinador['nivel_complejidad'] = 0
            coordinador['tipo_unidad'] = ''
    
    # Función auxiliar para manejar el ordenamiento de complejidad
    def get_complejidad_sort_key(complejidad):
        """Convierte nivel_complejidad a un valor numérico para ordenamiento descendente"""
        if complejidad == 'NA':
            return -1  # NA va al final
        try:
            return int(complejidad)
        except (ValueError, TypeError):
            return 0
    
    # Ordenar coordinadores como las unidades: por nivel, complejidad y nombre de unidad
    coordinadores.sort(key=lambda x: (
        -x.get('nivel_asistencial', 0),                    # Nivel descendente (5,4,3,2,1)
        -get_complejidad_sort_key(x.get('nivel_complejidad', 0)),  # Complejidad descendente (9,8,7...1, NA)
        x.get('unidad_ejecutora', '')                      # Nombre de unidad alfabético
    ))
    
    # Separar regionales del resto para mostrarlos en su propia grilla;
    # cada lista conserva el ordenamiento de arriba. Los coordinadores
    # regionales administrativos no forman parte del directorio docente.
    coordinadores_regionales = [c for c in coordinadores if c.get('rol') == 'coordinador-regional']
    coordinadores_resto = [c for c in coordinadores if c.get('rol') != 'coordinador-regional']

    return render_template('coordinadores.html', coordinadores=coordinadores,
                           coordinadores_regionales=coordinadores_regionales,
                           coordinadores_resto=coordinadores_resto)

###
### LMS
###
def zfill_filter(value, width=2):
    return str(value).zfill(width)
app.jinja_env.filters['zfill'] = zfill_filter

###
### Repositorio de archivos de evento
###
from werkzeug.utils import secure_filename
import os

import os
import uuid
from flask import request, render_template, redirect, url_for, abort, flash
from werkzeug.utils import secure_filename

### Routes moved to /app/events/ module

@app.route('/eliminar_archivo/<codigo_evento>/<nombre>', methods=['POST'])
@login_required  # Asegura que solo usuarios autenticados puedan eliminar archivos
def eliminar_archivo(codigo_evento, nombre):
    # Verificar que el archivo exista en la base de datos
    archivo = collection_repositorio.find_one({
        'codigo_evento': codigo_evento,
        'nombre': nombre
    })
    
    if not archivo:
        flash('El archivo no existe.', 'danger')
        return redirect(url_for('subir_archivo_evento', codigo_evento=codigo_evento))
    
    # Verificar que el archivo exista en el sistema de archivos
    carpeta_evento = os.path.join(app.config['UPLOAD_FOLDER'], codigo_evento)
    ruta_archivo = os.path.join(carpeta_evento, nombre)
    
    try:
        # Eliminar el archivo del sistema de archivos si existe
        if os.path.isfile(ruta_archivo):
            os.remove(ruta_archivo)
        
        # Eliminar el registro de la base de datos
        collection_repositorio.delete_one({
            'codigo_evento': codigo_evento,
            'nombre': nombre
        })
        
        flash('Archivo eliminado correctamente.', 'success')
    except Exception as e:
        flash(f'Error al eliminar el archivo: {str(e)}', 'danger')
    
    return redirect(url_for('subir_archivo_evento', codigo_evento=codigo_evento))

import hashlib
import time
from flask import send_from_directory, abort, request
def generar_firma(codigo_evento, nombre, expires):
    datos = f"{codigo_evento}:{nombre}:{expires}:{app.config['SECRET_KEY']}"
    return hashlib.sha256(datos.encode()).hexdigest()

@app.route('/descargar_archivo/<codigo_evento>/<nombre>')
def descargar_archivo(codigo_evento, nombre):
    expires = request.args.get('expires')
    signature = request.args.get('signature')

    if not all([expires, signature]):
        abort(403)

    if int(expires) < int(time.time()):
        abort(403)

    firma_esperada = generar_firma(codigo_evento, nombre, expires)
    if signature != firma_esperada:
        abort(403)

    carpeta_evento = os.path.join(app.config['UPLOAD_FOLDER'], codigo_evento)
    ruta_archivo = os.path.join(carpeta_evento, nombre)

    if not os.path.isfile(ruta_archivo):
        abort(404)

    archivo_db = collection_repositorio.find_one({
        'codigo_evento': codigo_evento,
        'nombre': nombre
    })
    
    nombre_descarga = archivo_db.get('nombre_descarga', nombre) if archivo_db else nombre

    return send_from_directory(
        carpeta_evento,
        nombre,
        as_attachment=True,
        download_name=nombre_descarga
    )

def generar_url_descarga(codigo_evento, nombre, tiempo_expiracion_minutos=5):
    expires = int(time.time()) + tiempo_expiracion_minutos * 60
    signature = generar_firma(codigo_evento, nombre, str(expires))

    return url_for('descargar_archivo', codigo_evento=codigo_evento, nombre=nombre, expires=expires, signature=signature, _external=True)

from app.helpers import allowed_file

@app.route('/repositorio/<codigo_evento>/subir', methods=['GET', 'POST'])
@login_required
def subir_archivo_evento(codigo_evento):
    evento = collection_eventos.find_one({'codigo': codigo_evento})
    if not evento:
        abort(404)

    if request.method == 'POST':
        if 'archivo' not in request.files:
            flash('No se seleccionó ningún archivo.', 'error')
            return redirect(url_for('subir_archivo_evento', codigo_evento=codigo_evento))

        file = request.files['archivo']
        if file.filename == '':
            flash('No se seleccionó ningún archivo.', 'error')
            return redirect(url_for('subir_archivo_evento', codigo_evento=codigo_evento))

        if not allowed_file(file.filename):
            flash('Tipo de archivo no permitido.', 'error')
            return redirect(url_for('subir_archivo_evento', codigo_evento=codigo_evento))

        titulo = request.form.get('titulo', '').strip()
        autor = request.form.get('autor', '').strip()

        if not titulo:
            flash('El título es obligatorio.', 'error')
            return redirect(url_for('subir_archivo_evento', codigo_evento=codigo_evento))

        original_filename = secure_filename(file.filename)
        name, ext = os.path.splitext(original_filename)
        count = collection_repositorio.count_documents({'codigo_evento': codigo_evento})
        orden = count + 1
        filename = f"{codigo_evento}-{orden:02d}{ext}"

        carpeta_evento = os.path.join(app.config['UPLOAD_FOLDER'], codigo_evento)
        os.makedirs(carpeta_evento, exist_ok=True)
        file.save(os.path.join(carpeta_evento, filename))

        collection_repositorio.insert_one({
            'codigo_evento': codigo_evento,
            'nombre': filename,
            'nombre_descarga': filename,
            'titulo': titulo,
            'autor': autor,
            'orden': orden
        })

        log_event(f"Usuario [{current_user.email}] subió el archivo {filename} al repositorio del evento {codigo_evento}.")
        flash('Archivo subido exitosamente.', 'success')
        return redirect(url_for('subir_archivo_evento', codigo_evento=codigo_evento))

    archivos = list(collection_repositorio.find({'codigo_evento': codigo_evento}).sort('orden', 1))

    return render_template('subir_archivo.html',
                          evento=evento,
                          archivos=archivos,
                          generar_url_descarga=generar_url_descarga)

###
### Repositorio
###
from app.auth import token_required
@app.route('/repositorio/<codigo_evento>', methods=['GET'])
@token_required
def repositorio(codigo_evento):
    # Verificamos que exista el evento con ese código
    evento = collection_eventos.find_one({'codigo': codigo_evento})
    if not evento:
        abort(404)
    
    # Obtener los archivos del evento ordenados
    archivos = list(collection_repositorio.find({'codigo_evento': codigo_evento}).sort('orden', 1))
    
    # Generar URLs de descarga para cada archivo
    for archivo in archivos:
        archivo['url_descarga'] = generar_url_descarga(
            codigo_evento, 
            archivo['nombre']
        )
    
    return render_template('repositorio.html', 
                          evento=evento,
                          archivos=archivos,
                          generar_url_descarga=generar_url_descarga)

###
### Encuesta de satisfacción
###
@app.route('/encuesta/<codigo_evento>', methods=['GET', 'POST'])
def encuesta_satisfaccion(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)

    # Verificar qué instrumento de encuesta usar (puede estar en 'instrumento' o 'instrumento_encuesta')
    instrumento = evento.get('instrumento', evento.get('instrumento_encuesta', 'legacy'))

    if instrumento == 'encuesta_v2':
        return encuesta_satisfaccion_v2(codigo_evento)
    else:
        return encuesta_satisfaccion_v1(codigo_evento)

###
###
### Encuesta de satisfacción (evento solamente 2026)
###
def encuesta_satisfaccion_v2(codigo_evento):
    from app.verifica_encuesta import is_participant_registered, has_completed_survey_v2, record_survey_completion
    
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)

    # Determinar si el certificado está habilitado por tiempo (fecha de finalización).
    # Los eventos de "registro abierto" no se bloquean por tiempo.
    fecha_fin_evento = parse_event_date(evento.get('fecha_fin', None))
    certificado_habilitado = evento.get('registro_abierto', False) or (fecha_fin_evento is not None and datetime.now() >= fecha_fin_evento)

    # Get cedula from query parameter
    cedula = request.args.get('cedula', '').strip()
    from_examen = request.args.get('from_examen')

    # If no cedula provided, show form to enter it
    if not cedula:
        if request.method == 'POST':
            cedula = request.form.get('cedula_input', '').strip()
            if cedula:
                return redirect(url_for('encuesta_satisfaccion', codigo_evento=codigo_evento) + f'?cedula={cedula}')
        return render_template('encuesta.html', evento=evento, cedula_required=True)
    
    # Validate cedula is registered for event
    if not is_participant_registered(cedula, codigo_evento):
        return render_template('encuesta.html', evento=evento, unregistered=True, cedula=cedula)
    
    # Check if survey already completed
    if has_completed_survey_v2(cedula, codigo_evento):
        # Get participant nanoid for certificate download
        participante = collection_participantes.find_one({"cedula": cedula, "codigo_evento": codigo_evento})
        nanoid = participante.get('nanoid') if participante else None
        return render_template('encuesta.html', evento=evento, already_completed=True, cedula=cedula, nanoid=nanoid, certificado_habilitado=certificado_habilitado, from_examen=from_examen)

    if request.method == 'POST':
        # Get cedula from form (hidden field)
        cedula_form = request.form.get('cedula', '').strip()
        
        # Verify cedula matches
        if cedula_form != cedula:
            return redirect(url_for('encuesta_satisfaccion', codigo_evento=codigo_evento) + f'?cedula={cedula}')
        
        # Verificar si es spam
        if request.form.get('email'):
            return redirect(url_for('encuesta_satisfaccion', codigo_evento=codigo_evento) + f'?cedula={cedula}')

        # Verificar tiempo de llenado
        timestamp_inicio = request.form.get('timestamp_inicio')
        if timestamp_inicio:
            tiempo_transcurrido = (datetime.now().timestamp() * 1000 - float(timestamp_inicio)) / 1000
            if tiempo_transcurrido < 10:
                return redirect(url_for('encuesta_satisfaccion', codigo_evento=codigo_evento) + f'?cedula={cedula}')

        campos_requeridos = {
            'D1': ['Masculino', 'Femenino'],
            'D2': ['20–30', '31–40', '41–50', '51–60', '61+'],
            'D3': [
                'medico_general',
                'medico_urgencias',
                'medico_administrativo',
                'medico_especialista',
                'medico_investigador',
                'medico_residente',
                'medico_interno',
                'odontologo',
                'odontologo_especialista',
                'odontologo_interno',
                'tao',
                'enfermera_especialista',
                'enfermero',
                'tecnico_enfermeria',
                'laboratorista',
                'tecnico_laboratorio',
                'citologo',
                'histotecnologo',
                'farmaceutico',
                'lic_um',
                'tum',
                'lic_rx',
                'tec_rx',
                'fisioterapeuta',
                'terapia_respiratoria',
                'fonoaudiologo',
                'psicologo',
                'nutricionista',
                'trabajador_social',
                'reges',
                'estudiante_salud',
                'administrativo',
                'otro'
            ],
            'D4': ['0', '1', '2', '3', '4'],
            'D5': ['<5', '5–10', '11–20', '21–30', '31–40', '+40'],
            'E1': ['1', '2', '3', '4', '5'],  # pertinencia
            'E2': ['1', '2', '3', '4', '5'],  # claridad
            'E3': ['1', '2', '3', '4', '5'],  # actualización científica
            'E4': ['1', '2', '3', '4', '5'],  # dominio del tema
            'E5': ['1', '2', '3', '4', '5']   # organización
        }

        respuestas = {}
        errores = []

        for codigo, valores in campos_requeridos.items():
            valor = request.form.get(codigo)
            if not valor:
                errores.append(f'Falta la respuesta para {codigo}')
            elif valor not in valores:
                errores.append(f'Respuesta inválida para {codigo}')
            else:
                respuestas[codigo] = valor

        # Comentario opcional
        respuestas['C1'] = request.form.get('C1', '')

        if errores:
            return redirect(url_for('encuesta_satisfaccion', codigo_evento=codigo_evento) + f'?cedula={cedula}')

        # Record survey completion with cedula
        success = record_survey_completion(cedula, codigo_evento, respuestas)
        
        if success:
            # Get participant nanoid for certificate download
            participante = collection_participantes.find_one({"cedula": cedula, "codigo_evento": codigo_evento})
            nanoid = participante.get('nanoid') if participante else None
            return render_template('encuesta.html', evento=evento, already_completed=True, cedula=cedula, nanoid=nanoid, certificado_habilitado=certificado_habilitado, just_completed=True, from_examen=from_examen)
        
        return redirect(url_for('encuesta_satisfaccion', codigo_evento=codigo_evento) + f'?cedula={cedula}')

    return render_template('encuesta.html', evento=evento, cedula=cedula, from_examen=from_examen)

###
### Encuesta de satisfacción (CertiCSS + Evento 2025)
###
def encuesta_satisfaccion_v1(codigo_evento):
    # Verificar si el evento existe
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)

    # Verificar si la encuesta está disponible
    ahora = datetime.now()
    fecha_inicio = evento.get('fecha_inicio')
    fecha_fin = evento.get('fecha_fin')
    
    if fecha_fin:
        fecha_fin = fecha_fin + timedelta(days=2)  # Añadir 2 días a la fecha de fin

    # Convertir fechas a datetime si son strings
    if isinstance(fecha_inicio, str):
        fecha_inicio = datetime.strptime(fecha_inicio, '%Y-%m-%d %H:%M:%S')
    if isinstance(fecha_fin, str):
        fecha_fin = datetime.strptime(fecha_fin, '%Y-%m-%d %H:%M:%S')

    # Verificar si estamos dentro del período permitido
    encuesta_disponible = fecha_inicio <= ahora <= fecha_fin if fecha_inicio and fecha_fin else True

    if request.method == 'POST' and not encuesta_disponible:
        flash('La encuesta no está disponible en este momento.', 'error')
        return redirect(url_for('resumen_evento', codigo_evento=codigo_evento))

    if request.method == 'POST':
        # Verificar si es spam
        if request.form.get('email'):  # Si el campo oculto de email está lleno, es spam
            flash('¡Gracias por completar la encuesta!', 'success')
            return redirect(url_for('encuesta_satisfaccion', codigo_evento=codigo_evento))

        # Verificar tiempo de llenado
        timestamp_inicio = request.form.get('timestamp_inicio')
        if timestamp_inicio:
            tiempo_transcurrido = (datetime.now().timestamp() * 1000 - float(timestamp_inicio)) / 1000
            if tiempo_transcurrido < 10:  # Menos de 10 segundos
                flash('¡Gracias por completar la encuesta!', 'success')
                return redirect(url_for('encuesta_satisfaccion', codigo_evento=codigo_evento))

        # Validación para encuesta v1 (original completa)
        campos_requeridos = {
            'D1': ['Masculino', 'Femenino'],
            'D2': ['20–30', '31–40', '41–50', '51–60', '61+'],
            'D3': [
                'medico_general',
                'medico_urgencias',
                'medico_administrativo',
                'medico_especialista',
                'medico_investigador',
                'medico_residente',
                'medico_interno',
                'odontologo',
                'odontologo_especialista',
                'odontologo_interno',
                'tao',
                'enfermera_especialista',
                'enfermero',
                'tecnico_enfermeria',
                'laboratorista',
                'tecnico_laboratorio',
                'citologo',
                'histotecnologo',
                'farmaceutico',
                'lic_um',
                'tum',
                'lic_rx',
                'tec_rx',
                'fisioterapeuta',
                'terapia_respiratoria',
                'fonoaudiologo',
                'psicologo',
                'nutricionista',
                'trabajador_social',
                'reges',
                'estudiante_salud',
                'administrativo',
                'otro'
            ],
            'D4': ['1', '2', '3', '4'],
            'D5': ['<5', '5–10', '11–20', '21–30', '31–40', '+40'],
            'A1': ['1', '2', '3', '4', '5'],
            'A2': ['1', '2', '3', '4', '5'],
            'A3': ['1', '2', '3', '4', '5'],
            'A4': ['1', '2', '3', '4', '5'],
            'A5': ['1', '2', '3', '4', '5'],
            'A6': ['1', '2', '3', '4', '5'],
            'A7': ['1', '2', '3', '4', '5'],
            'B1': ['1', '2', '3', '4', '5'],
            'B2': ['1', '2', '3', '4', '5'],
            'B3': ['1', '2', '3', '4', '5'],
            'B4': ['1', '2', '3', '4', '5'],
            'B5': ['1', '2', '3', '4', '5'],
            'B6': ['1', '2', '3', '4', '5'],
            'B7': ['1', '2', '3', '4', '5'],
            'N1': ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10'],
            'N2': ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10']
        }

        respuestas = {}
        errores = []

        # Validar respuestas
        for codigo, valores_permitidos in campos_requeridos.items():
            valor = request.form.get(codigo)
            if not valor:
                errores.append(f'Falta la respuesta para {codigo}')
            elif valor not in valores_permitidos:
                errores.append(f'Respuesta inválida para {codigo}')
            else:
                respuestas[codigo] = valor

        # Validar comentarios (opcionales)
        respuestas['C1'] = request.form.get('C1', '')
        respuestas['C2'] = request.form.get('C2', '')
        respuestas['C3'] = request.form.get('C3', '')

        if errores:
            for error in errores:
                flash(error, 'error')
            return redirect(url_for('encuesta_satisfaccion', codigo_evento=codigo_evento))

        # Guardar en collection_encuestas (v1)
        collection_encuestas.insert_one({
            'codigo_evento': codigo_evento,
            'respuestas': respuestas,
            'fecha': datetime.now()
        })

        flash('¡Gracias por completar la encuesta!', 'success')
        return redirect(url_for('encuesta_satisfaccion', codigo_evento=codigo_evento))

    return render_template('encuesta_legacy.html', evento=evento, encuesta_disponible=encuesta_disponible)

###
### Cierre de evento
###
@app.route('/cierre/<codigo_evento>', methods=['GET'])
def cierre_evento(codigo_evento):
    # Buscar el evento en la base de datos
    evento = collection_eventos.find_one({'codigo': codigo_evento})
    
    if not evento:
        flash('Evento no encontrado', 'error')
        return redirect(url_for('home'))
    
    # Generar el código QR para la encuesta
    url_encuesta = url_for('encuesta_satisfaccion', codigo_evento=codigo_evento, _external=True)
    qr = qrcode.QRCode(version=1, box_size=10, border=5)
    qr.add_data(url_encuesta)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    
    # Guardar el QR en un buffer
    buffer = BytesIO()
    img.save(buffer, format='PNG')
    buffer.seek(0)
    qr_base64 = base64.b64encode(buffer.getvalue()).decode()
    
    # Obtener el afiche del evento
    afiche_filename = evento.get('afiche')
    if afiche_filename and afiche_filename != 'None':
        afiche_path = os.path.join(app.config['UPLOAD_FOLDER'], afiche_filename)
        if not os.path.exists(afiche_path):
            afiche_path = os.path.join(app.config['UPLOAD_FOLDER'], 'default.png')
    else:
        afiche_path = os.path.join(app.config['UPLOAD_FOLDER'], 'default.png')
    
    # Obtener el estado del evento
    estado = calcular_estado(evento['fecha_inicio'])
    
    return render_template('cierre.html', 
                         evento=evento,
                         qr_base64=qr_base64,
                         url_encuesta=url_encuesta,
                         afiche_path=afiche_path,
                         estado=estado)

@app.route('/tablero/metricas/<codigo_evento>/exportar_csv')
@login_required
def exportar_encuesta_csv(codigo_evento):
    # Obtener las respuestas de la encuesta para el evento
    respuestas = list(collection_encuestas.find({'codigo_evento': codigo_evento}))
    
    # Filtrar solo respuestas válidas (que tengan el campo 'respuestas' y no esté vacío)
    respuestas_validas = []
    for respuesta in respuestas:
        if respuesta.get('respuestas') and isinstance(respuesta['respuestas'], dict) and len(respuesta['respuestas']) > 0:
            respuestas_validas.append(respuesta)
    
    # Log para diagnóstico (puede ser removido en producción)
    print(f"Exportar CSV - Evento {codigo_evento}: Total documentos encontrados: {len(respuestas)}, Respuestas válidas: {len(respuestas_validas)}")
    
    if not respuestas_validas:
        flash('No hay respuestas de encuesta válidas disponibles para este evento.', 'error')
        return redirect(url_for('resumen_evento', codigo_evento=codigo_evento))
    
    # Crear el archivo CSV en memoria
    output = StringIO()
    writer = csv.writer(output)
    
    # Escribir encabezados
    headers = [
        'Fecha', 'Hora', 'D1', 'D2', 'D3', 'D4', 'D5',
        'A1', 'A2', 'A3', 'A4', 'A5', 'A6', 'A7',
        'B1', 'B2', 'B3', 'B4', 'B5', 'B6', 'B7',
        'N1', 'N2',
        'C1', 'C2', 'C3'
    ]
    writer.writerow(headers)
    
    # Escribir datos
    for respuesta in respuestas_validas:
        # Obtener fecha y hora por separado
        fecha_hora = respuesta.get('fecha', datetime.now())
        if isinstance(fecha_hora, str):
            fecha_hora = datetime.strptime(fecha_hora, '%Y-%m-%d %H:%M:%S')
        fecha = fecha_hora.strftime('%Y-%m-%d')
        hora = fecha_hora.strftime('%H:%M:%S')
        
        # Obtener los datos de las respuestas
        respuestas_data = respuesta.get('respuestas', {})
        
        row = [
            fecha,
            hora,
            respuestas_data.get('D1', ''),
            respuestas_data.get('D2', ''),
            respuestas_data.get('D3', ''),
            respuestas_data.get('D4', ''),
            respuestas_data.get('D5', ''),
            respuestas_data.get('A1', ''),
            respuestas_data.get('A2', ''),
            respuestas_data.get('A3', ''),
            respuestas_data.get('A4', ''),
            respuestas_data.get('A5', ''),
            respuestas_data.get('A6', ''),
            respuestas_data.get('A7', ''),
            respuestas_data.get('B1', ''),
            respuestas_data.get('B2', ''),
            respuestas_data.get('B3', ''),
            respuestas_data.get('B4', ''),
            respuestas_data.get('B5', ''),
            respuestas_data.get('B6', ''),
            respuestas_data.get('B7', ''),
            respuestas_data.get('N1', ''),
            respuestas_data.get('N2', ''),
            respuestas_data.get('C1', ''),
            respuestas_data.get('C2', ''),
            respuestas_data.get('C3', '')
        ]
        writer.writerow(row)
    
    # Preparar la respuesta
    output.seek(0)
    return Response(
        output.getvalue().encode('utf-8'),
        mimetype="text/csv",
        headers={
            "Content-Disposition": f"attachment;filename=encuesta_{codigo_evento}.csv",
            "Content-Type": "text/csv; charset=utf-8"
        }
    )

@app.route('/tablero/metricas/<codigo_evento>/exportar_encuesta_v2_csv')
@login_required
def exportar_encuesta_v2_csv(codigo_evento):
    respuestas = list(collection_encuestas_v2.find({'codigo_evento': codigo_evento}))

    respuestas_validas = []
    for respuesta in respuestas:
        if respuesta.get('respuestas') and isinstance(respuesta['respuestas'], dict) and len(respuesta['respuestas']) > 0:
            respuestas_validas.append(respuesta)

    print(f"Exportar V2 CSV - Evento {codigo_evento}: Total: {len(respuestas)}, Validas: {len(respuestas_validas)}")

    if not respuestas_validas:
        flash('No hay respuestas de encuesta v2 válidas disponibles para este evento.', 'error')
        return redirect(url_for('resumen_evento', codigo_evento=codigo_evento))

    output = StringIO()
    writer = csv.writer(output)

    headers = [
        'Fecha', 'Hora', 'D1', 'D2', 'D3', 'D4', 'D5',
        'E1', 'E2', 'E3', 'E4', 'E5', 'C1'
    ]
    writer.writerow(headers)

    for respuesta in respuestas_validas:
        fecha_hora = respuesta.get('fecha', datetime.now())
        if isinstance(fecha_hora, str):
            fecha_hora = datetime.strptime(fecha_hora, '%Y-%m-%d %H:%M:%S')
        fecha = fecha_hora.strftime('%Y-%m-%d')
        hora = fecha_hora.strftime('%H:%M:%S')
        respuestas_data = respuesta.get('respuestas', {})

        row = [
            fecha,
            hora,
            respuestas_data.get('D1', ''),
            respuestas_data.get('D2', ''),
            respuestas_data.get('D3', ''),
            respuestas_data.get('D4', ''),
            respuestas_data.get('D5', ''),
            respuestas_data.get('E1', ''),
            respuestas_data.get('E2', ''),
            respuestas_data.get('E3', ''),
            respuestas_data.get('E4', ''),
            respuestas_data.get('E5', ''),
            respuestas_data.get('C1', '')
        ]
        writer.writerow(row)

    output.seek(0)
    return Response(
        output.getvalue().encode('utf-8'),
        mimetype="text/csv",
        headers={
            "Content-Disposition": f"attachment;filename=encuesta_v2_{codigo_evento}.csv",
            "Content-Type": "text/csv; charset=utf-8"
        }
    )

@app.route('/tablero/metricas/<codigo_evento>/informe')
@login_required
def informe_avanzado(codigo_evento):
    # Obtener el evento
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        flash('Evento no encontrado', 'error')
        return redirect(url_for('home'))

    # Obtener el total de unique participantes
    total_participantes = len(collection_participantes.distinct(
        "cedula",
        {"codigo_evento": codigo_evento, "rol": "participante"}
    ))

    # Obtener unique participantes por cedula para gráfica
    participantes_cedulas = collection_participantes.distinct(
        "cedula",
        {"codigo_evento": codigo_evento, "rol": "participante"}
    )
    
    participantes = []
    for cedula in participantes_cedulas:
        participante = collection_participantes.find_one({
            "codigo_evento": codigo_evento,
            "cedula": cedula,
            "rol": "participante"
        })
        if participante:
            participantes.append(participante)

    # Generar gráfica de perfil profesional
    grafica_perfil = generar_grafica_perfil(participantes, evento.get('nombre', 'Evento'))
    
    # Generar gráfica de regiones
    grafica_region = generar_grafica_region(participantes, evento.get('nombre', 'Evento'))

    # Obtener las respuestas de la encuesta
    respuestas = list(collection_encuestas.find({'codigo_evento': codigo_evento}))
    
    # Filtrar solo respuestas válidas (que tengan el campo 'respuestas' y no esté vacío)
    respuestas_validas = []
    for respuesta in respuestas:
        if respuesta.get('respuestas') and isinstance(respuesta['respuestas'], dict) and len(respuesta['respuestas']) > 0:
            respuestas_validas.append(respuesta)
    
    # Log para diagnóstico (puede ser removido en producción)
    print(f"Evento {codigo_evento}: Total documentos encontrados: {len(respuestas)}, Respuestas válidas: {len(respuestas_validas)}")
    
    # Procesar los datos para las métricas
    total_respuestas = len(respuestas_validas)
    
    # Calcular promedios por sección
    promedios = {
        'A': {'total': 0, 'count': 0},  # Plataforma CertiCSS
        'B': {'total': 0, 'count': 0},  # Evento Académico
        'N': {'total': 0, 'count': 0}   # Satisfacción global
    }

    # Contadores para datos demográficos
    demograficos = {
        'D1': {'Masculino': 0, 'Femenino': 0},
        'D2': {'20–30': 0, '31–40': 0, '41–50': 0, '51–60': 0, '61+': 0},
        'D3': {},  # Perfiles profesionales
        'D4': {'1': 0, '2': 0, '3': 0, '4': 0},
        'D5': {'<5': 0, '5–10': 0, '11–20': 0, '21–30': 0, '31–40': 0, '+40': 0}
    }

    # Procesar cada respuesta solo si existen
    if respuestas_validas:
        for respuesta in respuestas_validas:
            respuestas_data = respuesta.get('respuestas', {})
            
            # Calcular promedios de secciones A, B y N
            for seccion in ['A', 'B']:
                for i in range(1, 8):  # A1-A7 y B1-B7
                    key = f'{seccion}{i}'
                    if key in respuestas_data:
                        valor = int(respuestas_data[key])
                        promedios[seccion]['total'] += valor
                        promedios[seccion]['count'] += 1

            # Calcular promedio de sección N
            for i in range(1, 3):  # N1 y N2
                key = f'N{i}'
                if key in respuestas_data:
                    valor = int(respuestas_data[key])
                    promedios['N']['total'] += valor
                    promedios['N']['count'] += 1

            # Contar datos demográficos
            for key in demograficos:
                if key in respuestas_data:
                    valor = respuestas_data[key]
                    if key == 'D3':  # Perfiles profesionales
                        demograficos[key][valor] = demograficos[key].get(valor, 0) + 1
                    else:
                        demograficos[key][valor] = demograficos[key].get(valor, 0) + 1

    # Calcular promedios finales
    metricas = {
        'total_respuestas': total_respuestas,
        'total_participantes': total_participantes,
        'promedio_plataforma': round(promedios['A']['total'] / promedios['A']['count'], 2) if promedios['A']['count'] > 0 else 0,
        'promedio_evento': round(promedios['B']['total'] / promedios['B']['count'], 2) if promedios['B']['count'] > 0 else 0,
        'promedio_satisfaccion': round(promedios['N']['total'] / promedios['N']['count'], 2) if promedios['N']['count'] > 0 else 0,
        'demograficos': demograficos
    }

    # Generar gráfica de araña
    grafica_spider = generar_grafica_spider(respuestas_validas, evento.get('nombre', 'Evento'))

    # Generar gráficas demográficas específicas
    grafica_demografia_sexo = generar_grafica_demografia_sexo(metricas['demograficos']['D1'], evento.get('nombre', 'Evento'))
    grafica_demografia_grupoetario = generar_grafica_demografia_grupoetario(metricas['demograficos']['D2'], evento.get('nombre', 'Evento'))

    # Calcular Alfa de Cronbach
    alfa_cronbach = calcular_alfa_cronbach(respuestas_validas)

    # Calcular Net Promoter Score (NPS)
    nps = calcular_nps(respuestas_validas)

    # Calcular Net Promoter Score (NPS) CertiCSS
    nps_certicss = calcular_nps_certicss()

    puede_editar, _ = puede_editar_analisis(evento)

    return render_template('metrica_avanzada.html', 
        evento=evento,
        metricas=metricas,
        grafica_perfil=grafica_perfil,
        grafica_region=grafica_region,
        grafica_spider=grafica_spider,
        grafica_demografia_sexo=grafica_demografia_sexo,
        grafica_demografia_grupoetario=grafica_demografia_grupoetario,
        alfa_cronbach=alfa_cronbach,
        nps=nps,
        nps_certicss=nps_certicss,
        puede_editar_analisis=puede_editar)

@app.route('/tablero/metricas/<codigo_evento>/informe_v2')
@login_required
def informe_avanzado_v2(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        flash('Evento no encontrado', 'error')
        return redirect(url_for('home'))

    instrumento = evento.get('instrumento', evento.get('instrumento_encuesta', 'legacy'))
    if instrumento != 'encuesta_v2':
        return redirect(url_for('informe_avanzado', codigo_evento=codigo_evento))

    total_participantes = len(collection_participantes.distinct(
        "cedula",
        {"codigo_evento": codigo_evento, "rol": "participante"}
    ))

    # Obtener unique participantes por cedula para gráficas
    participantes_cedulas = collection_participantes.distinct(
        "cedula",
        {"codigo_evento": codigo_evento, "rol": "participante"}
    )
    
    participantes = []
    for cedula in participantes_cedulas:
        participante = collection_participantes.find_one({
            "codigo_evento": codigo_evento,
            "cedula": cedula,
            "rol": "participante"
        })
        if participante:
            participantes.append(participante)

    grafica_perfil = generar_grafica_perfil(participantes, evento.get('nombre', 'Evento'))
    grafica_region = generar_grafica_region(participantes, evento.get('nombre', 'Evento'))
    grafica_unidades = generar_grafica_unidades(participantes, evento.get('nombre', 'Evento'))

    respuestas = list(collection_encuestas_v2.find({'codigo_evento': codigo_evento}))

    respuestas_validas = []
    for respuesta in respuestas:
        if respuesta.get('respuestas') and isinstance(respuesta['respuestas'], dict) and len(respuesta['respuestas']) > 0:
            respuestas_validas.append(respuesta)

    print(f"Evento {codigo_evento}: Total docs: {len(respuestas)}, Respuestas válidas: {len(respuestas_validas)}")

    total_respuestas = len(respuestas_validas)

    promedios_e = {'total': 0, 'count': 0}
    for i in range(1, 6):
        for respuesta in respuestas_validas:
            respuestas_data = respuesta.get('respuestas', {})
            key = f'E{i}'
            if key in respuestas_data:
                try:
                    promedios_e['total'] += int(respuestas_data[key])
                    promedios_e['count'] += 1
                except (ValueError, TypeError):
                    pass

    demograficos = {
        'D1': {'Masculino': 0, 'Femenino': 0},
        'D2': {'20–30': 0, '31–40': 0, '41–50': 0, '51–60': 0, '61+': 0},
        'D3': {},
        'D4': {'0': 0, '1': 0, '2': 0, '3': 0, '4': 0},
        'D5': {'<5': 0, '5–10': 0, '11–20': 0, '21–30': 0, '31–40': 0, '+40': 0}
    }

    for respuesta in respuestas_validas:
        respuestas_data = respuesta.get('respuestas', {})
        for key in demograficos:
            if key in respuestas_data:
                valor = respuestas_data[key]
                if key == 'D3':
                    demograficos[key][valor] = demograficos[key].get(valor, 0) + 1
                else:
                    demograficos[key][valor] = demograficos[key].get(valor, 0) + 1

    metricas = {
        'total_respuestas': total_respuestas,
        'total_participantes': total_participantes,
        'promedio_evento': round(promedios_e['total'] / promedios_e['count'], 2) if promedios_e['count'] > 0 else 0,
        'demograficos': demograficos,
        'respuestas_validas': respuestas_validas
    }

    grafica_spider = generar_grafica_spider_v2(respuestas_validas, evento.get('nombre', 'Evento'))
    grafica_demografia_sexo = generar_grafica_demografia_sexo(metricas['demograficos']['D1'], evento.get('nombre', 'Evento'))
    grafica_demografia_grupoetario = generar_grafica_demografia_grupoetario(metricas['demograficos']['D2'], evento.get('nombre', 'Evento'))

    puede_editar, _ = puede_editar_analisis(evento)

    return render_template('metrica_avanzada_v2.html',
        evento=evento,
        metricas=metricas,
        grafica_perfil=grafica_perfil,
        grafica_region=grafica_region,
        grafica_unidades=grafica_unidades,
        grafica_spider=grafica_spider,
        grafica_demografia_sexo=grafica_demografia_sexo,
        grafica_demografia_grupoetario=grafica_demografia_grupoetario,
        alfa_cronbach=calcular_alfa_cronbach_v2(respuestas_validas),
        alfa_cronbach_global=calcular_alfa_cronbach_v2_global(),
        puede_editar_analisis=puede_editar)

@app.route('/tablero/metricas/<codigo_evento>/informe_v2/pdf')
@login_required
def informe_avanzado_v2_pdf(codigo_evento):
    try:
        from weasyprint import HTML
    except OSError:
        flash('No se puede generar el PDF: faltan librerías del sistema (Pango, Cairo, GLib). Contacte al administrador.', 'error')
        return redirect(url_for('informe_avanzado_v2', codigo_evento=codigo_evento))
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        flash('Evento no encontrado', 'error')
        return redirect(url_for('home'))

    instrumento = evento.get('instrumento', evento.get('instrumento_encuesta', 'legacy'))
    if instrumento != 'encuesta_v2':
        return redirect(url_for('informe_avanzado', codigo_evento=codigo_evento))

    total_participantes = len(collection_participantes.distinct(
        "cedula",
        {"codigo_evento": codigo_evento, "rol": "participante"}
    ))

    participantes_cedulas = collection_participantes.distinct(
        "cedula",
        {"codigo_evento": codigo_evento, "rol": "participante"}
    )

    participantes = []
    for cedula in participantes_cedulas:
        participante = collection_participantes.find_one({
            "codigo_evento": codigo_evento,
            "cedula": cedula,
            "rol": "participante"
        })
        if participante:
            participantes.append(participante)

    grafica_perfil = generar_grafica_perfil(participantes, evento.get('nombre', 'Evento'))
    grafica_region = generar_grafica_region(participantes, evento.get('nombre', 'Evento'))
    grafica_unidades = generar_grafica_unidades(participantes, evento.get('nombre', 'Evento'))

    respuestas = list(collection_encuestas_v2.find({'codigo_evento': codigo_evento}))
    respuestas_validas = []
    for respuesta in respuestas:
        if respuesta.get('respuestas') and isinstance(respuesta['respuestas'], dict) and len(respuesta['respuestas']) > 0:
            respuestas_validas.append(respuesta)

    total_respuestas = len(respuestas_validas)

    metricas = {
        'total_respuestas': total_respuestas,
        'total_participantes': total_participantes,
        'promedio_evento': 0,
        'demograficos': {},
        'respuestas_validas': respuestas_validas
    }

    grafica_spider = generar_grafica_spider_v2(respuestas_validas, evento.get('nombre', 'Evento'))
    grafica_demografia_sexo = generar_grafica_demografia_sexo({}, evento.get('nombre', 'Evento'))
    grafica_demografia_grupoetario = generar_grafica_demografia_grupoetario({}, evento.get('nombre', 'Evento'))

    if respuestas_validas:
        demograficos = {
            'D1': {'Masculino': 0, 'Femenino': 0},
            'D2': {'20–30': 0, '31–40': 0, '41–50': 0, '51–60': 0, '61+': 0},
            'D3': {},
            'D4': {'0': 0, '1': 0, '2': 0, '3': 0, '4': 0},
            'D5': {'<5': 0, '5–10': 0, '11–20': 0, '21–30': 0, '31–40': 0, '+40': 0}
        }
        for respuesta in respuestas_validas:
            respuestas_data = respuesta.get('respuestas', {})
            for key in demograficos:
                if key in respuestas_data:
                    valor = respuestas_data[key]
                    demograficos[key][valor] = demograficos[key].get(valor, 0) + 1
        metricas['demograficos'] = demograficos

        grafica_demografia_sexo = generar_grafica_demografia_sexo(demograficos['D1'], evento.get('nombre', 'Evento'))
        grafica_demografia_grupoetario = generar_grafica_demografia_grupoetario(demograficos['D2'], evento.get('nombre', 'Evento'))

        promedios_e = {'total': 0, 'count': 0}
        for i in range(1, 6):
            for respuesta in respuestas_validas:
                respuestas_data = respuesta.get('respuestas', {})
                key = f'E{i}'
                if key in respuestas_data:
                    try:
                        promedios_e['total'] += int(respuestas_data[key])
                        promedios_e['count'] += 1
                    except (ValueError, TypeError):
                        pass
        metricas['promedio_evento'] = round(promedios_e['total'] / promedios_e['count'], 2) if promedios_e['count'] > 0 else 0

    import base64
    membrete_path = os.path.join(app.static_folder, 'assets', 'membrete-css-generico.jpg')
    if not os.path.exists(membrete_path):
        membrete_path = os.path.join(app.static_folder, 'assets', 'membrete-css-generico.pdf')
    membrete_b64 = ''
    if os.path.exists(membrete_path):
        with open(membrete_path, 'rb') as f:
            membrete_b64 = base64.b64encode(f.read()).decode('ascii')

    html = render_template('metrica_avanzada_v2_pdf.html',
        evento=evento,
        metricas=metricas,
        grafica_perfil=grafica_perfil,
        grafica_region=grafica_region,
        grafica_unidades=grafica_unidades,
        grafica_spider=grafica_spider,
        grafica_demografia_sexo=grafica_demografia_sexo,
        grafica_demografia_grupoetario=grafica_demografia_grupoetario,
        alfa_cronbach=calcular_alfa_cronbach_v2(respuestas_validas),
        alfa_cronbach_global=calcular_alfa_cronbach_v2_global(),
        membrete_b64=membrete_b64)

    pdf_bytes = HTML(string=html, base_url=request.url_root).write_pdf()
    return Response(
        pdf_bytes,
        mimetype='application/pdf',
        headers={
            'Content-Disposition': f'attachment; filename="informe_{codigo_evento}.pdf"',
            'Content-Length': str(len(pdf_bytes))
        }
    )


def calcular_alfa_cronbach_v2(respuestas):
    """
    Calcula el Alfa de Cronbach para las preguntas E1 a E5 (encuesta_v2).
    """
    if not respuestas:
        return None

    respuestas_data_list = [r.get('respuestas', {}) for r in respuestas]
    df = pd.DataFrame(respuestas_data_list)
    items_e = [f'E{i}' for i in range(1, 6)]

    if not all(col in df.columns for col in items_e):
        return None

    df_items = df[items_e]
    for col in items_e:
        df_items[col] = pd.to_numeric(df_items[col], errors='coerce')
    df_items.dropna(inplace=True)

    if df_items.empty or len(df_items.columns) < 2:
        return None

    k = len(items_e)
    variances_item = df_items.var(axis=0, ddof=1)
    sum_variances_item = variances_item.sum()
    total_score = df_items.sum(axis=1)
    variance_total_score = total_score.var(ddof=1)

    if variance_total_score == 0:
        return 1.0

    alpha = (k / (k - 1)) * (1 - (sum_variances_item / variance_total_score))
    return round(alpha, 2)

def calcular_alfa_cronbach_v2_global():
    """
    Calcula el Alfa de Cronbach global para E1-E5 usando TODAS las encuestas_v2
    de toda la plataforma.
    """
    todas = list(collection_encuestas_v2.find({}))
    if not todas:
        return None

    respuestas_data_list = [r.get('respuestas', {}) for r in todas]
    df = pd.DataFrame(respuestas_data_list)
    items_e = [f'E{i}' for i in range(1, 6)]

    if not all(col in df.columns for col in items_e):
        return None

    df_items = df[items_e]
    for col in items_e:
        df_items[col] = pd.to_numeric(df_items[col], errors='coerce')
    df_items.dropna(inplace=True)

    if df_items.empty or len(df_items.columns) < 2:
        return None

    k = len(items_e)
    variances_item = df_items.var(axis=0, ddof=1)
    sum_variances_item = variances_item.sum()
    total_score = df_items.sum(axis=1)
    variance_total_score = total_score.var(ddof=1)

    if variance_total_score == 0:
        return 1.0

    alpha = (k / (k - 1)) * (1 - (sum_variances_item / variance_total_score))
    return round(alpha, 2)

def calcular_alfa_cronbach(respuestas):
    """
    Calcula el Alfa de Cronbach global del instrumento para las preguntas B1 a B7
    utilizando todas las encuestas de satisfacción disponibles en toda la plataforma.
    
    Args:
        respuestas (list): Lista de diccionarios con las respuestas de la encuesta del evento actual.
                           Este parámetro se mantiene por compatibilidad pero no se usa.
    
    Returns:
        float: El valor del Alfa de Cronbach global de toda la plataforma, o None si no hay suficientes datos.
    """
    # Obtener todas las encuestas de toda la plataforma
    todas_encuestas = list(collection_encuestas.find({}))
    
    if not todas_encuestas:
        return None

    # Extraer solo la parte de 'respuestas' de cada documento
    respuestas_data_list = [r.get('respuestas', {}) for r in todas_encuestas]
    df = pd.DataFrame(respuestas_data_list)

    # Definir las columnas de interés para el cálculo del Alfa de Cronbach
    items_b = [f'B{i}' for i in range(1, 8)]  # B1, B2, B3, B4, B5, B6, B7

    # Verificar que las columnas existan en el DataFrame
    if not all(col in df.columns for col in items_b):
        return None

    # Filtrar el DataFrame para incluir solo las columnas B1-B7
    df_items = df[items_b]

    # Convertir las columnas a numéricas, forzando errores a NaN
    for col in items_b:
        df_items[col] = pd.to_numeric(df_items[col], errors='coerce')

    # Eliminar filas con valores nulos en cualquiera de los ítems B
    df_items.dropna(inplace=True)

    # Si no quedan datos después de eliminar nulos, no se puede calcular
    if df_items.empty or len(df_items.columns) < 2:
        return None

    k = len(items_b)  # Número de ítems (siempre 7 para B1-B7)

    # Varianza de cada ítem
    variances_item = df_items.var(axis=0, ddof=1)  # ddof=1 para varianza muestral
    sum_variances_item = variances_item.sum()

    # Varianza de la suma total de los ítems
    total_score = df_items.sum(axis=1)
    variance_total_score = total_score.var(ddof=1)  # ddof=1 para varianza muestral

    # Evitar división por cero si la varianza total es 0 (todos los encuestados respondieron igual)
    if variance_total_score == 0:
        return 1.0  # Si todos responden igual, la consistencia es perfecta

    # Calcular Alfa de Cronbach
    alpha = (k / (k - 1)) * (1 - (sum_variances_item / variance_total_score))

    return round(alpha, 2)  # Redondear a 2 decimales para presentación

def calcular_nps(respuestas):
    """
    Calcula el Net Promoter Score (NPS) basado en la pregunta N1.

    Args:
        respuestas (list): Lista de diccionarios con las respuestas de la encuesta.
                           Cada diccionario debe contener una clave 'respuestas'
                           con la clave N1 (escala 0-10).

    Returns:
        float: El valor del NPS (entre -100 y 100), o None si no hay suficientes datos.
    """
    if not respuestas:
        return None

    promoters = 0
    passives = 0
    detractors = 0
    total_valid_responses = 0

    for respuesta in respuestas:
        respuestas_data = respuesta.get('respuestas', {})
        n1_value_str = respuestas_data.get('N1')
        
        if n1_value_str is not None:
            try:
                n1_value = int(n1_value_str)
                if 0 <= n1_value <= 10: # Asegurarse de que el valor esté en el rango esperado
                    total_valid_responses += 1
                    if n1_value >= 9:
                        promoters += 1
                    elif n1_value >= 7:
                        passives += 1
                    else: # 0-6
                        detractors += 1
            except ValueError:
                # Ignorar valores que no se pueden convertir a int
                pass

    if total_valid_responses == 0:
        return None # No hay respuestas válidas para calcular el NPS

    # Calcular porcentajes
    percent_promoters = (promoters / total_valid_responses) * 100
    percent_detractors = (detractors / total_valid_responses) * 100

    nps_score = percent_promoters - percent_detractors
    return round(nps_score, 2) # Redondear a 2 decimales para presentación

def calcular_nps_certicss():
    """
    Calcula el Net Promoter Score (NPS) global utilizando todas las encuestas
    de satisfacción disponibles en toda la plataforma.

    Returns:
        float: El valor del NPS global (entre -100 y 100), o None si no hay suficientes datos.
    """
    # Obtener todas las encuestas de toda la plataforma
    todas_encuestas = list(collection_encuestas.find({}))
    
    if not todas_encuestas:
        return None

    promoters = 0
    passives = 0
    detractors = 0
    total_valid_responses = 0

    for respuesta in todas_encuestas: # Iterar sobre TODAS las encuestas
        respuestas_data = respuesta.get('respuestas', {})
        n1_value_str = respuestas_data.get('N1')
        
        if n1_value_str is not None:
            try:
                n1_value = int(n1_value_str)
                if 0 <= n1_value <= 10: # Asegurarse de que el valor esté en el rango esperado
                    total_valid_responses += 1
                    if n1_value >= 9:
                        promoters += 1
                    elif n1_value >= 7:
                        passives += 1
                    else: # 0-6
                        detractors += 1
            except ValueError:
                # Ignorar valores que no se pueden convertir a int
                pass

    if total_valid_responses == 0:
        return None # No hay respuestas válidas para calcular el NPS global

    # Calcular porcentajes
    percent_promoters = (promoters / total_valid_responses) * 100
    percent_detractors = (detractors / total_valid_responses) * 100

    nps_score = percent_promoters - percent_detractors
    return round(nps_score, 2) # Redondear a 2 decimales para presentación

def wrap_text(text, max_len=85):
    if len(text) <= max_len:
        return text
    words = text.split()
    lines = []
    current_line = ""
    for word in words:
        if len(current_line) + len(word) + 1 > max_len:
            if current_line:
                lines.append(current_line)
            current_line = word
        else:
            if current_line:
                current_line += " " + word
            else:
                current_line = word
    if current_line:
        lines.append(current_line)
    return "\n".join(lines)

def generar_grafica_perfil(participantes, evento_nombre, aprobados_examen=None,
                           participantes_con_examenes=None,
                           aprobados_por_perfil=None,
                           reintentos_por_perfil=None,
                           total_participantes=None):
    """
    Genera una gráfica de barras con la distribución de participantes por perfil profesional.

    Si `aprobados_por_perfil` viene dado (dict perfil -> cantidad), añade
    una columna por perfil con cuántos aprobaron el examen; con
    `reintentos_por_perfil`, una columna más con cuántos necesitaron más
    de un intento para aprobar. Con `aprobados_examen`, añade además la
    leyenda con el total de participantes y el total de aprobados
    (calificación >= 80%).
    """
    # Mapeo de códigos de perfil a nombres legibles
    PERFILES_MAP = {
        "medico_general": "Médico General - Consulta Externa",
        "medico_urgencias": "Médico General - Urgencias", 
        "medico_administrativo": "Médico Administrativo",
        "medico_especialista": "Médico Especialista",
        "medico_investigador": "Médico Investigador",
        "medico_residente": "Médico Residente",
        "medico_interno": "Médico Interno",
        "odontologo": "Odontólogo",
        "odontologo_especialista": "Odontólogo Especialista",
        "tao": "Técnico en Asistencia Odontológica",
        "enfermera_especialista": "Enfermera(o) Especializada(o)",
        "enfermero": "Enfermera(o)",
        "tecnico_enfermeria": "Técnico Enfermería",
        "laboratorista": "Laboratorista",
        "tecnico_laboratorio": "Técnico Laboratorio",
        "farmaceutico": "Farmacéutico(a)",
        "tecnico_farmacia": "Técnico Farmacia",
        "reges": "Estadístico de Salud",
        "fisioterapeuta": "Fisioterapeuta",
        "fonoaudiologo": "Fonoaudiólogo(a)",
        "psicologo": "Psicólogo(a)",
        "nutricionista": "Nutricionista",
        "lic_tecnologia_ortopedica": "Licenciado en Tecnología Ortopédica",
        "estudiante_salud": "Estudiante",
        "administrativo": "Administrativo",
        "asistente_clinica": "Asistente Clínica",
        "odontologo_interno": "Odontólogo interno",
        "citologo": "Citólogos",
        "histotecnologo": "Histotecnólogo",
        "quimico": "Químico",
        "lic_um": "Licenciado en Urgencias Médicas y Desastres",
        "tum": "Técnico en Urgencias Médicas y Desastres",
        "lic_rx": "Licenciado en Radiología e Imágenes Médicas",
        "tec_rx": "Técnico en Radiología e Imágenes Médicas",
        "lic_sso": "Licenciado en Salud y Seguridad Ocupacional",
        "tec_sso": "Técnico en Salud y Seguridad Ocupacional",
        "lic_tx_so": "Licenciado en Terapia Ocupacional",
        "ing_so": "Ingeniero en Salud Ocupacional",
        "higienista": "Higienista",
        "terapia_respiratoria": "Terapia Respiratoria",
        "trabajador_social": "Trabajador Social",
        "otro": "Otro"
    }
    
    # Contar participantes por perfil
    perfiles_count = {}
    participantes_con_perfil = 0
    
    for participante in participantes:
        perfil = participante.get('perfil', 'otro')
        if participante.get('perfil'):  # Solo contar si tiene perfil definido
            participantes_con_perfil += 1
        perfiles_count[perfil] = perfiles_count.get(perfil, 0) + 1
    
    # Si no hay datos, retornar None
    if not perfiles_count:
        return None
    
    # Crear la figura
    plt.figure(figsize=(12, 6))
    
    # Ordenar por frecuencia descendente
    perfiles_ordenados = sorted(perfiles_count.items(), key=lambda x: x[1], reverse=True)

    # Extraer datos ordenados
    labels = [PERFILES_MAP.get(perfil, perfil.title() if perfil else 'Otro') for perfil, _ in perfiles_ordenados]
    values = [count for _, count in perfiles_ordenados]
    perfiles_codigos = [perfil for perfil, _ in perfiles_ordenados]

    # Crear gráfica de barras
    if aprobados_por_perfil is not None:
        # Columnas agrupadas por perfil: participantes (azul), aprobaron
        # el examen (verde) y necesitaron +1 intento (ámbar).
        posiciones = np.arange(len(labels))
        valores_aprobados = [aprobados_por_perfil.get(perfil, 0)
                             for perfil in perfiles_codigos]
        series = [
            ('Participantes', values, '#0058A6', 0.8),
            ('Aprobaron examen (≥ 80%)', valores_aprobados, '#10B981', 0.85),
        ]
        if reintentos_por_perfil is not None:
            valores_reintentos = [reintentos_por_perfil.get(perfil, 0)
                                  for perfil in perfiles_codigos]
            series.append(('Con +1 intento para aprobar', valores_reintentos,
                           '#F59E0B', 0.85))
        ancho = 0.8 / len(series)
        for i, (etiqueta, vals, color, alpha) in enumerate(series):
            offset = (i - (len(series) - 1) / 2) * ancho
            bars = plt.bar(posiciones + offset, vals, ancho,
                           label=etiqueta, color=color, alpha=alpha)
            for bar, value in zip(bars, vals):
                height = bar.get_height()
                plt.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                        f'{value}', ha='center', va='bottom', fontweight='bold')
        plt.xticks(posiciones, labels, rotation=20, ha='right')
        plt.legend(loc='upper right', fontsize=9)
    else:
        bars = plt.bar(labels, values, color='#0058A6', alpha=0.8)
        # Rotar etiquetas del eje X para mejor legibilidad
        plt.xticks(rotation=20, ha='right')
        for bar, value in zip(bars, values):
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                    f'{value}', ha='center', va='bottom', fontweight='bold')
    
    # Personalizar la gráfica
    plt.title(f'Distribución de Participantes por Perfil Profesional', 
          fontsize=10, fontweight='bold', pad=20)

    evento_nombre = wrap_text(evento_nombre)
    
    # Subtítulo: por ejemplo, fecha o lugar
    plt.text(0.5, 1.15, evento_nombre, 
            ha='center', va='bottom', transform=plt.gca().transAxes,
            fontsize=12, style='italic')
    
    plt.xlabel('Perfil Profesional de Participantes', fontsize=10, fontweight='bold')
    plt.ylabel('Número de Participantes', fontsize=10, fontweight='bold')

    # Leyenda con el dato de aprobados del examen (si se solicitó).
    if aprobados_examen is not None:
        total_examen = participantes_con_examenes or 0
        total_personas = (total_participantes if total_participantes is not None
                          else len(participantes))
        plt.tight_layout(rect=[0, 0.11, 1, 1])
        plt.figtext(
            0.5, 0.055,
            f'Total de participantes: {total_personas} · Aprobaron el examen: '
            f'{aprobados_examen} de {total_examen} participantes con exámenes',
            ha='center', va='center', fontsize=10, fontweight='bold',
            color='#1f2937')
        plt.figtext(
            0.5, 0.015,
            'Leyenda: aprobado = calificación ≥ 80%; «Con +1 intento» = aprobó con más de un intento.',
            ha='center', va='center', fontsize=8, style='italic', color='#4b5563')
    else:
        # Ajustar layout
        plt.tight_layout()

    # Convertir la gráfica a imagen base64
    img_buffer = io.BytesIO()
    plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
    img_buffer.seek(0)
    img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
    plt.close()
    
    return f"data:image/png;base64,{img_base64}"

def generar_grafica_region(participantes, evento_nombre):
    """
    Genera una gráfica de barras con la distribución de participantes por región/provincia
    """
    # Mapeo de códigos de región a nombres legibles
    REGION_MAP = {
        "panama": "Panamá Metro",
        "sanmiguelito": "San Miguelito",
        "panamaoeste": "Panamá Oeste",
        "panamaeste": "Panamá Este",
        "bocasdeltoro": "Bocas del Toro",
        "cocle": "Coclé",
        "colon": "Colón",
        "chiriqui": "Chiriquí",
        "herrera": "Herrera",
        "lossantos": "Los Santos",
        "veraguas": "Veraguas"
    }
    
    # Contar participantes por región
    regiones_count = {}
    for participante in participantes:
        region = participante.get('region', 'otro')
        regiones_count[region] = regiones_count.get(region, 0) + 1
    
    # Si no hay datos, retornar None
    if not regiones_count:
        return None
    
    # Crear la figura
    plt.figure(figsize=(12, 6))
    
    # Ordenar por frecuencia descendente
    regiones_ordenadas = sorted(regiones_count.items(), key=lambda x: x[1], reverse=True)

    # Preparar datos ordenados
    labels = [REGION_MAP.get(region, region.title() if region else 'Otro') for region, _ in regiones_ordenadas]
    values = [count for _, count in regiones_ordenadas]
    
    # Crear gráfica de barras
    bars = plt.bar(labels, values, color='#10B981', alpha=0.8)  # Color verde para diferenciar
    
    # Personalizar la gráfica
    plt.title(f'Distribución de Participantes por Región/Provincia', 
           fontsize=10, fontweight='bold', pad=20)

    evento_nombre = wrap_text(evento_nombre)
    
    # Subtítulo: por ejemplo, fecha o lugar
    plt.text(0.5, 1.15, evento_nombre, 
            ha='center', va='bottom', transform=plt.gca().transAxes,
            fontsize=12, style='italic')
    
    plt.xlabel('Región/Provincia de Procedencia', fontsize=10, fontweight='bold')
    plt.ylabel('Número de Participantes', fontsize=10, fontweight='bold')
    
    # Rotar etiquetas del eje X para mejor legibilidad
    plt.xticks(rotation=20, ha='right')
    
    # Agregar valores en las barras
    for bar, value in zip(bars, values):
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                f'{value}', ha='center', va='bottom', fontweight='bold')
    
    # Ajustar layout
    plt.tight_layout()
    
    # Convertir la gráfica a imagen base64
    img_buffer = io.BytesIO()
    plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
    img_buffer.seek(0)
    img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
    plt.close()
    
    return f"data:image/png;base64,{img_base64}"

def generar_grafica_unidades(participantes, evento_nombre):
    """
    Genera una gráfica de barras horizontal con la distribución de participantes
    según la unidad ejecutora a la que pertenecen.
    Y-axis: nombre de unidades ejecutoras, X-axis: número de participantes.
    """
    unidades_count = {}
    for participante in participantes:
        unidad = participante.get('unidad') or 'Sin especificar'
        if unidad.strip():
            unidades_count[unidad.strip()] = unidades_count.get(unidad.strip(), 0) + 1

    if not unidades_count:
        return None

    unidades_ordenadas = sorted(unidades_count.items(), key=lambda x: x[1], reverse=True)

    labels = [unidad for unidad, _ in unidades_ordenadas]
    values = [count for _, count in unidades_ordenadas]

    plt.figure(figsize=(12, 8))

    bars = plt.barh(labels, values, color='#8B5CF6', alpha=0.8)

    plt.title('Distribución de Participantes por Unidad Ejecutora',
              fontsize=10, fontweight='bold', pad=20)

    evento_nombre = wrap_text(evento_nombre)

    plt.text(0.5, 1.15, evento_nombre,
             ha='center', va='bottom', transform=plt.gca().transAxes,
             fontsize=12, style='italic')

    plt.xlabel('Número de Participantes', fontsize=10, fontweight='bold')
    plt.ylabel('Unidad Ejecutora', fontsize=10, fontweight='bold')

    for bar, value in zip(bars, values):
        width = bar.get_width()
        plt.text(width + 0.1, bar.get_y() + bar.get_height()/2.,
                 f'{value}', ha='left', va='center', fontweight='bold')

    plt.tight_layout()

    img_buffer = io.BytesIO()
    plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
    img_buffer.seek(0)
    img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
    plt.close()

    return f"data:image/png;base64,{img_base64}"

def generar_grafica_spider(respuestas, evento_nombre):
    """
    Genera una gráfica radial (de araña) con la evaluación del evento académico
    basada en los promedios de las respuestas.
    """
    if not respuestas:
        return None # No hay datos para generar la gráfica

    # Convertir las respuestas a un DataFrame de Pandas para facilitar el procesamiento
    # Extraer solo la parte de 'respuestas' de cada documento
    respuestas_data_list = [r.get('respuestas', {}) for r in respuestas]
    df = pd.DataFrame(respuestas_data_list)

    # Limpieza de datos: asegurar que las columnas B1-B7 sean numéricas
    # y manejar valores no válidos (NaN)
    for col in ['B1', 'B2', 'B3', 'B4', 'B5', 'B6', 'B7']:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors='coerce')
        else:
            df[col] = np.nan # Si la columna no existe, llenarla con NaN

    # Eliminar filas que tengan NaN en las columnas B relevantes para los cálculos
    df.dropna(subset=['B1', 'B2', 'B3', 'B4', 'B5', 'B6', 'B7'], inplace=True)

    if df.empty:
        return None # No hay datos válidos después de la limpieza

    # Calcular los promedios para los ejes del gráfico de araña

    # pertinencia y aplicabilidad -> B1
    pert_aplic = df['B1'].mean()

    # claridad y coherencia -> promedio B2 B4
    clar_coh = df[['B2', 'B4']].mean(axis=1).mean()

    # actualización -> B2
    actualiz = df['B2'].mean()

    # calidad de ponencias -> promedio B3 B4
    cal_pon = df[['B3', 'B4']].mean(axis=1).mean()

    # organización -> promedio B5 B6 B7
    organiz = df[['B5', 'B6', 'B7']].mean(axis=1).mean()

    # Nombres de las categorías (ejes)
    categories = [
        f'Pertinencia y Aplicabilidad\n({pert_aplic:.1f})',
        f'Claridad y Coherencia\n({clar_coh:.1f})',
        f'Actualización Científica\n({actualiz:.1f})',
        f'Calidad de Ponencias\n({cal_pon:.1f})',
        f'Organización y Logística\n({organiz:.1f})'
    ]

    # Valores de los promedios
    values = [pert_aplic, clar_coh, actualiz, cal_pon, organiz]
    
    # Filtrar valores NaN que puedan resultar de promedios de columnas vacías
    # Si algún valor es NaN, el gráfico no se generará correctamente.
    # Si hay un NaN, se convierte a 0 o manejaremos el error.
    values = [0 if pd.isna(v) else v for v in values] # Reemplazar NaN con 0 para evitar errores de plot

    # Número de variables
    num_vars = len(categories)

    # Calcular el ángulo para cada eje
    angles = np.linspace(0, 2 * np.pi, num_vars, endpoint=False).tolist()
    # Para cerrar el círculo en el gráfico de araña, el primer punto se repite al final
    values = values + values[:1]
    angles = angles + angles[:1]

    # Crear la figura y los ejes polares
    fig, ax = plt.subplots(figsize=(8, 8), subplot_kw=dict(polar=True))

    # Trazar la línea del gráfico de araña
    ax.plot(angles, values, color='#0058A6', linewidth=2, linestyle='solid', label='Promedio General')
    ax.fill(angles, values, color='#0058A6', alpha=0.25)

    # Configurar los ejes
    ax.set_theta_offset(np.pi / 2) # Rotar para que el primer eje esté arriba
    ax.set_theta_direction(-1) # Sentido horario

    # Etiquetas de los ejes
    ax.set_xticks(angles[:-1])
    ax.set_xticklabels(categories, fontsize=10, fontweight='bold', wrap=True)

    # Rango del eje radial (escala Likert de 1 a 5)
    ax.set_ylim(1, 5)
    ax.set_yticks(np.arange(1, 6)) # Mostrar ticks en 1, 2, 3, 4, 5
    ax.set_yticklabels([f'{i}' for i in np.arange(1, 6)], color="gray", size=8)
    ax.tick_params(axis='y', pad=10) # Ajustar el padding de los ticks del eje Y

    # Título y subtítulo
    ax.set_title(f'Evaluación del Evento Académico', 
                 fontsize=14, fontweight='bold', pad=20)
    
    evento_nombre = wrap_text(evento_nombre)
    
    plt.text(0.5, 1.2, evento_nombre, 
             horizontalalignment='center', verticalalignment='center', 
             transform=ax.transAxes, fontsize=12, style='italic')

    # Leyenda
    ax.legend(loc='upper right', bbox_to_anchor=(1.3, 1.1))

    # Ajustar layout
    plt.tight_layout()

    # Convertir la gráfica a imagen base64
    img_buffer = io.BytesIO()
    plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
    img_buffer.seek(0)
    img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
    plt.close() # Cierra la figura para liberar memoria
    
    return f"data:image/png;base64,{img_base64}"

def generar_grafica_demografia_sexo(sexo_data, evento_nombre):
    """
    Genera una gráfica de barras con la distribución por Sexo.
    """
    try:
        if not sexo_data or all(v == 0 for v in sexo_data.values()):
            return None

        title = 'Distribución por Sexo'
        labels_map = {'Masculino': 'Masculino', 'Femenino': 'Femenino'}

        # Obtener datos y mapear etiquetas
        data_counts = {k: sexo_data.get(k, 0) for k in labels_map.keys()}
        
        # Filtrar categorías con 0 conteo para no mostrarlas si no hay datos
        valid_labels = [labels_map[k] for k, v in data_counts.items() if v > 0]
        valid_values = [v for k, v in data_counts.items() if v > 0]

        if not valid_values: # Si no hay datos válidos, retornar None
            return None

        fig, ax = plt.subplots(figsize=(7, 5)) # Ajustar tamaño para un solo gráfico

        # Definir colores: celeste para masculino, rosado para femenino
        color_map = {'Masculino': '#4FC3F7', 'Femenino': '#F06292'}
        bar_colors = [color_map.get(label, '#BDBDBD') for label in valid_labels]

        bars = ax.bar(valid_labels, valid_values, color=bar_colors, alpha=0.8)
        
        # Personalizar el subplot
        ax.set_title(title, fontsize=10, fontweight='bold', pad=20)
        # Subtítulo con el nombre del evento en cursiva
        evento_nombre = wrap_text(evento_nombre)
        plt.text(0.5, 1.15, evento_nombre, ha='center', va='bottom', transform=ax.transAxes, fontsize=12, style='italic')
        ax.set_ylabel('Número de encuestados', fontsize=10)
        
        ax.tick_params(axis='x', rotation=0, labelsize=9) # No rotar si son pocas categorías
        ax.tick_params(axis='y', labelsize=9)

        # Agregar valores en las barras
        for bar, value in zip(bars, valid_values):
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                    f'{value}', ha='center', va='bottom', fontweight='bold', fontsize=8)
        
        plt.tight_layout(rect=[0, 0, 1, 0.95]) # Ajustar rect para dejar espacio al subtítulo

        # Convertir la gráfica a imagen base64
        img_buffer = io.BytesIO()
        plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
        img_buffer.seek(0)
        img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
        plt.close()

        return f"data:image/png;base64,{img_base64}"
    except Exception as e:
        print(f"Error generating grafica_demografia_sexo: {e}")
        plt.close()
        return None

def generar_grafica_demografia_grupoetario(edad_data, evento_nombre):
    """
    Genera una gráfica de barras con la distribución por Grupo Etario.
    """
    if not edad_data or all(v == 0 for v in edad_data.values()):
        return None

    title = 'Distribución por Grupo Etario'
    # Mapeo para aceptar ambos tipos de guion
    labels_map = {
        '20–30': '20-30', '20-30': '20-30',
        '31–40': '31-40', '31-40': '31-40',
        '41–50': '41-50', '41-50': '41-50',
        '51–60': '51-60', '51-60': '51-60',
        '61+': '61+'
    }

    # Asegurar el orden de las categorías de edad
    ordered_keys = ['20-30', '31-40', '41-50', '51-60', '61+']

    # Sumar los valores de ambas variantes de cada grupo
    data_counts = {}
    for k in ordered_keys:
        suma = 0
        for key, label in labels_map.items():
            if label == k:
                suma += edad_data.get(key, 0)
        data_counts[k] = suma

    # Filtrar categorías con 0 conteo para no mostrarlas si no hay datos
    valid_labels = [k for k, v in data_counts.items() if v > 0]
    valid_values = [v for k, v in data_counts.items() if v > 0]

    if not valid_values: # Si no hay datos válidos, retornar None
        return None

    fig, ax = plt.subplots(figsize=(7, 5)) # Ajustar tamaño para un solo gráfico

    bars = ax.bar(valid_labels, valid_values, color='#8e24aa', alpha=0.8)

    # Personalizar el subplot
    ax.set_title(title, fontsize=10, fontweight='bold', pad=20)
    # Subtítulo con el nombre del evento en cursiva
    evento_nombre = wrap_text(evento_nombre)
    plt.text(0.5, 1.15, evento_nombre, ha='center', va='bottom', transform=ax.transAxes, fontsize=12, style='italic')
    ax.set_ylabel('Número de encuestados', fontsize=10)

    # Use ax.set_xticklabels for horizontal alignment
    ax.tick_params(axis='x', rotation=30, labelsize=9) 
    ax.tick_params(axis='y', labelsize=9)
    ax.set_xticklabels(valid_labels, rotation=30, ha='right', fontsize=9)

    # Agregar valores en las barras
    for bar, value in zip(bars, valid_values):
        height = bar.get_height()
        plt.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                f'{value}', ha='center', va='bottom', fontweight='bold', fontsize=8)

    plt.tight_layout(rect=[0, 0, 1, 0.95]) # Ajustar rect para dejar espacio al subtítulo

    # Convertir la gráfica a imagen base64
    img_buffer = io.BytesIO()
    plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
    img_buffer.seek(0)
    img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
    plt.close() # Cierra la figura para liberar memoria

    return f"data:image/png;base64,{img_base64}"

def generar_grafica_spider_v2(respuestas, evento_nombre):
    """
    Genera una gráfica radial (de araña) con la evaluación del evento académico (encuesta_v2).
    Usa E1-E5: Pertinencia, Claridad, Actualización, Dominio, Organización.
    """
    if not respuestas:
        return None

    respuestas_data_list = [r.get('respuestas', {}) for r in respuestas]
    df = pd.DataFrame(respuestas_data_list)

    for col in ['E1', 'E2', 'E3', 'E4', 'E5']:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors='coerce')
        else:
            df[col] = np.nan

    df.dropna(subset=['E1', 'E2', 'E3', 'E4', 'E5'], inplace=True)

    if df.empty:
        return None

    categories = [
        f'Pertinencia\n({df["E1"].mean():.1f})',
        f'Claridad\n({df["E2"].mean():.1f})',
        f'Actualización\n({df["E3"].mean():.1f})',
        f'Dominio\n({df["E4"].mean():.1f})',
        f'Organización\n({df["E5"].mean():.1f})'
    ]

    values = [df['E1'].mean(), df['E2'].mean(), df['E3'].mean(), df['E4'].mean(), df['E5'].mean()]
    values = [0 if pd.isna(v) else v for v in values]

    num_vars = len(categories)
    angles = np.linspace(0, 2 * np.pi, num_vars, endpoint=False).tolist()
    values = values + values[:1]
    angles = angles + angles[:1]

    fig, ax = plt.subplots(figsize=(8, 8), subplot_kw=dict(polar=True))

    ax.plot(angles, values, color='#0058A6', linewidth=2, linestyle='solid', label='Promedio General')
    ax.fill(angles, values, color='#0058A6', alpha=0.25)

    ax.set_theta_offset(np.pi / 2)
    ax.set_theta_direction(-1)
    ax.set_xticks(angles[:-1])
    ax.set_xticklabels(categories, fontsize=10, fontweight='bold', wrap=True)
    ax.set_ylim(1, 5)
    ax.set_yticks(np.arange(1, 6))
    ax.set_yticklabels([f'{i}' for i in np.arange(1, 6)], color="gray", size=8)
    ax.tick_params(axis='y', pad=10)

    ax.set_title('Evaluación del Evento Académico',
                 fontsize=14, fontweight='bold', pad=20)

    evento_nombre = wrap_text(evento_nombre)
    
    plt.text(0.5, 1.2, evento_nombre,
             horizontalalignment='center', verticalalignment='center',
             transform=ax.transAxes, fontsize=12, style='italic')

    ax.legend(loc='upper right', bbox_to_anchor=(1.3, 1.1))
    plt.tight_layout()

    img_buffer = io.BytesIO()
    plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
    img_buffer.seek(0)
    img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
    plt.close()

    return f"data:image/png;base64,{img_base64}"

def generar_grafica_modalidad(eventos, titulo_institucional, subtitulo_especifico="Distribución de Eventos por Modalidad"):
    """
    Genera una gráfica de barras con la distribución de eventos por modalidad.
    
    Args:
        eventos (list): Lista de documentos de eventos
        titulo_institucional (str): Título institucional (arriba)
        subtitulo_especifico (str): Subtítulo específico (abajo)
    
    Returns:
        str: Imagen base64 o None si no hay datos
    """
    try:
        # Contar eventos por modalidad
        modalidad_count = {}
        for evento in eventos:
            modalidad = evento.get('modalidad', 'No especificado')
            modalidad_count[modalidad] = modalidad_count.get(modalidad, 0) + 1
        
        # Si no hay datos, retornar None
        if not modalidad_count:
            return None
        
        # Crear la figura
        plt.figure(figsize=(10, 6))
        
        # Ordenar por frecuencia descendente
        modalidades_ordenadas = sorted(modalidad_count.items(), key=lambda x: x[1], reverse=True)
        
        # Extraer datos ordenados
        labels = [modalidad for modalidad, _ in modalidades_ordenadas]
        values = [count for _, count in modalidades_ordenadas]
        
        # Colores para las modalidades
        colors = ['#0058A6', '#00A651', '#FF6B35', '#8E44AD', '#F39C12']
        
        # Crear gráfica de barras
        bars = plt.bar(labels, values, color=colors[:len(labels)], alpha=0.8)
        
        # Personalizar la gráfica (subtítulo específico abajo)
        plt.title(subtitulo_especifico, fontsize=10, fontweight='bold', pad=20)
        
        # Título institucional arriba
        plt.text(0.5, 1.15, titulo_institucional, 
                ha='center', va='bottom', transform=plt.gca().transAxes,
                fontsize=12, style='italic')
        
        plt.xlabel('Modalidad del Evento', fontsize=10, fontweight='bold')
        plt.ylabel('Número de Eventos', fontsize=10, fontweight='bold')
        
        # Agregar valores en las barras
        for bar, value in zip(bars, values):
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                    f'{value}', ha='center', va='bottom', fontweight='bold')
        
        # Ajustar layout
        plt.tight_layout()
        
        # Convertir la gráfica a imagen base64
        img_buffer = io.BytesIO()
        plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
        img_buffer.seek(0)
        img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
        plt.close()
        
        return f"data:image/png;base64,{img_base64}"
        
    except Exception as e:
        print(f"Error generando gráfica de modalidad: {e}")
        plt.close('all')  # Cerrar todas las figuras en caso de error
        return None

def generar_grafica_categoria(eventos, titulo_institucional, subtitulo_especifico="Distribución de Eventos por Categoría"):
    """
    Genera una gráfica de barras con la distribución de eventos por categoría/tipo.
    
    Args:
        eventos (list): Lista de documentos de eventos
        titulo_institucional (str): Título institucional (arriba)
        subtitulo_especifico (str): Subtítulo específico (abajo)
    
    Returns:
        str: Imagen base64 o None si no hay datos
    """
    try:
        # Contar eventos por tipo/categoría
        categoria_count = {}
        for evento in eventos:
            categoria = evento.get('tipo', 'No especificado')
            categoria_count[categoria] = categoria_count.get(categoria, 0) + 1
        
        # Si no hay datos, retornar None
        if not categoria_count:
            return None
        
        # Crear la figura
        plt.figure(figsize=(12, 6))
        
        # Ordenar por frecuencia descendente
        categorias_ordenadas = sorted(categoria_count.items(), key=lambda x: x[1], reverse=True)
        
        # Extraer datos ordenados
        labels = [categoria for categoria, _ in categorias_ordenadas]
        values = [count for _, count in categorias_ordenadas]
        
        # Crear gráfica de barras (color rosa)
        bars = plt.bar(labels, values, color='#E91E63', alpha=0.8)
        
        # Personalizar la gráfica (subtítulo específico abajo)
        plt.title(subtitulo_especifico, fontsize=10, fontweight='bold', pad=20)
        
        # Título institucional arriba
        plt.text(0.5, 1.15, titulo_institucional, 
                ha='center', va='bottom', transform=plt.gca().transAxes,
                fontsize=12, style='italic')
        
        plt.xlabel('Categoría del Evento', fontsize=10, fontweight='bold')
        plt.ylabel('Número de Eventos', fontsize=10, fontweight='bold')
        
        # Rotar etiquetas del eje X para mejor legibilidad
        plt.xticks(rotation=45, ha='right')
        
        # Agregar valores en las barras
        for bar, value in zip(bars, values):
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                    f'{value}', ha='center', va='bottom', fontweight='bold')
        
        # Ajustar layout
        plt.tight_layout()
        
        # Convertir la gráfica a imagen base64
        img_buffer = io.BytesIO()
        plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
        img_buffer.seek(0)
        img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
        plt.close()
        
        return f"data:image/png;base64,{img_base64}"
        
    except Exception as e:
        print(f"Error generando gráfica de categoría: {e}")
        plt.close('all')  # Cerrar todas las figuras en caso de error
        return None

def generar_grafica_eventos_provincia(eventos, titulo_institucional, subtitulo_especifico="Distribución de Eventos por Provincia"):
    """
    Genera una gráfica de barras con la distribución de eventos por provincia.
    
    Args:
        eventos (list): Lista de documentos de eventos
        titulo (str): Título principal de la gráfica
        subtitulo (str): Subtítulo institucional (opcional)
    
    Returns:
        str: Imagen base64 o None si no hay datos
    """
    try:
        # Mapeo de códigos de región a nombres de provincias
        PROVINCIA_MAP = {
            "panama": "Panamá Metro",
            "sanmiguelito": "San Miguelito", 
            "panamaoeste": "Panamá Oeste",
            "panamaeste": "Panamá Este",
            "bocasdeltoro": "Bocas del Toro",
            "cocle": "Coclé",
            "colon": "Colón",
            "chiriqui": "Chiriquí",
            "herrera": "Herrera",
            "lossantos": "Los Santos",
            "veraguas": "Veraguas"
        }
        
        # Contar eventos por provincia
        provincia_count = {}
        for evento in eventos:
            region = evento.get('region', 'otro')
            provincia = PROVINCIA_MAP.get(region, 'Otras')
            provincia_count[provincia] = provincia_count.get(provincia, 0) + 1
        
        # Si no hay datos, retornar None
        if not provincia_count:
            return None
        
        # Crear la figura
        plt.figure(figsize=(12, 6))
        
        # Ordenar por frecuencia descendente
        provincias_ordenadas = sorted(provincia_count.items(), key=lambda x: x[1], reverse=True)
        
        # Extraer datos ordenados
        labels = [provincia for provincia, _ in provincias_ordenadas]
        values = [count for _, count in provincias_ordenadas]
        
        # Crear gráfica de barras (color turquesa)
        bars = plt.bar(labels, values, color='#00BCD4', alpha=0.8)
        
        # Personalizar la gráfica (subtítulo específico abajo)
        plt.title(subtitulo_especifico, fontsize=10, fontweight='bold', pad=20)
        
        # Título institucional arriba
        plt.text(0.5, 1.15, titulo_institucional, 
                ha='center', va='bottom', transform=plt.gca().transAxes,
                fontsize=12, style='italic')
        
        plt.xlabel('Provincia', fontsize=10, fontweight='bold')
        plt.ylabel('Número de Eventos', fontsize=10, fontweight='bold')
        
        # Rotar etiquetas del eje X para mejor legibilidad
        plt.xticks(rotation=45, ha='right')
        
        # Agregar valores en las barras
        for bar, value in zip(bars, values):
            height = bar.get_height()
            plt.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                    f'{value}', ha='center', va='bottom', fontweight='bold')
        
        # Ajustar layout
        plt.tight_layout()
        
        # Convertir la gráfica a imagen base64
        img_buffer = io.BytesIO()
        plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
        img_buffer.seek(0)
        img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
        plt.close()
        
        return f"data:image/png;base64,{img_base64}"
        
    except Exception as e:
        print(f"Error generando gráfica de eventos por provincia: {e}")
        plt.close('all')  # Cerrar todas las figuras en caso de error
        return None

def generar_grafica_eventos_unidad(eventos, titulo_institucional, subtitulo_especifico="Distribución de Eventos por Unidad Ejecutora"):
    """
    Genera una gráfica de barras con la distribución de eventos por unidad ejecutora.
    Solo muestra unidades que tienen al menos un evento.
    
    Args:
        eventos (list): Lista de documentos de eventos
        titulo_institucional (str): Título institucional de la gráfica
        subtitulo_especifico (str): Subtítulo específico (opcional)
    
    Returns:
        str: Imagen base64 o None si no hay datos
    """
    try:
        # Contar eventos por unidad ejecutora
        unidad_count = {}
        for evento in eventos:
            unidad = evento.get('unidad_ejecutora', 'Sin especificar')
            if unidad and unidad.strip():  # Solo contar si tiene valor
                unidad_count[unidad] = unidad_count.get(unidad, 0) + 1
        
        # Si no hay datos, retornar None
        if not unidad_count:
            return None
        
        # Ordenar por frecuencia descendente
        unidades_ordenadas = sorted(unidad_count.items(), key=lambda x: x[1], reverse=True)
        
        # Extraer datos ordenados
        labels = [unidad for unidad, _ in unidades_ordenadas]
        values = [count for _, count in unidades_ordenadas]
        
        # Ajustar tamaño de figura según cantidad de unidades
        num_unidades = len(labels)
        fig_height = max(6, num_unidades * 0.4)  # Altura mínima 6, crece con más unidades
        
        # Crear la figura con orientación horizontal para mejor legibilidad
        plt.figure(figsize=(12, fig_height))
        
        # Crear gráfica de barras horizontales (color turquesa)
        bars = plt.barh(labels, values, color='#00BCD4', alpha=0.8)
        
        # Personalizar la gráfica
        plt.title(subtitulo_especifico, fontsize=10, fontweight='bold', pad=20)
        
        # Título institucional arriba
        plt.text(0.5, 1.02, titulo_institucional, 
                ha='center', va='bottom', transform=plt.gca().transAxes,
                fontsize=12, style='italic')
        
        plt.xlabel('Número de Eventos', fontsize=10, fontweight='bold')
        plt.ylabel('Unidad Ejecutora', fontsize=10, fontweight='bold')
        
        # Invertir el eje Y para que el mayor esté arriba
        plt.gca().invert_yaxis()
        
        # Agregar valores en las barras
        for bar, value in zip(bars, values):
            width = bar.get_width()
            plt.text(width + 0.1, bar.get_y() + bar.get_height()/2.,
                    f'{value}', ha='left', va='center', fontweight='bold')
        
        # Ajustar layout
        plt.tight_layout()
        
        # Convertir la gráfica a imagen base64
        img_buffer = io.BytesIO()
        plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
        img_buffer.seek(0)
        img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
        plt.close()
        
        return f"data:image/png;base64,{img_base64}"
        
    except Exception as e:
        print(f"Error generando gráfica de eventos por unidad: {e}")
        plt.close('all')  # Cerrar todas las figuras en caso de error
        return None

def generar_grafica_mensual(eventos, titulo_institucional, subtitulo_especifico="Distribución Mensual de Eventos"):
    """
    Genera una gráfica de barras con la distribución de eventos por mes del año.
    
    Args:
        eventos (list): Lista de documentos de eventos
        titulo (str): Título principal de la gráfica
        subtitulo (str): Subtítulo institucional (opcional)
    
    Returns:
        str: Imagen base64 o None si no hay datos
    """
    try:
        print(f"DEBUG generar_grafica_mensual: Recibidos {len(eventos)} eventos")
        
        # Nombres de los meses en español
        meses_nombres = [
            'Enero', 'Febrero', 'Marzo', 'Abril', 'Mayo', 'Junio',
            'Julio', 'Agosto', 'Septiembre', 'Octubre', 'Noviembre', 'Diciembre'
        ]
        
        # Inicializar contadores para todos los meses
        meses_count = {i: 0 for i in range(1, 13)}
        
        # Contar eventos por mes
        for evento in eventos:
            fecha_inicio = evento.get('fecha_inicio')
            if fecha_inicio:
                # Extraer el mes de la fecha
                if hasattr(fecha_inicio, 'month'):
                    mes = fecha_inicio.month
                else:
                    # Si es string, intentar parsearlo
                    try:
                        from datetime import datetime
                        if isinstance(fecha_inicio, str):
                            fecha_obj = datetime.strptime(fecha_inicio, '%Y-%m-%d')
                            mes = fecha_obj.month
                        else:
                            continue
                    except:
                        continue
                
                meses_count[mes] = meses_count.get(mes, 0) + 1
        
        print(f"DEBUG generar_grafica_mensual: Conteo por meses: {meses_count}")
        
        # Si no hay datos, retornar None
        if sum(meses_count.values()) == 0:
            print("DEBUG generar_grafica_mensual: No hay datos, retornando None")
            return None
        
        # Crear la figura
        plt.figure(figsize=(12, 6))
        
        # Preparar datos para la gráfica
        labels = meses_nombres
        values = [meses_count[i] for i in range(1, 13)]
        
        # Crear gráfica de barras (color púrpura)
        bars = plt.bar(labels, values, color='#9C27B0', alpha=0.8)
        
        # Personalizar la gráfica (subtítulo específico abajo)
        plt.title(subtitulo_especifico, fontsize=10, fontweight='bold', pad=20)
        
        # Título institucional arriba
        plt.text(0.5, 1.15, titulo_institucional, 
                ha='center', va='bottom', transform=plt.gca().transAxes,
                fontsize=12, style='italic')
        
        plt.xlabel('Mes del Año', fontsize=10, fontweight='bold')
        plt.ylabel('Número de Eventos', fontsize=10, fontweight='bold')
        
        # Rotar etiquetas del eje X para mejor legibilidad
        plt.xticks(rotation=45, ha='right')
        
        # Agregar valores en las barras (solo si > 0)
        for bar, value in zip(bars, values):
            if value > 0:
                height = bar.get_height()
                plt.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                        f'{value}', ha='center', va='bottom', fontweight='bold')
        
        # Ajustar layout
        plt.tight_layout()
        
        # Convertir la gráfica a imagen base64
        img_buffer = io.BytesIO()
        plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
        img_buffer.seek(0)
        img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
        plt.close()
        
        print("DEBUG generar_grafica_mensual: Gráfica generada exitosamente")
        return f"data:image/png;base64,{img_base64}"
        
    except Exception as e:
        print(f"Error generando gráfica mensual: {e}")
        import traceback
        traceback.print_exc()
        plt.close('all')  # Cerrar todas las figuras en caso de error
        return None

def generar_histograma_horas_registro(eventos, titulo_institucional, subtitulo_especifico="Distribución de Registros por Hora del Día"):
    """
    Genera un histograma con la distribución de registros de participantes por hora del día.
    Excluye registros posteriores a la hora de finalización del evento.
    
    Args:
        eventos (list): Lista de documentos de eventos
        titulo_institucional (str): Título institucional (arriba)
        subtitulo_especifico (str): Subtítulo específico (abajo)
    
    Returns:
        str: Imagen base64 o None si no hay datos
    """
    try:
        from datetime import datetime
        
        print(f"DEBUG generar_histograma_horas_registro: Recibidos {len(eventos)} eventos")
        
        # Obtener códigos de eventos válidos
        codigos_eventos = [evento["codigo"] for evento in eventos]
        
        if not codigos_eventos:
            print("DEBUG generar_histograma_horas_registro: No hay eventos válidos")
            return None
        
        # Crear un diccionario para mapear códigos de eventos a sus horas de finalización
        eventos_fin_map = {}
        for evento in eventos:
            codigo = evento.get('codigo')
            fecha_fin = evento.get('fecha_fin')
            hora_fin = evento.get('hora_fin', '23:59')  # Default a 23:59 si no hay hora_fin
            
            if codigo and fecha_fin:
                try:
                    # Combinar fecha_fin con hora_fin para obtener datetime completo
                    if hasattr(fecha_fin, 'date'):
                        fecha_fin_str = fecha_fin.strftime('%Y-%m-%d')
                    else:
                        fecha_fin_str = str(fecha_fin)[:10]  # Tomar solo la parte de fecha
                    
                    fecha_hora_fin_str = f"{fecha_fin_str} {hora_fin}"
                    fecha_hora_fin = datetime.strptime(fecha_hora_fin_str, '%Y-%m-%d %H:%M')
                    eventos_fin_map[codigo] = fecha_hora_fin
                except Exception as e:
                    print(f"DEBUG: Error procesando fecha/hora fin para evento {codigo}: {e}")
                    # Si hay error, no filtrar por hora (permitir todos los registros)
                    eventos_fin_map[codigo] = None
        
        # Obtener registros de participantes válidos
        pipeline_registros = [
            {"$match": {
                "codigo_evento": {"$in": codigos_eventos},
                "rol": "participante",
                "timestamp": {"$exists": True}
            }},
            {"$project": {
                "codigo_evento": 1,
                "timestamp": 1
            }}
        ]
        
        registros = list(collection_participantes.aggregate(pipeline_registros))
        print(f"DEBUG generar_histograma_horas_registro: Encontrados {len(registros)} registros")
        
        if not registros:
            print("DEBUG generar_histograma_horas_registro: No hay registros válidos")
            return None
        
        # Extraer horas válidas (solo registros antes de la hora de fin del evento)
        horas_validas = []
        registros_filtrados = 0
        
        for registro in registros:
            timestamp = registro.get('timestamp')
            codigo_evento = registro.get('codigo_evento')
            
            if not timestamp:
                continue
                
            try:
                # Convertir timestamp a datetime si es necesario
                if hasattr(timestamp, 'hour'):
                    timestamp_dt = timestamp
                else:
                    # Si es string, intentar parsearlo
                    if isinstance(timestamp, str):
                        timestamp_dt = datetime.fromisoformat(timestamp.replace('Z', '+00:00'))
                    else:
                        continue
                
                # Verificar si el registro es antes de la hora de fin del evento
                fecha_hora_fin = eventos_fin_map.get(codigo_evento)
                
                if fecha_hora_fin is None:
                    # Si no hay hora de fin definida, incluir el registro
                    horas_validas.append(timestamp_dt.hour)
                elif timestamp_dt <= fecha_hora_fin:
                    # Solo incluir si el registro es antes o igual a la hora de fin
                    horas_validas.append(timestamp_dt.hour)
                else:
                    registros_filtrados += 1
                    
            except Exception as e:
                print(f"DEBUG: Error procesando timestamp: {e}")
                continue
        
        print(f"DEBUG generar_histograma_horas_registro: {len(horas_validas)} horas válidas, {registros_filtrados} registros filtrados")
        
        if not horas_validas:
            print("DEBUG generar_histograma_horas_registro: No hay horas válidas")
            return None
        
        # Crear la figura
        plt.figure(figsize=(12, 6))
        
        # Crear histograma con bins para cada hora (0-23)
        bins = list(range(25))  # 0 a 24 para incluir todas las horas
        counts, bin_edges, patches = plt.hist(horas_validas, bins=bins, color='#FF5722', alpha=0.8, edgecolor='black', linewidth=0.5)
        
        # Personalizar la gráfica
        plt.title(subtitulo_especifico, fontsize=10, fontweight='bold', pad=20)
        
        # Título institucional arriba
        plt.text(0.5, 1.15, titulo_institucional, 
                ha='center', va='bottom', transform=plt.gca().transAxes,
                fontsize=12, style='italic')
        
        plt.xlabel('Hora del Día (24h)', fontsize=10, fontweight='bold')
        plt.ylabel('Número de Registros', fontsize=10, fontweight='bold')
        
        # Configurar eje X para mostrar todas las horas
        plt.xticks(range(0, 24, 2))  # Mostrar cada 2 horas para mejor legibilidad
        plt.xlim(0, 23)
        
        # Agregar valores en las barras (solo si > 0)
        for i, count in enumerate(counts[:-1]):  # Excluir el último bin (24)
            if count > 0:
                plt.text(i + 0.5, count + max(counts) * 0.01,
                        f'{int(count)}', ha='center', va='bottom', fontsize=8, fontweight='bold')
        
        # Agregar líneas de cuadrícula
        plt.grid(True, alpha=0.3, axis='y')
        
        # Ajustar layout
        plt.tight_layout()
        
        # Convertir la gráfica a imagen base64
        img_buffer = io.BytesIO()
        plt.savefig(img_buffer, format='png', dpi=300, bbox_inches='tight')
        img_buffer.seek(0)
        img_base64 = base64.b64encode(img_buffer.getvalue()).decode()
        plt.close()
        
        print("DEBUG generar_histograma_horas_registro: Histograma generado exitosamente")
        return f"data:image/png;base64,{img_base64}"
        
    except Exception as e:
        print(f"Error generando histograma de horas de registro: {e}")
        import traceback
        traceback.print_exc()
        plt.close('all')  # Cerrar todas las figuras en caso de error
        return None

###
### Etiqueta filtro de fecha
###
from datetime import date

def calcular_estado(fecha_inicio, fecha_fin=None):
    ahora = datetime.now()

    # Normalizar fechas: algunos eventos legacy las guardan como texto ISO
    fecha_inicio = parse_event_date(fecha_inicio)
    fecha_fin = parse_event_date(fecha_fin) if fecha_fin is not None else None

    if fecha_inicio is None and fecha_fin is None:
        return ""

    # Si solo se pasa un parámetro (compatibilidad hacia atrás)
    if fecha_fin is None:
        hoy = date.today()
        # Convertir fecha a date si es datetime
        if isinstance(fecha_inicio, datetime):
            fecha_inicio = fecha_inicio.date()
        if fecha_inicio is None:
            return ""
        if fecha_inicio == hoy:
            return Markup('<span class="inline-flex items-center gap-1.5 py-1 px-2 rounded-lg text-xs font-medium bg-red-100 text-red-800">En curso</span>')
        elif fecha_inicio < hoy:
            return Markup('<span class="inline-flex items-center gap-1.5 py-1 px-2 rounded-lg text-xs font-medium bg-green-100 text-green-800">Finalizado</span>')
        else:
            return ""
    
    # Lógica nueva: verificar si estamos dentro del rango de tiempo del evento
    if isinstance(fecha_inicio, datetime) and isinstance(fecha_fin, datetime):
        if fecha_inicio <= ahora <= fecha_fin:
            return Markup('<span class="inline-flex items-center gap-1.5 py-1 px-2 rounded-lg text-xs font-medium bg-red-100 text-red-800">En curso</span>')
        elif ahora > fecha_fin:
            return Markup('<span class="inline-flex items-center gap-1.5 py-1 px-2 rounded-lg text-xs font-medium bg-green-100 text-green-800">Finalizado</span>')
        else:
            return ""
    
    # Fallback a la lógica original si no hay datetime completos
    hoy = date.today()
    fecha_inicio_date = fecha_inicio.date() if isinstance(fecha_inicio, datetime) else fecha_inicio
    if fecha_inicio_date is None:
        return ""
    if fecha_inicio_date == hoy:
        return Markup('<span class="inline-flex items-center gap-1.5 py-1 px-2 rounded-lg text-xs font-medium bg-red-100 text-red-800">En curso</span>')
    elif fecha_inicio_date < hoy:
        return Markup('<span class="inline-flex items-center gap-1.5 py-1 px-2 rounded-lg text-xs font-medium bg-green-100 text-green-800">Finalizado</span>')
    else:
        return ""

app.jinja_env.filters['estado'] = calcular_estado

# Nuevo filtro que acepta tanto fecha de inicio como de fin
def estado_evento(evento):
    """Filtro que calcula el estado del evento basado en fecha y hora de inicio y fin"""
    # Manejar tanto objetos con atributos como diccionarios de MongoDB
    fecha_inicio = None
    fecha_fin = None
    
    # Intentar acceso como diccionario (MongoDB)
    if isinstance(evento, dict):
        fecha_inicio = evento.get('fecha_inicio')
        fecha_fin = evento.get('fecha_fin')
    # Intentar acceso como objeto con atributos
    elif hasattr(evento, 'fecha_inicio'):
        fecha_inicio = evento.fecha_inicio
        fecha_fin = getattr(evento, 'fecha_fin', None)
    
    if fecha_inicio and fecha_fin:
        return calcular_estado(fecha_inicio, fecha_fin)
    elif fecha_inicio:
        return calcular_estado(fecha_inicio)
    else:
        return ""

app.jinja_env.filters['estado_evento'] = estado_evento


def rango_fechas_evento(evento, separador=' - '):
    """Filtro que formatea el rango de fechas de un evento.

    Normaliza con parse_event_date porque algunos eventos legacy guardan las
    fechas como texto ISO en vez de fecha BSON.
    """
    if not isinstance(evento, dict):
        return ''

    fecha_inicio = parse_event_date(evento.get('fecha_inicio'))
    fecha_fin = parse_event_date(evento.get('fecha_fin')) or fecha_inicio
    if not fecha_inicio:
        return ''

    if fecha_fin and fecha_inicio.date() == fecha_fin.date():
        return fecha_inicio.strftime('%d %b, %Y')
    if fecha_fin:
        return f"{fecha_inicio.strftime('%d')}{separador}{fecha_fin.strftime('%d %b, %Y')}"
    return fecha_inicio.strftime('%d %b, %Y')


def rango_fechas_largo_evento(evento, separador=' - '):
    """Igual que `rango_fechas` pero con el formato largo en español."""
    if not isinstance(evento, dict):
        return ''

    fecha_inicio = parse_event_date(evento.get('fecha_inicio'))
    fecha_fin = parse_event_date(evento.get('fecha_fin')) or fecha_inicio
    if not fecha_inicio:
        return ''

    if fecha_fin and fecha_inicio.date() == fecha_fin.date():
        return fecha_inicio.strftime('%d de %B de %Y')
    if fecha_fin:
        return f"{fecha_inicio.strftime('%d')}{separador}{fecha_fin.strftime('%d de %B de %Y')}"
    return fecha_inicio.strftime('%d de %B de %Y')


def formatear_fecha_evento(fecha, formato='%d %b, %Y'):
    """Formatea una fecha de evento (BSON date o texto ISO).

    Devuelve '' si la fecha no existe o no se puede interpretar.
    """
    valor = parse_event_date(fecha)
    return valor.strftime(formato) if valor else ''


def fecha_evento_date(fecha):
    """Fecha de evento como date (o None). Para comparaciones."""
    valor = parse_event_date(fecha)
    return valor.date() if valor else None


app.jinja_env.filters['rango_fechas'] = rango_fechas_evento
app.jinja_env.filters['rango_fechas_largo'] = rango_fechas_largo_evento
app.jinja_env.filters['fecha_evento'] = formatear_fecha_evento
app.jinja_env.filters['fecha_evento_date'] = fecha_evento_date

###
### generación de certificado
###
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter, landscape
from reportlab.lib.units import inch
from reportlab.lib.colors import HexColor
from reportlab.pdfgen import canvas
from reportlab.pdfbase.pdfmetrics import stringWidth
from pdfrw import PdfReader, PdfWriter, PageMerge
import os

def create_sample_participant(codigo_evento):
    """
    Generate sample participant data for certificate preview.
    
    Args:
        codigo_evento (str): The event code for which to generate sample data
        
    Returns:
        dict: Dictionary containing standardized sample participant data
    """
    return {
        'nombres': 'Fulano José',
        'apellidos': 'De Tal Rodríguez',
        'cedula': '4-123-456',
        'rol': 'participante',
        'codigo_evento': codigo_evento,
        'nanoid': 'PREVIEW1',
        'titulo_ponencia': None  # Not applicable for participants
    }

def validate_certificate_template(evento):
    """
    Validate that a certificate template exists and is accessible for an event.
    
    Args:
        evento (dict): Event document from MongoDB
        
    Returns:
        bool: True if template exists and is accessible, False otherwise
    """
    # Handle null/empty template paths gracefully
    certificado_path = evento.get('certificado')
    
    # Check if template path is null or empty
    if not certificado_path:
        return False
    
    # Check if template path is an empty string or only whitespace
    if not certificado_path.strip():
        return False
    
    # Check if certificate template file exists on filesystem
    try:
        return os.path.exists(certificado_path) and os.path.isfile(certificado_path)
    except (OSError, TypeError):
        # Handle any filesystem errors or invalid path types gracefully
        return False

def validate_attendance_template(evento):
    """
    Validate that an attendance certificate template exists and is accessible for an event.
    
    Args:
        evento (dict): Event document from MongoDB
        
    Returns:
        bool: True if template exists and is accessible, False otherwise
    """
    # Handle null/empty template paths gracefully
    constancia_path = evento.get('constancia')
    
    # Check if template path is null or empty
    if not constancia_path:
        return False
    
    # Check if template path is an empty string or only whitespace
    if not constancia_path.strip():
        return False
    
    # Check if attendance certificate template file exists on filesystem
    try:
        return os.path.exists(constancia_path) and os.path.isfile(constancia_path)
    except (OSError, TypeError):
        # Handle any filesystem errors or invalid path types gracefully
        return False

from app.pdf_utils import (generar_pdf_participante, calcular_horas_certificado,
                            es_evento_lms, es_evento_lms_asincronico,
                            construir_parrafos_constancia_graduacion)
from app.events.services import es_evento_solo_constancia, es_tipo_graduacion
from app.dias_evento import (obtener_dias_programados, dias_efectivos_asistencia,
                             dias_asistidos_programados, asistencia_completa,
                             formatear_rango_programado)

###
###
###
@app.route('/certificado/<nanoid>', methods=['GET'])
def generar_pdf(nanoid):
    from app.verifica_encuesta import has_completed_survey_v2, requires_survey_completion
    
    # Buscar el participante en la base de datos usando el nanoid
    participante = collection_participantes.find_one({"nanoid": nanoid})

    if not participante:
        abort(404)  # Si no se encuentra el participante

    # Obtener el código del evento para buscar plantilla *** aun no funciona
    codigo_evento = participante['codigo_evento']
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    if not evento:
        abort(404)  # Si no se encuentra el evento

    # Graduación no lleva certificado: solo constancia de asistencia
    if es_evento_solo_constancia(evento):
        abort(404)

    # Check survey requirement for Survey_V2 events (ONLY for certificados)
    # Skip survey requirement for:
    # 1. Sesiones Docentes
    # 2. Ponentes, organizadores y coorganizadores
    tipo_evento = evento.get('tipo', 'General')
    rol_participante = participante.get('rol', 'participante')
    
    # Verificar si el usuario tiene un rol exento en este evento,
    # ya sea en este registro o en otro registro del mismo evento
    es_exento = rol_participante in ['ponente', 'tallerista', 'instructor', 'organizador', 'coorganizador']
    if not es_exento:
        registro_exento = collection_participantes.find_one({
            'cedula': participante['cedula'],
            'codigo_evento': codigo_evento,
            'rol': {'$in': ['ponente', 'tallerista', 'instructor', 'organizador', 'coorganizador']}
        })
        if registro_exento:
            es_exento = True

    if evento.get('certificado_solo_expositores', False):
        roles_permitidos = ['ponente', 'tallerista', 'instructor']
        if rol_participante not in roles_permitidos:
            registro_permitido = collection_participantes.find_one({
                'cedula': participante['cedula'],
                'codigo_evento': codigo_evento,
                'rol': {'$in': roles_permitidos}
            })
            if not registro_permitido:
                flash('No tiene permiso para descargar este certificado.', 'error')
                return redirect(url_for('buscar_certificados'))

    skip_survey = (tipo_evento == 'Sesión Docente') or es_exento
    
    # Bloqueo por fecha y hora de finalización del evento (solo eventos regulares).
    # Los eventos de "registro abierto" no se bloquean por tiempo.
    # Los usuarios autenticados con permiso de edición sobre el evento
    # (administrador, denadoi, autor o coorganizador) pueden descargar antes de la
    # hora final para imprimir y entregar los certificados al cierre de la actividad.
    es_admin = current_user.is_authenticated and getattr(current_user, 'rol', None) in ['administrador', 'denadoi']
    puede_editar = current_user.is_authenticated and (
        es_admin or
        (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))) or
        collection_participantes.find_one({
            "codigo_evento": codigo_evento,
            "cedula": str(current_user.cedula),
            "rol": "coorganizador"
        })
    )
    if not evento.get('registro_abierto', False) and not puede_editar:
        fecha_fin_evento = parse_event_date(evento.get('fecha_fin', None))
        if evento.get('evento_padre') and evento.get('eventos_hijos'):
            eventos_hijos = list(collection_eventos.find({
                "codigo": {"$in": evento.get('eventos_hijos', [])}
            }).sort("fecha_inicio", -1))
            if eventos_hijos:
                fecha_fin_evento = parse_event_date(eventos_hijos[0].get('fecha_fin', None))
        if fecha_fin_evento and datetime.now() < fecha_fin_evento:
            flash('El certificado estará disponible al finalizar el evento.', 'error')
            return redirect(url_for('buscar_certificados'))

    if requires_survey_completion(evento) and not skip_survey and not puede_editar and not evento.get('evento_padre', False):
        if not has_completed_survey_v2(participante['cedula'], codigo_evento):
            flash('Debe completar la encuesta antes de descargar el certificado.', 'error')
            return redirect(url_for('buscar_certificados'))

    # Check exam completion for LMS events (exento de requisitos de examen).
    # El personal autorizado del evento puede imprimir certificados anticipadamente.
    if evento.get('lms_activo') and not es_exento and not puede_editar:
        from app.plataforma import parse_qbank_config, mejor_resultado_examen, _id_str
        examenes = list(collection_eva.find({
            'codigo_evento': codigo_evento,
            'tipo': 'examen'
        }))
        examenes_sumativos = []
        for ex in examenes:
            qbank_config = ex.get('qbank_config', '')
            if qbank_config:
                _, _, _, formativo, _, _ = parse_qbank_config(qbank_config)
                if not formativo:
                    examenes_sumativos.append(ex)

        if examenes_sumativos:
            ids_sumativos = [_id_str(ex) for ex in examenes_sumativos]
            ordenes_sumativos = [ex.get('orden') for ex in examenes_sumativos]
            resultados = list(collection_exam_results.find({
                'codigo_evento': codigo_evento,
                'cedula_participante': participante['cedula'],
                '$or': [
                    {'examen_id': {'$in': ids_sumativos}},
                    {'examen_id': None, 'orden_examen': {'$in': ordenes_sumativos}},
                    {'examen_id': {'$exists': False}, 'orden_examen': {'$in': ordenes_sumativos}},
                ],
            }))
            for ex in examenes_sumativos:
                mejor = mejor_resultado_examen(resultados, ex)
                if not mejor or mejor.get('calificacion', 0) < 80:
                    flash('Debe aprobar todos los exámenes sumativos con puntaje ≥80% para descargar el certificado.', 'error')
                    return redirect(url_for('buscar_certificados'))

        # Tareas manuales: cuentan igual que las sumativas (>=80%).
        tareas_evento = list(collection_eva.find({
            'codigo_evento': codigo_evento,
            'tipo': 'tarea'
        }))
        if tareas_evento:
            ids_tareas = [_id_str(t) for t in tareas_evento]
            ordenes_tareas = [t.get('orden') for t in tareas_evento]
            entregas = list(collection_tarea_entregas.find({
                'codigo_evento': codigo_evento,
                'cedula_participante': participante['cedula'],
                '$or': [
                    {'tarea_id': {'$in': ids_tareas}},
                    {'tarea_id': None, 'orden_tarea': {'$in': ordenes_tareas}},
                    {'tarea_id': {'$exists': False}, 'orden_tarea': {'$in': ordenes_tareas}},
                ],
            }))
            for t in tareas_evento:
                tid = _id_str(t)
                ent = next(
                    (e for e in entregas
                     if e.get('tarea_id') and str(e.get('tarea_id')) == tid),
                    None,
                )
                if ent is None:
                    ent = next(
                        (e for e in entregas
                         if not e.get('tarea_id') and e.get('orden_tarea') == t.get('orden')),
                        None,
                    )
                if not ent or ent.get('calificacion') is None or ent.get('calificacion', 0) < 80:
                    flash('Debe aprobar todas las tareas calificables con puntaje ≥80% para descargar el certificado.', 'error')
                    return redirect(url_for('buscar_certificados'))

    ##afiche_path = f"static/assets/plantilla-certificado.pdf"
    afiche_path = evento.get('certificado')

    # Si el evento es hijo de un padre, usar la plantilla del padre
    if not afiche_path:
        evento_padre = collection_eventos.find_one({
            "evento_padre": True,
            "eventos_hijos": {"$in": [codigo_evento]}
        })
        if evento_padre:
            afiche_path = evento_padre.get('certificado')

    # Si no se ha subido el certificado del evento, devuelve error 404
    if not afiche_path:
        abort(404)

    # Llamar a la función para generar el PDF
    pdf_file = generar_pdf_participante(participante, afiche_path)

    return send_file(pdf_file)  # Enviar el archivo PDF al cliente para descarga

###
### Certificate Preview Route
###
@app.route('/preview-certificado/<codigo_evento>', methods=['GET'])
@login_required
def preview_certificado(codigo_evento):
    """
    Generate a certificate preview using sample participant data.
    
    Args:
        codigo_evento (str): The event code for which to generate preview
        
    Returns:
        PDF response: Certificate preview with sample data
    """
    # Validate that the event exists
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)  # Event not found

    # Graduación no lleva certificado: solo constancia de asistencia
    if es_evento_solo_constancia(evento):
        abort(404)

    # Validate that the user has permission to view this event
    # Check if user is admin, denadoi, event author, or a co-organizer
    es_admin = current_user.rol == 'administrador'
    es_denadoi = current_user.rol == 'denadoi'
    es_autor = (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por")))
    es_coorganizador = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": str(current_user.cedula),
        "rol": "coorganizador"
    }) is not None

    if not (es_admin or es_denadoi or es_autor or es_coorganizador):
        abort(403)  # Forbidden - user doesn't have permission to view this event

    # Validate that the event has a certificate template
    certificado_path = evento.get('certificado')
    if not certificado_path:
        abort(404)  # No certificate template found
    
    # Validate that the certificate template file exists on filesystem
    if not os.path.exists(certificado_path):
        abort(404)  # Certificate template file not found
    
    # Generate sample participant data
    sample_participant = create_sample_participant(codigo_evento)
    
    # Generate the preview certificate using existing logic
    try:
        pdf_file_path = generar_pdf_participante(sample_participant, certificado_path)
        
        # Read the PDF file content into memory
        with open(pdf_file_path, 'rb') as pdf_file:
            pdf_content = pdf_file.read()
        
        # Clean up the generated file immediately (no permanent files on server)
        if os.path.exists(pdf_file_path):
            os.remove(pdf_file_path)
        
        # Create a BytesIO object from the PDF content
        pdf_buffer = BytesIO(pdf_content)
        pdf_buffer.seek(0)
        
        # Return the PDF content as response with appropriate headers
        return send_file(
            pdf_buffer,
            mimetype='application/pdf',
            as_attachment=False,  # Display in browser, not download
            download_name=f'preview-certificado-{codigo_evento}.pdf'
        )
        
    except Exception as e:
        # Log the error and return 500
        print(f"Error generating certificate preview: {e}")
        abort(500)  # Internal server error

###
### Attendance Certificate Preview Route
###
@app.route('/preview-constancia/<codigo_evento>', methods=['GET'])
@login_required
def preview_constancia(codigo_evento):
    """
    Generate an attendance certificate preview using sample participant data.
    
    Args:
        codigo_evento (str): The event code for which to generate preview
        
    Returns:
        PDF response: Attendance certificate preview with sample data
    """
    # Validate that the event exists
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)  # Event not found
    
    # Validate that the user has permission to view this event
    # Check if user is admin, denadoi, event author, or a co-organizer
    es_admin = current_user.rol == 'administrador'
    es_denadoi = current_user.rol == 'denadoi'
    es_autor = (str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por")))
    es_coorganizador = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": str(current_user.cedula),
        "rol": "coorganizador"
    }) is not None
    
    if not (es_admin or es_denadoi or es_autor or es_coorganizador):
        abort(403)  # Forbidden - user doesn't have permission to view this event
    
    # Validate that the event has an attendance certificate template
    constancia_path = evento.get('constancia')
    if not constancia_path:
        abort(404)  # No attendance certificate template found
    
    # Validate that the attendance certificate template file exists on filesystem
    if not os.path.exists(constancia_path):
        abort(404)  # Attendance certificate template file not found
    
    # Generate sample participant data
    sample_participant = create_sample_participant(codigo_evento)
    
    # Generate the preview attendance certificate using existing logic
    try:
        pdf_buffer = generar_constancia_asistencia(sample_participant, constancia_path)
        
        # Return the PDF content as response with appropriate headers
        return send_file(
            pdf_buffer,
            mimetype='application/pdf',
            as_attachment=False,  # Display in browser, not download
            download_name=f'preview-constancia-{codigo_evento}.pdf'
        )
        
    except Exception as e:
        # Log the error and return 500
        log_event(f"Error generating attendance certificate preview for event {codigo_evento}: {e}")
        print(f"Error generating attendance certificate preview: {e}")
        abort(500)  # Internal server error

###
### Generación de constancia de asistencia
###
from io import BytesIO
from flask import send_file
from reportlab.lib.units import inch
from reportlab.lib.colors import HexColor
from reportlab.pdfgen import canvas
from pdfrw import PdfReader, PdfWriter, PageMerge
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_CENTER

def generar_constancia_asistencia(participante, afiche_path):
    # Crear un buffer en memoria para el PDF
    buffer = BytesIO()

    # Crear el PDF en memoria
    c = canvas.Canvas(buffer, pagesize=letter)

    # Obtener datos del evento y participante
    codigo_evento = participante['codigo_evento']
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    titulo_evento = evento.get('nombre', 'Título no disponible')
    unidad_evento = evento.get('unidad_ejecutora', 'Unidad ejecutora no disponible')
    modalidad_evento = evento.get('modalidad', 'Modalidad no disponible')
    carga_horaria_evento = evento.get('carga_horaria', '08')
    ue_evento = evento.get('unidad_ejecutora', 'Unidad ejecutora no disponible')
    es_graduacion = es_tipo_graduacion(evento.get('tipo', ''))

    # Get start and end datetimes, converting from string if needed
    fi_evento = evento.get('fecha_inicio')
    if isinstance(fi_evento, str):
        fi_evento = datetime.strptime(fi_evento, '%Y-%m-%d %H:%M:%S')
    
    ff_evento = evento.get('fecha_fin')
    if isinstance(ff_evento, str):
        ff_evento = datetime.strptime(ff_evento, '%Y-%m-%d %H:%M:%S')
    
    # Calcular la duración del evento en días
    duracion_evento_dias = (ff_evento.date() - fi_evento.date()).days + 1

    # Días de actividad programados: denominador y textos de asistencia.
    # El rango calendario puede incluir fines de semana o feriados sin
    # actividad, que no deben contar como días esperados.
    programados = obtener_dias_programados(evento, fi_evento, ff_evento)
    duracion_programada = len(programados)
    rango_programado = formatear_rango_programado(programados)
    
    # Format dates for display based on duration and same/different months
    if duracion_evento_dias == 1:
        # Single day event: "05 de septiembre de 2025"
        ff_formateada = ff_evento.strftime('%d de %B de %Y')
    elif fi_evento.month == ff_evento.month:
        # Same month: "05 al 06 de agosto de 2025"
        fi_formateada = fi_evento.strftime('%d')
        ff_formateada = f"{fi_formateada} al {ff_evento.strftime('%d')} de {ff_evento.strftime('%B de %Y')}"
    else:
        # Different months: "31 de agosto al 02 de septiembre de 2025"
        fi_formateada = fi_evento.strftime('%d de %B')
        ff_formateada = f"{fi_formateada} al {ff_evento.strftime('%d de %B de %Y')}"

    # Configurar fuentes y colores
    c.setFont("Helvetica", 14)
    c.setFillColor(HexColor('#002060'))  # Color azul oscuro

    page_width = letter[0]  # Ancho de la página
    page_height = letter[1]  # Alto de la página

    # Función para centrar texto
    def draw_centered_text(y_position, text, font="Helvetica", size=12):
        c.setFont(font, size)
        text_width = c.stringWidth(text, font, size)
        x_position = (page_width - text_width) / 2
        c.drawString(x_position, y_position, text)

    # Texto de la constancia
    draw_centered_text(7.0 * inch, "CONSTANCIA DE ASISTENCIA", font='Helvetica-Bold', size=18)

    # Configurar estilos para los párrafos
    styles = getSampleStyleSheet()
    style = styles['BodyText']
    style.fontSize = 12                     # Tamaño fuente
    style.leading = 24                      # Interlineado
    style.textColor = HexColor('#002060')   # Color de fuente
    estilo_centrado = ParagraphStyle(
        'ConstanciaCentrada', parent=style, alignment=TA_CENTER)

    # Texto de la constancia
    texto_constancia = (
        f"Se certifica la asistencia de <b>{participante['nombres']} {participante['apellidos']}</b>, "
        f"con cédula <b>{participante['cedula']}</b>, "
    )

    # Obtener todos los registros del participante para este evento
    # Graduación: acto único sin control de asistencia por días; su texto
    # reemplaza al académico más abajo, sin consultar registros.
    todos_registros = [] if es_graduacion else list(collection_participantes.find({
        "cedula": participante['cedula'],
        "codigo_evento": codigo_evento,
        "rol": "participante"
    }))

    # Filtrar solo los registros que estén dentro del rango de fechas del evento
    registros_validos = []
    for registro in todos_registros:
        if registro.get('indice_registro'):
            try:
                fecha_registro = datetime.strptime(registro['indice_registro'], '%Y%m%d').date()
                # Verificar si la fecha de registro está dentro del rango del evento
                if fi_evento.date() <= fecha_registro <= ff_evento.date():
                    registros_validos.append(registro)
            except (ValueError, TypeError):
                # Si hay error al parsear la fecha, ignorar este registro
                continue

    # Días distintos asistidos que además eran días programados.
    fechas_asistidas = sorted({
        datetime.strptime(registro['indice_registro'], '%Y%m%d').date()
        for registro in registros_validos
    })
    # Efectivos: programados asistidos; si hay registros pero ninguno
    # programado, los días reales asistidos (nunca "sin registros").
    asistidos_programados = dias_efectivos_asistencia(fechas_asistidas, programados)

    # Horas de la constancia: en eventos con LMS se refleja la carga horaria
    # total de la actividad; en el resto se prorratea por días de asistencia
    # sobre los días programados.
    horas_asistencia, prorrateado = calcular_horas_certificado(
        evento, carga_horaria_evento, len(asistidos_programados), duracion_programada,
        dias_programados_asistidos=len(
            dias_asistidos_programados(fechas_asistidas, programados))
    )
    rango_mostrar = rango_programado or ff_formateada

    # Lógica mejorada para manejar asistencia parcial vs completa
    if not prorrateado:
        # Actividad de un solo día, sin registros de asistencia o con LMS:
        # se informa la carga horaria total de la actividad.
        if duracion_programada == 1:
            texto_constancia += (
                f"en el evento <b>'{titulo_evento}'</b>, realizado en modalidad "
                f"<b>{modalidad_evento.lower()}</b> y organizado por la unidad ejecutora <b>'{ue_evento}'</b>, "
                f"el {rango_mostrar} con una duración de {horas_asistencia} horas académicas."
            )
        else:
            texto_constancia += (
                f"en el evento <b>'{titulo_evento}'</b>, realizado en modalidad "
                f"<b>{modalidad_evento.lower()}</b> y organizado por la unidad ejecutora <b>'{ue_evento}'</b>, "
                f"del {rango_mostrar} con una duración de {horas_asistencia} horas académicas."
            )
    elif len(asistidos_programados) == 1:
        # Solo asistió a un día programado
        fecha_asistencia_formateada = asistidos_programados[0].strftime('%d de %B de %Y')

        texto_constancia += (
            f"por su participación el día <b>{fecha_asistencia_formateada}</b> "
            f"en el evento <b>'{titulo_evento}'</b>, realizado en modalidad "
            f"<b>{modalidad_evento.lower()}</b> y organizado por la unidad ejecutora <b>'{ue_evento}'</b>, "
            f"programado del {rango_mostrar}. "
            f"Horas de asistencia: <b>{horas_asistencia} horas académicas</b>."
        )
    else:
        # Múltiples días programados asistidos (sin fines de semana ni
        # feriados sin actividad, que no cuentan como ausencias)
        dias_asistencia = [d.strftime('%d de %B de %Y') for d in asistidos_programados]

        if asistencia_completa(programados, fechas_asistidas):
            # Asistió a todos los días programados del evento
            texto_constancia += (
                f"por su participación completa "
                f"en el evento <b>'{titulo_evento}'</b>, realizado en modalidad "
                f"<b>{modalidad_evento.lower()}</b> y organizado por la unidad ejecutora <b>'{ue_evento}'</b>, "
                f"del {rango_mostrar} con una duración de {horas_asistencia} horas académicas."
            )
        else:
            # Asistió parcialmente
            if len(dias_asistencia) == 1:
                dias_texto = dias_asistencia[0]
            elif len(dias_asistencia) == 2:
                dias_texto = f"{dias_asistencia[0]} y {dias_asistencia[1]}"
            else:
                dias_texto = ', '.join(dias_asistencia[:-1]) + f" y {dias_asistencia[-1]}"

            texto_constancia += (
                f"por su participación los días <b>{dias_texto}</b> "
                f"en el evento <b>'{titulo_evento}'</b>, realizado en modalidad "
                f"<b>{modalidad_evento.lower()}</b> y organizado por la unidad ejecutora <b>'{ue_evento}'</b>, "
                f"programado del {rango_mostrar}. "
                f"Horas de asistencia: <b>{horas_asistencia} horas académicas</b>."
            )

    # Graduación usa su texto dictado; el resto conserva el texto académico
    # por asistencia construido arriba.
    if es_graduacion:
        parrafos_constancia = construir_parrafos_constancia_graduacion(
            participante, evento, ff_formateada)
    else:
        parrafos_constancia = [(texto_constancia, False)]

    # Crear los párrafos en el mismo espacio de escritura de siempre
    constancia_paragraphs = [
        Paragraph(texto, estilo_centrado if centrado else style)
        for texto, centrado in parrafos_constancia
    ]

    # Texto de validación digital
    texto_validacion = (
        "La presente constancia es de carácter digital y puede validarse utilizando el código único suministrado: "
        f"<b>{participante['nanoid']}</b> en la plataforma CertiCSS del Departamento Nacional de Docencia e Investigación: <u>www.docenciamedica.org</u>."
    )

    # Crear otro párrafo
    validacion_paragraph = Paragraph(texto_validacion, style)

    # Texto de cumplimiento normativo
    texto_reglamento = (
        "Sirva la presente para cumplir con lo establecido en el Reglamento Interno de nuestra institución."
    )

    # Crear un tercer párrafo
    reglamento_paragraph = Paragraph(texto_reglamento, style)

    # Crear un elemento Flowable para el PDF
    story = [
        *constancia_paragraphs,
        validacion_paragraph,
        reglamento_paragraph
    ]

    # Configurar el PDF para usar los párrafos
    # Sin embargo, para mantener el control sobre la posición, no usaremos SimpleDocTemplate directamente.
    # En su lugar, dibujaremos los párrafos manualmente en el canvas.

    # Dibujar los párrafos manualmente
    from reportlab.platypus import FrameBreak, Frame
    frame = Frame(1 * inch, 6.5 * inch, 7 * inch, 2 * inch, showBoundary=0)  # Ajusta las dimensiones según sea necesario

    # Agregar los párrafos al frame
    # Sin embargo, para mantener el control total, usaremos canvas para dibujar los párrafos en posiciones específicas.

    # Posicionar manualmente los párrafos
    margin_left = 1.25 * inch  # Margen izquierdo
    y_position = 6.5 * inch  # Posición Y inicial

    # Dibujar los párrafos en el canvas
    for paragraph in story:
        w, h = paragraph.wrapOn(c, 6 * inch, 2 * inch)  # Ajusta el ancho según sea necesario
        paragraph.drawOn(c, margin_left, y_position - h)
        y_position -= h + 0.2 * inch  # Espacio entre párrafos

    # Finalizar el PDF
    c.save()

    # Leer el PDF de fondo (plantilla)
    background_pdf = PdfReader(afiche_path)
    buffer.seek(0)
    new_pdf = PdfReader(buffer)

    # Combinar el PDF generado con la plantilla
    writer = PdfWriter()
    for page in range(len(background_pdf.pages)):
        background_page = background_pdf.pages[page]
        new_page = new_pdf.pages[0] if page < len(new_pdf.pages) else None

        if new_page:
            PageMerge(background_page).add(new_page).render()

        writer.addPage(background_page)

    # Guardar el PDF combinado en un buffer en memoria
    output_buffer = BytesIO()
    writer.write(output_buffer)
    output_buffer.seek(0)

    return output_buffer

@app.route('/constancia/<nanoid>', methods=['GET'])
def descargar_constancia(nanoid):
    # Buscar el participante en la base de datos usando el nanoid
    participante = collection_participantes.find_one({"nanoid": nanoid})

    if not participante:
        abort(404)  # Si no se encuentra el participante

    # Obtener el evento asociado al participante
    codigo_evento = participante['codigo_evento']
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    if not evento:
        abort(404)  # Si no se encuentra el evento

    if evento.get('evento_padre', False):
        abort(404)

    # Bloqueo por fecha y hora de finalización del evento (solo eventos regulares).
    # Los eventos de "registro abierto" no se bloquean por tiempo.
    # Los administradores autenticados pueden descargar antes de la hora final.
    es_admin = current_user.is_authenticated and getattr(current_user, 'rol', None) in ['administrador', 'denadoi']
    if not evento.get('registro_abierto', False) and not es_admin:
        fecha_fin_evento = parse_event_date(evento.get('fecha_fin', None))
        if evento.get('evento_padre') and evento.get('eventos_hijos'):
            eventos_hijos = list(collection_eventos.find({
                "codigo": {"$in": evento.get('eventos_hijos', [])}
            }).sort("fecha_inicio", -1))
            if eventos_hijos:
                fecha_fin_evento = parse_event_date(eventos_hijos[0].get('fecha_fin', None))
        if fecha_fin_evento and datetime.now() < fecha_fin_evento:
            flash('La constancia estará disponible al finalizar el evento.', 'error')
            return redirect(url_for('buscar_certificados'))

    # Determinar la ruta de la plantilla usando el algoritmo de selección
    afiche_path = determine_template_path(evento)

    # Llamar a la función para generar el PDF en memoria
    pdf_buffer = generar_constancia_asistencia(participante, afiche_path)

    # Enviar el PDF al cliente para descarga
    return send_file(pdf_buffer, as_attachment=True, download_name=f"constancia_{participante['nanoid']}.pdf", mimetype='application/pdf')

###
### Sistema de logs centralizado
###
# Importar función de logging desde el módulo centralizado
from app.logs import log_event

###
### Obtener IP
###
from flask import request
def get_client_ip():
    """
    Obtiene la dirección IP del cliente.
    """
    if request.headers.get('X-Forwarded-For'):
        # Si la aplicación está detrás de un proxy
        return request.headers.get('X-Forwarded-For').split(',')[0]
    else:
        # Si no hay proxy, usar la IP directa
        return request.remote_addr

###
### Importaciones de app y blueprints
###

### Logs
from app.logs import logs_blueprint
app.register_blueprint(logs_blueprint)

### Herramientas
from app.herramientas import herramientas_bp
app.register_blueprint(herramientas_bp)

### Asistencia dinámica
from app.asistencia import asistencia_bp
app.register_blueprint(asistencia_bp)

### Exportar eventos
from app.exportar import exportar_bp
app.register_blueprint(exportar_bp)

### Importar eventos
from app.importar import importar_bp
app.register_blueprint(importar_bp)

### Plataforma LMS
from app.plataforma import plataforma_bp
app.register_blueprint(plataforma_bp)

### Búsqueda avanzada y normalizador
from app.normalizador import normalizador_bp
app.register_blueprint(normalizador_bp)

### Catálogo por regiones
from app.regiones import regiones_bp
app.register_blueprint(regiones_bp)

### Catálogo por unidades ejecutoras
from app.unidades import unidades_bp
app.register_blueprint(unidades_bp)

### Catálogo de eventos
from app.catalogo import catalogo_bp
app.register_blueprint(catalogo_bp)

### Acerca de
from app.creditos import creditos_bp
app.register_blueprint(creditos_bp)

### Nube personal
from app.nube import nube_bp
app.register_blueprint(nube_bp)

### Mensajería interna
from app.mensajeria import mensajeria_bp
app.register_blueprint(mensajeria_bp)

### Opciones globales
from app.opciones import opciones_bp
app.register_blueprint(opciones_bp)

### Usuarios
from app.usuarios import usuarios_bp, init_usuarios_module
init_usuarios_module(collection_usuarios, collection_participantes, collection_eventos, collection_unidades, app.config, log_event)
app.register_blueprint(usuarios_bp)

### Posters
from app.posters import posters_bp
app.register_blueprint(posters_bp)

### Certificados externos
from app.certificados_externos import certificados_externos_bp
app.register_blueprint(certificados_externos_bp)

### Votaciones tipo Mentimeter
from app.votacion import votacion_bp
from app.votacion.services import init_votacion_services
init_votacion_services(db)
app.register_blueprint(votacion_bp)

### Publicaciones
from app.publicaciones import publicaciones_bp
from app.publicaciones.services import init_publicaciones_services
init_publicaciones_services(db)
app.register_blueprint(publicaciones_bp)

### Agenda interna del tablero
from app.agenda import agenda_bp, init_agenda_services
init_agenda_services(collection_eventos, db['convocatorias'], collection_usuarios, collection_unidades, db['reuniones_internas'])
app.register_blueprint(agenda_bp)

### Correcciones públicas de nombre/apellidos
from app.correcciones import correcciones_bp, init_correcciones_services
init_correcciones_services(collection_participantes, db['solicitudes_correccion'])
app.register_blueprint(correcciones_bp)

import matplotlib
matplotlib.use('Agg')  # Configurar matplotlib para usar backend no interactivo
import matplotlib.pyplot as plt
import seaborn as sns
from matplotlib.figure import Figure
from matplotlib.backends.backend_agg import FigureCanvasAgg as FigureCanvas
import numpy as np
import pandas as pd
import io
import base64

###
### Carga de plugins
### 
from app.plugin_api import PluginAPI
import importlib
import pkgutil
import plugins

plugin_api = PluginAPI(app)

def load_plugins():
    for finder, name, ispkg in pkgutil.iter_modules(plugins.__path__):
        module_path = f"plugins.{name}.plugin"
        module = importlib.import_module(module_path)

        if hasattr(module, "init_plugin"):
            module.init_plugin(plugin_api)

load_plugins()

###
### robots.txt
###
@app.route("/robots.txt")
def robots():
    from app.seo import contenido_robots
    respuesta = app.make_response(
        contenido_robots(app.config.get('BASE_URL') or BASE_URL))
    respuesta.headers['Content-Type'] = 'text/plain; charset=utf-8'
    return respuesta

###
### Errores
###
@app.errorhandler(404)
def page_not_found(e):
    return render_template('404.html'), 404

@app.errorhandler(401)
def unauthorized_error(e):
    return render_template('401.html'), 401

@app.errorhandler(403)
def forbidden_error(e):
    return render_template('403.html'), 403

if __name__ == '__main__':
    app.run(host=app.config['HOST'], port=app.config['PORT'])
