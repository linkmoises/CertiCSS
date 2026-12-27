###
###
### Este archivo contiene funciones relacionadas con la gestión de pósters
### de concursos de investigación en CertiCSS.
###
###
from flask import Blueprint, request, render_template, redirect, url_for, flash, session, abort, send_from_directory, send_file, Response, current_app
from flask_login import login_required, current_user
from bson.objectid import ObjectId
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, timedelta
from PIL import Image
from functools import wraps
import os
import hashlib
import base64
from io import BytesIO

# Crear el blueprint para pósters
posters_bp = Blueprint('posters', __name__)

# Importar las colecciones de MongoDB desde el módulo principal
from app import (
    collection_eventos,
    collection_participantes, 
    collection_posters,
    collection_evaluaciones_poster
)
from app.logs import log_event

###
### Helper functions extracted from app.py
###

def get_poster_file_url(archivo_poster, codigo_evento):
    """Obtiene la URL correcta del archivo del póster, compatible con formatos antiguos y nuevos."""
    if not archivo_poster:
        return None
    
    # Formato nuevo (temporal): posters/{nanoid}_{filename}
    if archivo_poster.startswith('posters/'):
        return f"uploads/{archivo_poster}"
    
    # Formato original: {codigo_evento}_poster_{numero:02d}.pdf
    # Se guarda en: uploads/{codigo_evento}/posters/{codigo_evento}_poster_{numero:02d}.pdf
    if archivo_poster.startswith(f"{codigo_evento}_poster_"):
        return f"uploads/{codigo_evento}/posters/{archivo_poster}"
    
    # Formato con carpeta completa: {codigo_evento}/posters/{codigo_evento}_poster_{numero:02d}.pdf
    if archivo_poster.startswith(f"{codigo_evento}/"):
        return f"uploads/{archivo_poster}"
    
    # Si no coincide con ningún formato conocido, intentar formato original
    return f"uploads/{codigo_evento}/posters/{archivo_poster}"


def _ruta_archivo_poster(archivo_poster, codigo_evento):
    """Resuelve la ruta en disco del archivo de un póster, compatible con formatos antiguos y nuevos."""
    if not archivo_poster:
        return None

    upload_folder = current_app.config['UPLOAD_FOLDER']

    # Formato nuevo (temporal): posters/{nanoid}_{filename}
    if archivo_poster.startswith('posters/'):
        return os.path.join(upload_folder, archivo_poster)

    # Formato con carpeta completa: {codigo_evento}/posters/{...}
    if archivo_poster.startswith(f"{codigo_evento}/"):
        return os.path.join(upload_folder, archivo_poster)

    # Formato original (y desconocido): uploads/{codigo_evento}/posters/{archivo}
    return os.path.join(upload_folder, codigo_evento, 'posters', archivo_poster)


# Roles del concurso que se excluyen entre sí: una misma persona no puede ser
# jurado y concursante en el mismo evento.
ROLES_EXCLUYENTES = {
    'presentador_poster': 'jurado_poster',
    'jurado_poster': 'presentador_poster',
}

# Longitud mínima aceptada al restablecer una contraseña del concurso.
LONGITUD_MINIMA_CONTRASENA = 6

# Rúbrica publicada en static/resources/rubricas-evaluacion.pdf y
# manual-participante.pdf: Contenido 60%, Presentación visual 20% y
# Presentación oral 20%. Los pesos son fijos y no se configuran por evento.
PESO_CONTENIDO = 0.6
PESO_VISUAL = 0.2
PESO_ORAL = 0.2

CRITERIOS_CONTENIDO = (
    'introduccion_objetivos',
    'metodologia',
    'resultados',
    'conclusiones',
)
CRITERIOS_VISUAL = ('diseno_organizacion', 'imagenes_graficos')
CRITERIOS_ORAL = ('claridad_comunicacion', 'dominio_tema')
CRITERIOS_PUNTUACION = CRITERIOS_CONTENIDO + CRITERIOS_VISUAL + CRITERIOS_ORAL

PUNTUACION_MINIMA = 1
PUNTUACION_MAXIMA = 10


def validar_puntuaciones(datos):
    """
    Valida las puntuaciones de una evaluación.

    Cada criterio es obligatorio, entero y debe estar entre 1 y 10. Devuelve
    (valores, None) si todo es correcto, o (None, mensaje) si hay un error.
    """
    valores = {}

    for criterio in CRITERIOS_PUNTUACION:
        crudo = datos.get(criterio)
        if crudo is None or (isinstance(crudo, str) and not crudo.strip()):
            return None, 'Debe calificar todos los criterios antes de guardar.'

        try:
            valor = int(crudo)
        except (TypeError, ValueError):
            return None, 'Las puntuaciones deben ser números enteros entre 1 y 10.'

        if valor < PUNTUACION_MINIMA or valor > PUNTUACION_MAXIMA:
            return None, (f'Las puntuaciones deben estar entre {PUNTUACION_MINIMA} y '
                          f'{PUNTUACION_MAXIMA}. Revise los criterios.')

        valores[criterio] = valor

    return valores, None


def componentes_ponderados(valores):
    """
    Devuelve (contenido, visual, oral) ya ponderados por la rúbrica publicada:
    contenido sobre 6.0, visual y oral sobre 2.0. Los tres suman la puntuación
    final sobre 10.
    """
    contenido = sum(valores[c] for c in CRITERIOS_CONTENIDO) / len(CRITERIOS_CONTENIDO)
    visual = sum(valores[c] for c in CRITERIOS_VISUAL) / len(CRITERIOS_VISUAL)
    oral = sum(valores[c] for c in CRITERIOS_ORAL) / len(CRITERIOS_ORAL)

    return (PESO_CONTENIDO * contenido,
            PESO_VISUAL * visual,
            PESO_ORAL * oral)


def calcular_puntuacion_final(valores):
    """
    Calcula la puntuación final (escala 1-10) con la rúbrica publicada:
    Contenido 60%, Presentación visual 20% y Presentación oral 20%.
    """
    return sum(componentes_ponderados(valores))


def _valores_de_evaluacion(evaluacion):
    """Extrae los ocho criterios de un documento de evaluación, o None."""
    if not all(criterio in evaluacion for criterio in CRITERIOS_PUNTUACION):
        return None

    try:
        return {criterio: int(evaluacion[criterio]) for criterio in CRITERIOS_PUNTUACION}
    except (TypeError, ValueError):
        return None


def puntuacion_de_evaluacion(evaluacion):
    """
    Devuelve la puntuación final de una evaluación.

    Los documentos guardan los criterios crudos, así que se recalcula con la
    rúbrica vigente: las evaluaciones guardadas con la fórmula anterior quedan
    corregidas sin reescribir la base. Si faltan los criterios (documentos muy
    antiguos), se usa el valor almacenado.
    """
    valores = _valores_de_evaluacion(evaluacion)
    if valores is None:
        return evaluacion.get('puntuacion_final', 0)

    return calcular_puntuacion_final(valores)


def recalcular_puntuaciones(evaluaciones):
    """
    Recalcula en memoria la puntuación final y los aportes por bloque de cada
    evaluación con la rúbrica vigente. No escribe en la base: las evaluaciones
    guardadas con la fórmula anterior se muestran ya corregidas.
    """
    for evaluacion in evaluaciones:
        valores = _valores_de_evaluacion(evaluacion)
        if valores is None:
            continue

        contenido, visual, oral = componentes_ponderados(valores)
        evaluacion['contenido_score'] = contenido
        evaluacion['presentacion_visual_score'] = visual
        evaluacion['presentacion_oral_score'] = oral
        evaluacion['puntuacion_final'] = contenido + visual + oral

    return evaluaciones


def buscar_conflicto_rol(coleccion, codigo_evento, cedula, rol_solicitado):
    """
    Devuelve el rol en conflicto si la cédula ya está registrada con el rol
    opuesto en el mismo evento. Devuelve None si no hay conflicto.
    """
    rol_opuesto = ROLES_EXCLUYENTES.get(rol_solicitado)
    if not rol_opuesto:
        return None

    conflicto = coleccion.find_one({
        'cedula': cedula,
        'codigo_evento': codigo_evento,
        'rol': rol_opuesto
    })

    return rol_opuesto if conflicto else None


def validar_confirmacion_contrasena(contrasena, confirmacion):
    """
    Verifica que la contraseña y su confirmación coincidan.
    Devuelve el mensaje de error a mostrar, o None si son iguales.
    """
    if (contrasena or '') != (confirmacion or ''):
        return 'Las contraseñas no coinciden. Verifíquelas e intente nuevamente.'
    return None


def validar_nueva_contrasena(contrasena, confirmacion):
    """
    Verifica una contraseña nueva: debe coincidir con su confirmación y tener
    la longitud mínima. Devuelve el mensaje de error, o None si es válida.
    """
    error_confirmacion = validar_confirmacion_contrasena(contrasena, confirmacion)
    if error_confirmacion:
        return error_confirmacion

    if len(contrasena or '') < LONGITUD_MINIMA_CONTRASENA:
        return f'La contraseña debe tener al menos {LONGITUD_MINIMA_CONTRASENA} caracteres.'

    return None


def puede_gestionar_concurso(evento, codigo_evento, usuario, participantes):
    """
    Indica si el usuario puede gestionar el concurso de pósters del evento.
    Mismos permisos que la gestión del evento: administrador, DENADOI, creador,
    organizador o coorganizador.
    """
    rol = getattr(usuario, 'rol', None)
    if rol in ('administrador', 'denadoi'):
        return True

    if (str(getattr(usuario, 'id', '')) == str(evento.get('autor')) or str(getattr(usuario, 'id', '')) == str(evento.get('creado_por'))):
        return True

    cedula_usuario = str(getattr(usuario, 'cedula', '') or '').strip()
    if not cedula_usuario:
        return False

    return participantes.find_one({
        'codigo_evento': codigo_evento,
        'cedula': cedula_usuario,
        'rol': {'$in': ['organizador', 'coorganizador']},
    }) is not None


def estado_evaluacion(posters, jurados, evaluaciones):
    """
    Describe el avance del concurso contra la matriz completa: cada jurado debe
    haber evaluado cada póster. Solo entonces la evaluación está completa.

    Devuelve un dict con total_posters, total_jurados, esperadas, realizadas,
    faltantes y completa.
    """
    nanoids = {p.get('nanoid') for p in posters if p.get('nanoid')}
    cedulas = {j.get('cedula') for j in jurados if j.get('cedula')}

    esperadas = len(nanoids) * len(cedulas)
    combinaciones = {(n, c) for n in nanoids for c in cedulas}
    realizadas = {
        (e.get('nanoid_poster'), e.get('cedula_jurado'))
        for e in evaluaciones
    } & combinaciones

    return {
        'total_posters': len(nanoids),
        'total_jurados': len(cedulas),
        'esperadas': esperadas,
        'realizadas': len(realizadas),
        'faltantes': esperadas - len(realizadas),
        'completa': bool(esperadas) and len(realizadas) == esperadas,
    }


def resultados_visibles(evento, estado):
    """
    Indica si los resultados pueden mostrarse públicamente: cuando la
    evaluación está completa o cuando los responsables del evento publicaron
    los resultados de forma forzada.
    """
    return bool(estado.get('completa')) or bool(evento.get('resultados_publicados'))


def validar_ubicacion(region, unidad, perfil_profesional):
    """
    Valida los campos de ubicación normalizada del registro del concurso.
    Devuelve el mensaje de error a mostrar, o None si están completos.
    """
    if not str(region or '').strip():
        return 'Debe seleccionar la región.'
    if not str(unidad or '').strip():
        return 'Debe seleccionar la unidad ejecutora.'
    if not str(perfil_profesional or '').strip():
        return 'Debe seleccionar el perfil profesional.'
    return None


def regiones_para_formulario():
    """
    Regiones con sus unidades ejecutoras activas, para los formularios del
    concurso. Se arma aquí y se pasa explícito a la plantilla.
    """
    from app.unidades_data import unidades_por_region, REGION_LABEL

    regiones = []
    for clave, unidades in unidades_por_region().items():
        regiones.append({
            'clave': clave,
            'nombre': REGION_LABEL.get(clave, clave),
            'unidades': list(unidades),
        })
    return regiones


def get_judge_session(codigo_evento, cedula_jurado):
    """
    Crea una sesión simulada para un jurado, permitiendo al administrador actuar en su nombre.
    """
    # Obtener datos del jurado
    jurado = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "rol": "jurado_poster",
        "cedula": cedula_jurado
    })
    
    if not jurado:
        return None
        
    # Crear sesión simulada
    session['jurado_logged_in'] = True
    session['jurado_cedula'] = jurado['cedula']
    session['jurado_nombres'] = jurado['nombres']


# Import helper functions
from app.helpers import generate_nanoid, allowed_file
from app.participantes_pdf import etiqueta_perfil
from app.auth import token_required, generate_csrf_token, validate_csrf_token, get_client_ip, check_ip_blocked, record_failed_ip_attempt
from app.usuarios import roles_required


###
### Registro de presentadores de póster
###
@posters_bp.route('/registrar_poster/<codigo_evento>', methods=['GET', 'POST'])
def registrar_poster(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    
    if evento is None:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        flash('El concurso de póster no está habilitado para este evento.', 'error')
        return redirect(url_for('home'))
    
    if evento.get('estado_evento') == 'cerrado':
        return render_template('registrar_poster.html',
            evento_cerrado=True,
            nombre_evento=evento['nombre'],
            afiche_url=url_for('static', filename='uploads/' + evento['afiche_750'].split('/')[-1])
        )
    
    if request.method == 'POST':
        nombres = request.form.get('nombres', '').strip()
        apellidos = request.form.get('apellidos', '').strip()
        cedula = request.form.get('cedula', '').strip()
        email = request.form.get('email', '').strip()
        telefono = request.form.get('telefono', '').strip()
        region = request.form.get('region', '').strip()
        unidad = request.form.get('unidad', '').strip()
        perfil_profesional = request.form.get('perfil_profesional', '').strip()
        # Obtener múltiples títulos de pósters
        titulos_posters = [t.strip() for t in request.form.getlist('titulo_poster[]') if t.strip()]
        # Obtener múltiples archivos de pósters
        archivos_posters = request.files.getlist('archivo_poster[]')
        passphrase = request.form.get('passphrase', '').strip()
        passphrase_confirmacion = request.form.get('passphrase_confirmacion', '').strip()
        
        # Validaciones básicas
        if not all([nombres, apellidos, cedula, email, passphrase]):
            flash('Todos los campos obligatorios deben ser completados.', 'error')
            return render_template('registrar_poster.html', evento=evento, regiones_concurso=regiones_para_formulario())
        
        error_confirmacion = validar_confirmacion_contrasena(passphrase, passphrase_confirmacion)
        if error_confirmacion:
            flash(error_confirmacion, 'error')
            return render_template('registrar_poster.html', evento=evento, regiones_concurso=regiones_para_formulario())
        
        error_ubicacion = validar_ubicacion(region, unidad, perfil_profesional)
        if error_ubicacion:
            flash(error_ubicacion, 'error')
            return render_template('registrar_poster.html', evento=evento,
                                   regiones_concurso=regiones_para_formulario())
        
        # Un jurado no puede registrarse como concursante en el mismo evento
        if buscar_conflicto_rol(collection_participantes, codigo_evento, cedula, 'presentador_poster'):
            flash('Esta cédula ya está registrada como jurado en este evento. '
                  'Una persona no puede ser jurado y concursante a la vez.', 'error')
            return render_template('registrar_poster.html', evento=evento, regiones_concurso=regiones_para_formulario())
        
        if not titulos_posters:
            flash('Debe registrar al menos un póster con título.', 'error')
            return render_template('registrar_poster.html', evento=evento, regiones_concurso=regiones_para_formulario())
        
        if len(archivos_posters) != len(titulos_posters):
            flash('Cada póster debe tener un título y un archivo asociado.', 'error')
            return render_template('registrar_poster.html', evento=evento, regiones_concurso=regiones_para_formulario())
        
        # Verificar si el participante ya existe
        participante_existente = collection_participantes.find_one({
            "cedula": cedula,
            "codigo_evento": codigo_evento,
            "rol": "presentador_poster"
        })
        
        # Si el participante no existe, crearlo
        if not participante_existente:
            # Generar nanoid para el participante
            nanoid_participante = generate_nanoid(cedula, codigo_evento, "presentador_poster")
            # Insertar en participantes
            participante_id = collection_participantes.insert_one({
                'nombres': nombres,
                'apellidos': apellidos,
                'cedula': cedula,
                'email': email,
                'telefono': telefono,
                'institucion': unidad,
                'rol': 'presentador_poster',
                'perfil': perfil_profesional,
                'region': region,
                'unidad': unidad,
                'codigo_evento': codigo_evento,
                'nanoid': nanoid_participante,
                'timestamp': datetime.now()
            }).inserted_id
        else:
            # Usar el ID del participante existente
            participante_id = participante_existente['_id']
        
        # Contar pósters existentes para generar número progresivo
        count_posters = collection_posters.count_documents({"codigo_evento": codigo_evento})
        
        # Procesar cada póster
        posters_registrados = 0
        for idx, (titulo_poster, archivo) in enumerate(zip(titulos_posters, archivos_posters)):
            # Validar que el archivo existe y es válido
            if not archivo or not archivo.filename:
                flash(f'El póster "{titulo_poster}" no tiene un archivo asociado.', 'error')
                continue
            
            if not allowed_file(archivo.filename):
                flash(f'El archivo del póster "{titulo_poster}" no tiene un formato válido.', 'error')
                continue
            
            # Generar nanoid único para cada póster
            nanoid = generate_nanoid(cedula, codigo_evento, f"{titulo_poster}_{idx}")
            numero_poster = count_posters + idx + 1
            
            # Preparar datos del póster
            poster_data = {
                'participante_id': participante_id,
                'nombres': nombres,
                'apellidos': apellidos,
                'cedula': cedula,
                'email': email,
                'telefono': telefono,
                'institucion': unidad,
                'perfil': perfil_profesional,
                'region': region,
                'unidad': unidad,
                'titulo_poster': titulo_poster,
                'passphrase': generate_password_hash(passphrase),
                'codigo_evento': codigo_evento,
                'nanoid': nanoid,
                'numero_poster': numero_poster,
                'archivo_poster': None,
                'timestamp': datetime.now(),
                'estado': 'pendiente'  # pendiente, aprobado, rechazado
            }
            
            # Guardar el archivo con formato original: <codigo_evento>_poster_nn.pdf
            extension = os.path.splitext(archivo.filename)[1].lower()
            nombre_archivo = f"{codigo_evento}_poster_{numero_poster:02d}{extension}"
            carpeta_posters = os.path.join(current_app.config['UPLOAD_FOLDER'], codigo_evento, 'posters')
            os.makedirs(carpeta_posters, exist_ok=True)
            filepath = os.path.join(carpeta_posters, nombre_archivo)
            archivo.save(filepath)
            poster_data['archivo_poster'] = nombre_archivo
            
            # Insertar el póster
            collection_posters.insert_one(poster_data)
            posters_registrados += 1
        
        if posters_registrados > 0:
            if posters_registrados == 1:
                flash('¡Póster registrado exitosamente!', 'success')
            else:
                flash(f'¡{posters_registrados} pósters registrados exitosamente!', 'success')
            return redirect(url_for('posters.poster_login', codigo_evento=codigo_evento))
        else:
            flash('No se pudo registrar ningún póster. Por favor, verifique los archivos.', 'error')
            return render_template('registrar_poster.html', evento=evento, regiones_concurso=regiones_para_formulario())
    
    return render_template('registrar_poster.html', evento=evento, regiones_concurso=regiones_para_formulario())


###
### Login para presentadores de póster
###
@posters_bp.route('/concurso_login/<codigo_evento>', methods=['GET', 'POST'])
def poster_login(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    
    if evento is None:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        flash('El concurso de póster no está habilitado para este evento.', 'error')
        return redirect(url_for('home'))
    
    if request.method == 'POST':
        if not validate_csrf_token(request.form.get('csrf_token', '')):
            flash('Sesión inválida. Intente nuevamente.', 'error')
            return render_template('poster_login.html', evento=evento, csrf_token=generate_csrf_token())

        ip_address = get_client_ip()
        is_ip_blocked, _ = check_ip_blocked(ip_address)
        if is_ip_blocked:
            flash('Demasiados intentos desde esta dirección IP. Intente más tarde.', 'error')
            return render_template('poster_login.html', evento=evento, csrf_token=generate_csrf_token())

        cedula = request.form.get('cedula', '').strip()
        passphrase = request.form.get('passphrase', '').strip()
        
        poster = collection_posters.find_one({
            "cedula": cedula,
            "codigo_evento": codigo_evento
        })
        
        if poster and check_password_hash(poster['passphrase'], passphrase):
            session['poster_user'] = {
                'cedula': cedula,
                'codigo_evento': codigo_evento,
                'nanoid': poster['nanoid']
            }
            return redirect(url_for('posters.editar_poster', codigo_evento=codigo_evento))
        else:
            record_failed_ip_attempt(ip_address)
            flash('Cédula o contraseña incorrectos.', 'error')
    
    return render_template('poster_login.html', evento=evento, csrf_token=generate_csrf_token())


###
### Cerrar sesión de póster/jurado
###
@posters_bp.route('/concurso_logout/<codigo_evento>')
def poster_logout(codigo_evento):
    # Verificar si es un administrador suplantando ANTES de borrar la sesión
    is_admin_impersonating = session.get('admin_impersonating', False)
    
    # Limpiar todas las variables de sesión relacionadas con jurados
    session.pop('poster_user', None)
    session.pop('jurado_user', None)
    session.pop('jurado_logged_in', None)
    session.pop('jurado_cedula', None)
    session.pop('jurado_nombres', None)
    session.pop('jurado_apellidos', None)
    session.pop('jurado_email', None)
    session.pop('admin_impersonating', None)
    
    # Redirigir a la página de administración de pósters si venimos de ahí
    if is_admin_impersonating:
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))
        
    # Si no, redirigir a la página de información del concurso
    return redirect(url_for('posters.info_concurso_poster', codigo_evento=codigo_evento))


###
### Editar póster
###
@posters_bp.route('/editar_poster/<codigo_evento>', methods=['GET', 'POST'])
def editar_poster(codigo_evento):
    if 'poster_user' not in session or session['poster_user']['codigo_evento'] != codigo_evento:
        return redirect(url_for('posters.poster_login', codigo_evento=codigo_evento))
    
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    cedula = session['poster_user']['cedula']
    
    # Obtener todos los pósters del participante
    todos_posters = list(collection_posters.find({
        "cedula": cedula,
        "codigo_evento": codigo_evento
    }).sort("numero_poster", 1))
    
    if not todos_posters:
        flash('Póster no encontrado.', 'error')
        return redirect(url_for('posters.poster_login', codigo_evento=codigo_evento))
    
    # Póster por defecto (el primero)
    poster = todos_posters[0]
    
    if request.method == 'POST':
        action = request.form.get('action', 'editar')
        
        # Si es para añadir un nuevo póster
        if action == 'añadir_poster':
            # Obtener datos del formulario
            titulo_poster = request.form.get('nuevo_titulo_poster', '').strip()
            poster_file = request.files.get('nuevo_poster_file')
            
            if not titulo_poster:
                flash('El título del póster es obligatorio.', 'error')
                return render_template('editar_poster.html', evento=evento, poster=poster, todos_posters=todos_posters)
            
            if not poster_file or not poster_file.filename:
                flash('Debe subir un archivo para el nuevo póster.', 'error')
                return render_template('editar_poster.html', evento=evento, poster=poster, todos_posters=todos_posters)
            
            # Verificar tipo de archivo
            if not allowed_file(poster_file.filename):
                flash('Solo se permiten archivos PDF, JPG, JPEG o PNG.', 'error')
                return render_template('editar_poster.html', evento=evento, poster=poster, todos_posters=todos_posters)
            
            # Obtener datos del participante del primer póster
            datos_participante = todos_posters[0]
            participante = collection_participantes.find_one({
                "cedula": cedula,
                "codigo_evento": codigo_evento,
                "rol": "presentador_poster"
            })
            
            if not participante:
                flash('Participante no encontrado.', 'error')
                return render_template('editar_poster.html', evento=evento, poster=poster, todos_posters=todos_posters)
            
            # Contar pósters existentes para generar número progresivo
            count_posters = collection_posters.count_documents({"codigo_evento": codigo_evento})
            numero_poster = count_posters + 1
            
            # Generar nanoid único para el nuevo póster
            nanoid = generate_nanoid(cedula, codigo_evento, f"{titulo_poster}_{len(todos_posters)}")
            
            # Guardar el archivo con formato original: <codigo_evento>_poster_nn.pdf
            extension = os.path.splitext(poster_file.filename)[1].lower()
            nombre_archivo = f"{codigo_evento}_poster_{numero_poster:02d}{extension}"
            carpeta_posters = os.path.join(current_app.config['UPLOAD_FOLDER'], codigo_evento, 'posters')
            os.makedirs(carpeta_posters, exist_ok=True)
            ruta_archivo = os.path.join(carpeta_posters, nombre_archivo)
            
            # Guardar archivo
            poster_file.save(ruta_archivo)
            
            # Obtener la passphrase del póster existente
            passphrase_hash = todos_posters[0].get('passphrase')
            
            # Preparar datos del nuevo póster
            nuevo_poster_data = {
                'participante_id': participante['_id'],
                'nombres': datos_participante['nombres'],
                'apellidos': datos_participante['apellidos'],
                'cedula': cedula,
                'email': datos_participante['email'],
                'telefono': datos_participante.get('telefono', ''),
                'institucion': datos_participante.get('institucion', ''),
                'titulo_poster': titulo_poster,
                'passphrase': passphrase_hash,
                'codigo_evento': codigo_evento,
                'nanoid': nanoid,
                'numero_poster': numero_poster,
                'archivo_poster': nombre_archivo,
                'timestamp': datetime.now(),
                'estado': 'pendiente'
            }
            
            # Insertar el nuevo póster
            collection_posters.insert_one(nuevo_poster_data)
            
            flash('¡Nuevo póster añadido exitosamente!', 'success')
            
            # Recargar todos los pósters
            todos_posters = list(collection_posters.find({
                "cedula": cedula,
                "codigo_evento": codigo_evento
            }).sort("numero_poster", 1))
            
            # Seleccionar el nuevo póster como el actual
            poster = next((p for p in todos_posters if p['nanoid'] == nanoid), todos_posters[-1])
        
        else:
            # Editar póster existente
            # Obtener el nanoid del póster a editar desde el formulario
            nanoid_editar = request.form.get('nanoid_poster', poster['nanoid'])
            poster_editar = next((p for p in todos_posters if p['nanoid'] == nanoid_editar), None)
            
            if not poster_editar:
                flash('Póster no encontrado.', 'error')
                return render_template('editar_poster.html', evento=evento, poster=poster, todos_posters=todos_posters)
            
            # Actualizar datos básicos
            nombres = request.form.get('nombres', '').strip()
            apellidos = request.form.get('apellidos', '').strip()
            email = request.form.get('email', '').strip()
            telefono = request.form.get('telefono', '').strip()
            institucion = request.form.get('institucion', '').strip()
            titulo_poster = request.form.get('titulo_poster', '').strip()
            
            update_data = {
                'nombres': nombres,
                'apellidos': apellidos,
                'email': email,
                'telefono': telefono,
                'institucion': institucion,
                'titulo_poster': titulo_poster
            }
            
            # Manejar subida de archivo (PDF, JPG, PNG)
            poster_file = request.files.get('poster_file')
            if poster_file and poster_file.filename:
                # Verificar tipo de archivo
                if not allowed_file(poster_file.filename):
                    flash('Solo se permiten archivos PDF, JPG, JPEG o PNG.', 'error')
                    return render_template('editar_poster.html', evento=evento, poster=poster_editar, todos_posters=todos_posters)
                
                # Guardar el archivo con formato original: <codigo_evento>_poster_nn.pdf
                extension = os.path.splitext(poster_file.filename)[1].lower()
                nombre_archivo = f"{codigo_evento}_poster_{poster_editar['numero_poster']:02d}{extension}"
                carpeta_posters = os.path.join(current_app.config['UPLOAD_FOLDER'], codigo_evento, 'posters')
                os.makedirs(carpeta_posters, exist_ok=True)
                ruta_archivo = os.path.join(carpeta_posters, nombre_archivo)
                
                # Guardar archivo
                poster_file.save(ruta_archivo)
                update_data['archivo_poster'] = nombre_archivo
                
                flash('Póster actualizado exitosamente.', 'success')
            
            # Actualizar el póster específico en base de datos
            collection_posters.update_one(
                {"nanoid": nanoid_editar},
                {"$set": update_data}
            )
            
            # Actualizar también en participantes
            participante = collection_participantes.find_one({
                "cedula": cedula,
                "codigo_evento": codigo_evento,
                "rol": "presentador_poster"
            })
            if participante:
                collection_participantes.update_one(
                    {"_id": participante['_id']},
                    {"$set": {
                        'nombres': nombres,
                        'apellidos': apellidos,
                        'email': email,
                        'telefono': telefono,
                        'institucion': institucion,
                        'perfil': institucion
                    }}
                )
            
            # Recargar todos los pósters
            todos_posters = list(collection_posters.find({
                "cedula": cedula,
                "codigo_evento": codigo_evento
            }).sort("numero_poster", 1))
            
            # Actualizar el póster actual
            poster = next((p for p in todos_posters if p['nanoid'] == nanoid_editar), todos_posters[0])
    
    return render_template('editar_poster.html', evento=evento, poster=poster, todos_posters=todos_posters)


###
### Registro de jurados
###
@posters_bp.route('/registrar_jurado/<codigo_evento>', methods=['GET', 'POST'])
def registrar_jurado(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    
    if evento is None:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        flash('El concurso de póster no está habilitado para este evento.', 'error')
        return redirect(url_for('home'))
    
    if request.method == 'POST':
        nombres = request.form.get('nombres', '').strip()
        apellidos = request.form.get('apellidos', '').strip()
        cedula = request.form.get('cedula', '').strip()
        email = request.form.get('email', '').strip()
        region = request.form.get('region', '').strip()
        unidad = request.form.get('unidad', '').strip()
        perfil_profesional = request.form.get('perfil_profesional', '').strip()
        passphrase = request.form.get('passphrase', '').strip()
        passphrase_confirmacion = request.form.get('passphrase_confirmacion', '').strip()
        
        # Validaciones básicas
        if not all([nombres, apellidos, cedula, email, passphrase]):
            flash('Todos los campos son obligatorios.', 'error')
            return render_template('registrar_jurado.html', evento=evento, regiones_concurso=regiones_para_formulario())
        
        error_confirmacion = validar_confirmacion_contrasena(passphrase, passphrase_confirmacion)
        if error_confirmacion:
            flash(error_confirmacion, 'error')
            return render_template('registrar_jurado.html', evento=evento, regiones_concurso=regiones_para_formulario())
        
        error_ubicacion = validar_ubicacion(region, unidad, perfil_profesional)
        if error_ubicacion:
            flash(error_ubicacion, 'error')
            return render_template('registrar_jurado.html', evento=evento, regiones_concurso=regiones_para_formulario())
        
        # Un concursante no puede registrarse como jurado en el mismo evento
        if buscar_conflicto_rol(collection_participantes, codigo_evento, cedula, 'jurado_poster'):
            flash('Esta cédula ya está registrada como participante en este evento. '
                  'Una persona no puede ser jurado y concursante a la vez.', 'error')
            return render_template('registrar_jurado.html', evento=evento, regiones_concurso=regiones_para_formulario())
        
        # Verificar si ya existe un jurado con la misma cédula y evento
        jurado_existente = collection_participantes.find_one({
            "cedula": cedula,
            "codigo_evento": codigo_evento,
            "rol": "jurado_poster"
        })
        
        if jurado_existente:
            flash('Ya existe un registro de jurado para esta cédula en este evento.', 'error')
            return render_template('registrar_jurado.html', evento=evento, regiones_concurso=regiones_para_formulario())
        
        # Generar nanoid
        nanoid = generate_nanoid(cedula, codigo_evento, "jurado")
        
        # Insertar en participantes con rol de jurado
        collection_participantes.insert_one({
            'nombres': nombres,
            'apellidos': apellidos,
            'cedula': cedula,
            'email': email,
            'institucion': unidad,
            'especialidad': etiqueta_perfil(perfil_profesional),
            'passphrase': generate_password_hash(passphrase),
            'rol': 'jurado_poster',
            'perfil': perfil_profesional,
            'region': region,
            'unidad': unidad,
            'codigo_evento': codigo_evento,
            'nanoid': nanoid,
            'timestamp': datetime.now(),
            'indice_registro': datetime.now().strftime('%Y%m%d'),
            'tipo_evento': evento.get('modalidad', 'Virtual')
        })
        
        flash('Registro de jurado exitoso. Guarde su contraseña para acceder a las evaluaciones.', 'success')
        return redirect(url_for('posters.registrar_jurado', codigo_evento=codigo_evento))
    
    return render_template('registrar_jurado.html', evento=evento, regiones_concurso=regiones_para_formulario())


###
### Login para jurados
###
@posters_bp.route('/jurado_login/<codigo_evento>', methods=['GET', 'POST'])
def jurado_login(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    
    if evento is None:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        flash('El concurso de póster no está habilitado para este evento.', 'error')
        return redirect(url_for('home'))
    
    if request.method == 'POST':
        if not validate_csrf_token(request.form.get('csrf_token', '')):
            flash('Sesión inválida. Intente nuevamente.', 'error')
            return render_template('jurado_login.html', evento=evento, csrf_token=generate_csrf_token())

        ip_address = get_client_ip()
        is_ip_blocked, _ = check_ip_blocked(ip_address)
        if is_ip_blocked:
            flash('Demasiados intentos desde esta dirección IP. Intente más tarde.', 'error')
            return render_template('jurado_login.html', evento=evento, csrf_token=generate_csrf_token())

        cedula = request.form.get('cedula', '').strip()
        passphrase = request.form.get('passphrase', '').strip()
        
        jurado = collection_participantes.find_one({
            "cedula": cedula,
            "codigo_evento": codigo_evento,
            "rol": "jurado_poster"
        })
        
        if jurado and check_password_hash(jurado['passphrase'], passphrase):
            session['jurado_user'] = {
                'cedula': cedula,
                'codigo_evento': codigo_evento,
                'nanoid': jurado['nanoid']
            }
            return redirect(url_for('posters.evaluar_posters', codigo_evento=codigo_evento))
        else:
            record_failed_ip_attempt(ip_address)
            flash('Cédula o contraseña incorrectos.', 'error')
    
    return render_template('jurado_login.html', evento=evento, csrf_token=generate_csrf_token())


###
### Panel de evaluación de pósters
###
@posters_bp.route('/evaluar_posters/<codigo_evento>')
def evaluar_posters(codigo_evento):
    # Verificar si hay una sesión de jurado activa, una sesión de jurado antigua o si es un administrador suplantando
    jurado_logged_in = (
        session.get('jurado_logged_in') or 
        (session.get('jurado_user') and session['jurado_user'].get('codigo_evento') == codigo_evento) or
        session.get('admin_impersonating')
    )
    
    if not jurado_logged_in:
        return redirect(url_for('posters.jurado_login', codigo_evento=codigo_evento))
    
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
        
    posters = list(collection_posters.find({
        "codigo_evento": codigo_evento,
        "archivo_poster": {"$ne": None}
    }).sort("numero_poster"))
    
    # Agregar URL de archivo a cada póster
    for poster in posters:
        poster['archivo_url'] = get_poster_file_url(poster.get('archivo_poster'), codigo_evento)
    
    # Obtener evaluaciones existentes del jurado
    evaluaciones_existentes = {}
    cedula_jurado = None
    
    # Determinar la cédula del jurado según el tipo de sesión
    if session.get('jurado_user'):
        cedula_jurado = session['jurado_user'].get('cedula')
    elif session.get('jurado_cedula'):
        cedula_jurado = session['jurado_cedula']
    
    # Si hay una cédula de jurado, buscar sus evaluaciones
    if cedula_jurado:
        evaluaciones = collection_evaluaciones_poster.find({
            "codigo_evento": codigo_evento,
            "cedula_jurado": cedula_jurado
        })
        
        for eval in evaluaciones:
            evaluaciones_existentes[eval['nanoid_poster']] = eval
        
        recalcular_puntuaciones(list(evaluaciones_existentes.values()))
    
    return render_template('evaluar_posters.html', 
                         evento=evento, 
                         posters=posters, 
                         evaluaciones_existentes=evaluaciones_existentes)


###
### Formulario de evaluación individual
###
@posters_bp.route('/evaluar_poster/<codigo_evento>/<nanoid_poster>', methods=['GET', 'POST'])
def evaluar_poster(codigo_evento, nanoid_poster):
    # Verificar si hay una sesión de jurado activa, una sesión de jurado antigua o si es un administrador suplantando
    jurado_logged_in = (
        session.get('jurado_logged_in') or 
        (session.get('jurado_user') and session['jurado_user'].get('codigo_evento') == codigo_evento) or
        session.get('admin_impersonating')
    )
    
    if not jurado_logged_in:
        return redirect(url_for('posters.jurado_login', codigo_evento=codigo_evento))
    
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
        
    poster = collection_posters.find_one({"nanoid": nanoid_poster})
    if not poster:
        abort(404)
    
    # No se puede calificar un póster sin archivo
    if not poster.get('archivo_poster'):
        flash('Este póster no tiene archivo y no puede ser evaluado.', 'error')
        return redirect(url_for('posters.evaluar_posters', codigo_evento=codigo_evento))
    
    # Agregar URL de archivo al póster
    poster['archivo_url'] = get_poster_file_url(poster.get('archivo_poster'), codigo_evento)
    
    # Determinar la cédula del jurado según el tipo de sesión
    cedula_jurado = None
    if session.get('jurado_user'):
        cedula_jurado = session['jurado_user'].get('cedula')
    elif session.get('jurado_cedula'):
        cedula_jurado = session['jurado_cedula']
    
    # Verificar evaluación existente
    evaluacion_existente = None
    if cedula_jurado:  # Solo buscar evaluación si tenemos una cédula de jurado
        evaluacion_existente = collection_evaluaciones_poster.find_one({
            "codigo_evento": codigo_evento,
            "nanoid_poster": nanoid_poster,
            "cedula_jurado": cedula_jurado
        })
    
    if request.method == 'POST':
        if not cedula_jurado:
            flash('No se pudo identificar al jurado. Por favor, inicie sesión nuevamente.', 'error')
            return redirect(url_for('posters.jurado_login', codigo_evento=codigo_evento))
            
        # Recoger y validar puntuaciones: obligatorias, enteras y en escala 1-10
        valores, error_puntuaciones = validar_puntuaciones(request.form)
        if error_puntuaciones:
            flash(error_puntuaciones, 'error')
            enviado = {criterio: request.form.get(criterio, '')
                       for criterio in CRITERIOS_PUNTUACION}
            enviado['comentarios'] = request.form.get('comentarios', '').strip()
            return render_template('evaluar_poster.html',
                                   evento=evento,
                                   poster=poster,
                                   evaluacion=enviado)

        comentarios = request.form.get('comentarios', '').strip()
        
        # Obtener nombres del jurado según el tipo de sesión
        nombres_jurado = session.get('jurado_nombres') or (session.get('jurado_user', {}).get('nombres') or '')
        apellidos_jurado = session.get('jurado_apellidos') or (session.get('jurado_user', {}).get('apellidos') or '')
        email_jurado = session.get('jurado_email') or (session.get('jurado_user', {}).get('email') or '')
        
        # Calcular puntuaciones con la rúbrica publicada (60/20/20):
        # contenido sobre 6.0, visual y oral sobre 2.0, final sobre 10.
        contenido_score, presentacion_visual_score, presentacion_oral_score = componentes_ponderados(valores)
        puntuacion_final = contenido_score + presentacion_visual_score + presentacion_oral_score
        
        # Crear o actualizar evaluación
        evaluacion_data = {
            'codigo_evento': codigo_evento,
            'nanoid_poster': nanoid_poster,
            'cedula_jurado': cedula_jurado,
            'nombres_jurado': nombres_jurado,
            'apellidos_jurado': apellidos_jurado,
            'email_jurado': email_jurado,
            'introduccion_objetivos': valores['introduccion_objetivos'],
            'metodologia': valores['metodologia'],
            'resultados': valores['resultados'],
            'conclusiones': valores['conclusiones'],
            'diseno_organizacion': valores['diseno_organizacion'],
            'imagenes_graficos': valores['imagenes_graficos'],
            'claridad_comunicacion': valores['claridad_comunicacion'],
            'dominio_tema': valores['dominio_tema'],
            'contenido_score': contenido_score,
            'presentacion_visual_score': presentacion_visual_score,
            'presentacion_oral_score': presentacion_oral_score,
            'puntuacion_final': puntuacion_final,
            'comentarios': comentarios,
            'timestamp': datetime.now()
        }
        
        if evaluacion_existente:
            # Actualizar evaluación existente
            collection_evaluaciones_poster.update_one(
                {"_id": evaluacion_existente["_id"]},
                {"$set": evaluacion_data}
            )
            flash('Evaluación actualizada exitosamente.', 'success')
        else:
            # Crear nueva evaluación
            collection_evaluaciones_poster.insert_one(evaluacion_data)
            flash('Evaluación guardada exitosamente.', 'success')
        
        return redirect(url_for('posters.evaluar_posters', codigo_evento=codigo_evento))
    
    return render_template('evaluar_poster.html', 
                         evento=evento, 
                         poster=poster, 
                         evaluacion=evaluacion_existente)


###
### Ver calificaciones (para presentadores)
###
@posters_bp.route('/ver_calificaciones/<codigo_evento>')
def ver_calificaciones(codigo_evento):
    if 'poster_user' not in session or session['poster_user']['codigo_evento'] != codigo_evento:
        return redirect(url_for('posters.poster_login', codigo_evento=codigo_evento))
    
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    posters = list(collection_posters.find({
        "cedula": session['poster_user']['cedula'],
        "codigo_evento": codigo_evento
    }).sort("numero_poster", 1))
    
    if not posters:
        abort(404)
    
    selected_nanoid = request.args.get('nanoid')
    poster = next((p for p in posters if p['nanoid'] == selected_nanoid), None)
    if not poster:
        poster = posters[0]
    
    # Obtener todas las evaluaciones del póster
    evaluaciones = list(collection_evaluaciones_poster.find({
        "codigo_evento": codigo_evento,
        "nanoid_poster": poster['nanoid']
    }))
    recalcular_puntuaciones(evaluaciones)
    
    # Obtener datos de jurados
    jurados_data = {}
    for eval in evaluaciones:
        jurado = collection_participantes.find_one({
            "cedula": eval['cedula_jurado'],
            "codigo_evento": codigo_evento,
            "rol": "jurado_poster"
        })
        if jurado:
            jurados_data[eval['cedula_jurado']] = f"{jurado['nombres']} {jurado['apellidos']}"
    
    # Calcular promedio final
    promedio_final = 0
    if evaluaciones:
        promedio_final = sum(eval['puntuacion_final'] for eval in evaluaciones) / len(evaluaciones)
    
    return render_template('ver_calificaciones.html', 
                         evento=evento, 
                         posters=posters,
                         poster=poster, 
                         evaluaciones=evaluaciones,
                         jurados_data=jurados_data,
                         promedio_final=promedio_final)


###
### Información del concurso de póster
###
@posters_bp.route('/concurso_poster/<codigo_evento>')
def info_concurso_poster(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        flash('El concurso de póster no está habilitado para este evento.', 'error')
        return redirect(url_for('home'))
    
    # Contar pósters registrados
    total_posters = collection_posters.count_documents({"codigo_evento": codigo_evento})
    
    # Contar jurados registrados
    total_jurados = collection_participantes.count_documents({
        "codigo_evento": codigo_evento,
        "rol": "jurado_poster"
    })
    
    return render_template('info_concurso_poster.html', 
                         evento=evento, 
                         total_posters=total_posters,
                         total_jurados=total_jurados)


###
### Vista pública de posters
###
@posters_bp.route('/concurso_investigacion/<codigo_evento>', methods=['GET'])
@token_required
def concurso_investigacion_publico(codigo_evento):
    # Obtener el evento
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        abort(404)
    
    # Obtener los posters del evento (solo los que tienen archivo)
    posters = list(collection_posters.find({
        "codigo_evento": codigo_evento,
        "archivo_poster": {"$ne": None}
    }).sort("timestamp", -1))
    
    # Agregar URL de archivo a cada póster
    for poster in posters:
        poster['archivo_url'] = get_poster_file_url(poster.get('archivo_poster'), codigo_evento)
    
    return render_template('concurso_publico.html', evento=evento, posters=posters)


###
### Resultados públicos del concurso
###
@posters_bp.route('/concurso/<codigo_evento>')
def resultados_concurso_publico(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        abort(404)
    
    # Pósters participantes (solo los que tienen archivo)
    posters = list(collection_posters.find({
        "codigo_evento": codigo_evento,
        "archivo_poster": {"$ne": None}
    }).sort("numero_poster", 1))
    
    jurados = list(collection_participantes.find({
        "codigo_evento": codigo_evento,
        "rol": "jurado_poster"
    }))
    
    evaluaciones = list(collection_evaluaciones_poster.find({
        "codigo_evento": codigo_evento
    }))
    recalcular_puntuaciones(evaluaciones)
    
    estado = estado_evaluacion(posters, jurados, evaluaciones)
    publicados = resultados_visibles(evento, estado)
    
    # Antes del anuncio oficial no se calcula ni se envía ningún puntaje: la
    # página pública no debe exponer datos parciales ni en atributos del HTML.
    if not publicados:
        return render_template('resultados_concurso_publico.html',
                               evento=evento,
                               publicados=False,
                               posters=posters,
                               estado=estado,
                               resultados=[])
    
    evaluaciones_por_poster = {}
    for evaluacion in evaluaciones:
        evaluaciones_por_poster.setdefault(evaluacion.get('nanoid_poster'), []).append(evaluacion)
    
    resultados = []
    for poster in posters:
        evaluaciones_poster = evaluaciones_por_poster.get(poster['nanoid'], [])
        
        if evaluaciones_poster:
            promedio = sum(e['puntuacion_final'] for e in evaluaciones_poster) / len(evaluaciones_poster)
            # Crear una copia del poster sin información sensible
            poster_publico = {
                'nombres': poster['nombres'],
                'apellidos': poster['apellidos'],
                'institucion': poster.get('institucion', ''),
                'titulo_poster': poster['titulo_poster'],
                'numero_poster': poster['numero_poster'],
                'archivo_poster': poster.get('archivo_poster'),
                'nanoid': poster['nanoid']
            }
            resultados.append({
                'poster': poster_publico,
                'promedio': promedio,
                'num_evaluaciones': len(evaluaciones_poster)
            })
    
    # Ordenar por promedio descendente
    resultados.sort(key=lambda x: x['promedio'], reverse=True)
    
    return render_template('resultados_concurso_publico.html', 
                         evento=evento,
                         publicados=True,
                         posters=posters,
                         estado=estado,
                         resultados=resultados)


###
### Admin Routes - Poster Management
###

@posters_bp.route('/tablero/posters/<codigo_evento>/login_como_jurado/<cedula_jurado>')
@login_required
def login_as_judge(codigo_evento, cedula_jurado):
    """
    Permite al administrador iniciar sesión como un jurado específico para editar evaluaciones.
    """
    # Verificar que el usuario sea administrador
    if not current_user.is_authenticated or current_user.rol != 'administrador':
        abort(403)
    
    # Obtener datos del evento
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Obtener datos del jurado
    jurado = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "rol": "jurado_poster",
        "cedula": cedula_jurado
    })
    
    if not jurado:
        flash('No se encontró al jurado especificado.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))
    
    # Configurar la sesión del jurado
    get_judge_session(codigo_evento, cedula_jurado)
    
    # Marcar que es un administrador suplantando
    session['admin_impersonating'] = True
    
    flash(f'Has iniciado sesión como {jurado["nombres"]} {jurado["apellidos"]} (Jurado).', 'info')
    return redirect(url_for('posters.evaluar_posters', codigo_evento=codigo_evento))


@posters_bp.route('/tablero/posters/<codigo_evento>/reset_contrasena', methods=['POST'])
@login_required
def reset_contrasena_concurso(codigo_evento):
    """
    Permite al organizador o coorganizador restablecer la contraseña de un
    concursante o de un jurado del concurso.
    """
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)

    if not puede_gestionar_concurso(evento, codigo_evento, current_user, collection_participantes):
        flash('No tienes permisos para realizar esta acción.', 'error')
        return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))

    if not validate_csrf_token(request.form.get('csrf_token', '')):
        flash('Sesión inválida. Intente nuevamente.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))

    rol = request.form.get('rol', '').strip()
    cedula = request.form.get('cedula', '').strip()
    nueva_passphrase = request.form.get('nueva_passphrase', '').strip()
    confirmacion = request.form.get('nueva_passphrase_confirmacion', '').strip()

    if rol not in ROLES_EXCLUYENTES:
        flash('Rol no válido para restablecer la contraseña.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))

    if not cedula:
        flash('Debe indicar la cédula de la persona.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))

    error_contrasena = validar_nueva_contrasena(nueva_passphrase, confirmacion)
    if error_contrasena:
        flash(error_contrasena, 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))

    contrasena_hash = generate_password_hash(nueva_passphrase)

    if rol == 'jurado_poster':
        resultado = collection_participantes.update_one(
            {'codigo_evento': codigo_evento, 'cedula': cedula, 'rol': rol},
            {'$set': {'passphrase': contrasena_hash}}
        )
    else:
        # Un concursante puede tener varios pósters: la contraseña es la misma
        # en todos sus registros, así que se actualizan todos a la vez.
        resultado = collection_posters.update_many(
            {'codigo_evento': codigo_evento, 'cedula': cedula},
            {'$set': {'passphrase': contrasena_hash}}
        )

    if getattr(resultado, 'matched_count', 0) == 0:
        flash('No se encontró un registro con esa cédula en este evento.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))

    log_event(f"Se restableció la contraseña de la cédula {cedula} ({rol}) en el concurso {codigo_evento}")
    flash('Contraseña restablecida. Compártala con la persona por un canal seguro.', 'success')
    return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))


@posters_bp.route('/tablero/posters/<codigo_evento>/publicar_resultados', methods=['POST'])
@login_required
def publicar_resultados_concurso(codigo_evento):
    """
    Permite a los responsables del evento publicar u ocultar los resultados
    públicos antes de que la matriz de evaluaciones esté completa.
    """
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)

    if not puede_gestionar_concurso(evento, codigo_evento, current_user, collection_participantes):
        flash('No tienes permisos para realizar esta acción.', 'error')
        return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))

    if not validate_csrf_token(request.form.get('csrf_token', '')):
        flash('Sesión inválida. Intente nuevamente.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))

    publicar = request.form.get('accion', '')
    if publicar not in ('publicar', 'ocultar'):
        flash('Acción no válida para los resultados del concurso.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))

    publicar = publicar == 'publicar'

    # Ocultar solo tiene efecto si la evaluación no está completa: cuando lo
    # está, los resultados son públicos por regla y el flag no los tapa.
    if not publicar:
        posters_participantes = list(collection_posters.find({
            "codigo_evento": codigo_evento,
            "archivo_poster": {"$ne": None}
        }))
        jurados = list(collection_participantes.find({
            "codigo_evento": codigo_evento,
            "rol": "jurado_poster"
        }))
        evaluaciones = list(collection_evaluaciones_poster.find({
            "codigo_evento": codigo_evento
        }))
        if estado_evaluacion(posters_participantes, jurados, evaluaciones)['completa']:
            flash('La evaluación está completa, así que los resultados ya son públicos '
                  'y no se pueden ocultar.', 'error')
            return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))

    responsable = str(getattr(current_user, 'cedula', '') or getattr(current_user, 'email', '') or '')
    ahora = datetime.now() if publicar else None

    collection_eventos.update_one(
        {'codigo': codigo_evento},
        {'$set': {
            'resultados_publicados': publicar,
            'resultados_publicados_en': ahora,
            'resultados_publicados_por': responsable if publicar else None,
        }}
    )

    log_event(f"Resultados del concurso {codigo_evento}: {'publicados' if publicar else 'ocultados'} por {responsable}")
    if publicar:
        flash('Resultados publicados. La página pública ya muestra los resultados del concurso.', 'success')
    else:
        flash('Resultados ocultados. La página pública vuelve a mostrar la evaluación en curso.', 'success')

    return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))


@posters_bp.route('/tablero/posters/<codigo_evento>')
@login_required
def admin_posters(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        flash('El concurso de póster no está habilitado para este evento.', 'error')
        return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))
    
    # Solo el creador, organizadores, coorganizadores, DENADOI o administradores
    # gestionan el concurso.
    if not puede_gestionar_concurso(evento, codigo_evento, current_user, collection_participantes):
        flash('No tienes permisos para gestionar el concurso de este evento.', 'error')
        return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))
    
    # Obtener todos los pósters ordenados por número
    posters = list(collection_posters.find(
        {"codigo_evento": codigo_evento}
    ).sort("numero_poster", 1))
    
    # Agregar URL de archivo a cada póster para compatibilidad
    for poster in posters:
        poster['archivo_url'] = get_poster_file_url(poster.get('archivo_poster'), codigo_evento)
    
    # Obtener todos los jurados
    jurados = list(collection_participantes.find({
        "codigo_evento": codigo_evento,
        "rol": "jurado_poster"
    }).sort([("apellidos", 1), ("nombres", 1)]))
    
    # Obtener todas las evaluaciones
    evaluaciones = list(collection_evaluaciones_poster.find({
        "codigo_evento": codigo_evento
    }))
    recalcular_puntuaciones(evaluaciones)
    
    # Agrupar evaluaciones por póster
    evaluaciones_por_poster = {}
    for eval in evaluaciones:
        nanoid = eval['nanoid_poster']
        if nanoid not in evaluaciones_por_poster:
            evaluaciones_por_poster[nanoid] = []
        evaluaciones_por_poster[nanoid].append(eval)
    
    # Calcular promedios por póster
    promedios_poster = {}
    for poster in posters:
        nanoid = poster['nanoid']
        if nanoid in evaluaciones_por_poster:
            evaluaciones_poster = evaluaciones_por_poster[nanoid]
            if evaluaciones_poster:
                promedio = sum(e['puntuacion_final'] for e in evaluaciones_poster) / len(evaluaciones_poster)
                promedios_poster[nanoid] = promedio
    
    # Verificar si hay una sesión de jurado activa
    jurado_activo = None
    if 'jurado_logged_in' in session and session.get('codigo_evento') == codigo_evento:
        jurado_activo = {
            'cedula': session.get('jurado_cedula'),
            'nombres': session.get('jurado_nombres'),
            'apellidos': session.get('jurado_apellidos')
        }
    
    # Personas cuyas contraseñas puede restablecer el organizador: concursantes
    # (una entrada por cédula, aunque tengan varios pósters) y jurados. Se
    # deduplica por rol y cédula para no ocultar a quien tiene ambos roles en
    # datos anteriores a la exclusividad.
    participantes_reset = []
    objetivos_vistos = set()
    for poster in posters:
        cedula = poster.get('cedula')
        if cedula and ('presentador_poster', cedula) not in objetivos_vistos:
            objetivos_vistos.add(('presentador_poster', cedula))
            participantes_reset.append({
                'rol': 'presentador_poster',
                'rol_etiqueta': 'Concursante',
                'cedula': cedula,
                'nombre': f"{poster.get('nombres', '')} {poster.get('apellidos', '')}".strip()
            })
    for jurado in jurados:
        if ('jurado_poster', jurado['cedula']) not in objetivos_vistos:
            objetivos_vistos.add(('jurado_poster', jurado['cedula']))
            participantes_reset.append({
                'rol': 'jurado_poster',
                'rol_etiqueta': 'Jurado',
                'cedula': jurado['cedula'],
                'nombre': f"{jurado.get('nombres', '')} {jurado.get('apellidos', '')}".strip()
            })

    return render_template('admin_posters.html', 
                         evento=evento,
                         posters=posters,
                         jurados=jurados,
                         evaluaciones_por_poster=evaluaciones_por_poster,
                         promedios_poster=promedios_poster,
                         jurado_activo=jurado_activo,
                         participantes_reset=participantes_reset,
                         estado_publicacion=estado_evaluacion(
                             [p for p in posters if p.get('archivo_poster')],
                             jurados,
                             evaluaciones),
                         resultados_publicados=bool(evento.get('resultados_publicados')),
                         csrf_token=generate_csrf_token())


@posters_bp.route('/tablero/posters/<codigo_evento>/resultados')
@login_required
def resultados_poster(codigo_evento):
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        flash('El concurso de póster no está habilitado para este evento.', 'error')
        return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))
    
    # Obtener pósters con sus promedios
    posters = list(collection_posters.find({"codigo_evento": codigo_evento}))
    
    resultados = []
    for poster in posters:
        evaluaciones = list(collection_evaluaciones_poster.find({
            "codigo_evento": codigo_evento,
            "nanoid_poster": poster['nanoid']
        }))
        recalcular_puntuaciones(evaluaciones)
        
        if evaluaciones:
            promedio = sum(e['puntuacion_final'] for e in evaluaciones) / len(evaluaciones)
            resultados.append({
                'poster': poster,
                'promedio': promedio,
                'num_evaluaciones': len(evaluaciones)
            })
    
    # Ordenar por promedio descendente
    resultados.sort(key=lambda x: x['promedio'], reverse=True)
    
    # Obtener todos los jurados (para la vista detallada)
    jurados = list(collection_participantes.find({
        "codigo_evento": codigo_evento,
        "rol": "jurado_poster"
    }).sort([("apellidos", 1), ("nombres", 1)]))
    
    # Obtener todas las evaluaciones (para la vista detallada)
    all_evaluaciones = list(collection_evaluaciones_poster.find({
        "codigo_evento": codigo_evento
    }))
    recalcular_puntuaciones(all_evaluaciones)
    
    # Agrupar evaluaciones por póster
    evaluaciones_por_poster = {}
    for eval in all_evaluaciones:
        nanoid = eval['nanoid_poster']
        if nanoid not in evaluaciones_por_poster:
            evaluaciones_por_poster[nanoid] = []
        evaluaciones_por_poster[nanoid].append(eval)
        
    # Diccionario de promedios para acceso rápido
    promedios_poster = {r['poster']['nanoid']: r['promedio'] for r in resultados}
    
    # Verificar si el usuario puede descargar certificados de podio
    es_admin = current_user.rol in ['administrador', 'denadoi']
    es_autor = (str(current_user.id) == str(evento.get('autor')) or str(current_user.id) == str(evento.get('creado_por')))
    es_coorganizador = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": str(current_user.cedula),
        "rol": "coorganizador"
    })
    tiene_certificado = bool(evento.get('certificado'))
    puede_podio = tiene_certificado and (es_admin or es_autor or es_coorganizador)
    
    return render_template('resultados_poster.html', 
                         evento=evento, 
                         resultados=resultados,
                         posters=posters,
                         jurados=jurados,
                         evaluaciones_por_poster=evaluaciones_por_poster,
                         promedios_poster=promedios_poster,
                         puede_podio=puede_podio)


@posters_bp.route('/tablero/eliminar_jurado/<codigo_evento>/<cedula_jurado>', methods=['POST'])
@login_required
def eliminar_jurado_poster(codigo_evento, cedula_jurado):
    # Verificar permisos (solo administradores o coordinadores)
    if current_user.rol not in ['administrador', 'denadoi']:
        flash('No tienes permisos para realizar esta acción.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))
    
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        flash('El concurso de póster no está habilitado para este evento.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))
    
    # Obtener información del jurado antes de eliminarlo
    jurado = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": cedula_jurado,
        "rol": "jurado_poster"
    })
    
    if not jurado:
        flash('Jurado no encontrado.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))
    
    try:
        # Eliminar todas las evaluaciones del jurado
        result_evaluaciones = collection_evaluaciones_poster.delete_many({
            "codigo_evento": codigo_evento,
            "cedula_jurado": cedula_jurado
        })
        
        # Eliminar el jurado de la colección de participantes
        result_jurado = collection_participantes.delete_one({
            "codigo_evento": codigo_evento,
            "cedula": cedula_jurado,
            "rol": "jurado_poster"
        })
        
        if result_jurado.deleted_count > 0:
            log_event(f"Usuario [{current_user.email}] eliminó al jurado {jurado['nombres']} {jurado['apellidos']} (cédula: {cedula_jurado}) del evento {codigo_evento}. Se eliminaron {result_evaluaciones.deleted_count} evaluaciones.")
            flash(f'Jurado {jurado["nombres"]} {jurado["apellidos"]} eliminado exitosamente. Se eliminaron {result_evaluaciones.deleted_count} evaluaciones.', 'success')
        else:
            flash('Error al eliminar el jurado.', 'error')
            
    except Exception as e:
        flash(f'Error al eliminar el jurado: {str(e)}', 'error')
        log_event(f"Error al eliminar jurado {cedula_jurado} del evento {codigo_evento}: {str(e)}")
    
    return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))


@posters_bp.route('/tablero/posters/<codigo_evento>/<nanoid_poster>/eliminar', methods=['POST'])
@login_required
def eliminar_poster_admin(codigo_evento, nanoid_poster):
    # Verificar permisos (solo administradores o coordinadores)
    if current_user.rol not in ['administrador', 'denadoi']:
        flash('No tienes permisos para realizar esta acción.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))
    
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        flash('El concurso de póster no está habilitado para este evento.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))
    
    poster = collection_posters.find_one({
        "nanoid": nanoid_poster,
        "codigo_evento": codigo_evento
    })
    
    if not poster:
        flash('Póster no encontrado.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))
    
    try:
        # Eliminar las evaluaciones asociadas al póster
        result_evaluaciones = collection_evaluaciones_poster.delete_many({
            "codigo_evento": codigo_evento,
            "nanoid_poster": nanoid_poster
        })
        
        # Eliminar el póster
        result_poster = collection_posters.delete_one({
            "_id": poster['_id'],
            "codigo_evento": codigo_evento
        })
        
        # Eliminar el archivo físico solo si ningún otro póster lo referencia
        archivo_eliminado = False
        ruta_archivo = _ruta_archivo_poster(poster.get('archivo_poster'), codigo_evento)
        otro_uso = collection_posters.find_one({
            "codigo_evento": codigo_evento,
            "archivo_poster": poster.get('archivo_poster'),
            "_id": {"$ne": poster['_id']}
        })
        if ruta_archivo and os.path.exists(ruta_archivo) and not otro_uso:
            os.remove(ruta_archivo)
            archivo_eliminado = True
        
        if result_poster.deleted_count > 0:
            detalle = f"Se eliminaron {result_evaluaciones.deleted_count} evaluaciones"
            detalle += " y el archivo del póster." if archivo_eliminado else "."
            log_event(f"Usuario [{current_user.email}] eliminó el póster #{poster['numero_poster']:02d} ({poster.get('titulo_poster')}) de {poster.get('nombres')} {poster.get('apellidos')} en el evento {codigo_evento}. {detalle}")
            flash(f'Póster eliminado exitosamente. {detalle}', 'success')
        else:
            flash('Error al eliminar el póster.', 'error')
            
    except Exception as e:
        flash(f'Error al eliminar el póster: {str(e)}', 'error')
        log_event(f"Error al eliminar póster {nanoid_poster} del evento {codigo_evento}: {str(e)}")
    
    return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))


@posters_bp.route('/tablero/posters/<codigo_evento>/evaluaciones/<evaluacion_id>/eliminar', methods=['POST'])
@login_required
def eliminar_evaluacion_poster(codigo_evento, evaluacion_id):
    # Verificar permisos (solo administradores o coordinadores)
    if current_user.rol not in ['administrador', 'denadoi']:
        flash('No tienes permisos para realizar esta acción.', 'error')
        return redirect(url_for('posters.resultados_poster', codigo_evento=codigo_evento))
    
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        flash('El concurso de póster no está habilitado para este evento.', 'error')
        return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))
    
    try:
        oid = ObjectId(evaluacion_id)
    except Exception:
        flash('Identificador de evaluación inválido.', 'error')
        return redirect(url_for('posters.resultados_poster', codigo_evento=codigo_evento))
    
    evaluacion = collection_evaluaciones_poster.find_one({
        "_id": oid,
        "codigo_evento": codigo_evento
    })
    
    if not evaluacion:
        flash('Evaluación no encontrada.', 'error')
        return redirect(url_for('posters.resultados_poster', codigo_evento=codigo_evento))
    
    try:
        result = collection_evaluaciones_poster.delete_one({"_id": oid})
        
        if result.deleted_count > 0:
            log_event(f"Usuario [{current_user.email}] eliminó la evaluación de {evaluacion.get('nombres_jurado', '')} {evaluacion.get('apellidos_jurado', '')} (cédula: {evaluacion.get('cedula_jurado')}) al póster {evaluacion.get('nanoid_poster')} en el evento {codigo_evento}. Los promedios se recalcularon automáticamente.")
            flash('Evaluación eliminada exitosamente. Los promedios se recalculan automáticamente al vuelo.', 'success')
        else:
            flash('Error al eliminar la evaluación.', 'error')
            
    except Exception as e:
        flash(f'Error al eliminar la evaluación: {str(e)}', 'error')
        log_event(f"Error al eliminar evaluación {evaluacion_id} del evento {codigo_evento}: {str(e)}")
    
    return redirect(url_for('posters.resultados_poster', codigo_evento=codigo_evento))


@posters_bp.route('/tablero/editar_poster_admin/<codigo_evento>/<nanoid_poster>', methods=['GET', 'POST'])
@login_required
def editar_poster_admin(codigo_evento, nanoid_poster):
    # Verificar permisos (solo administradores o coordinadores)
    if current_user.rol not in ['administrador', 'denadoi']:
        flash('No tienes permisos para realizar esta acción.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))
    
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)
    
    # Verificar que el concurso de póster esté habilitado
    if not evento.get('concurso_poster', False):
        flash('El concurso de póster no está habilitado para este evento.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))
    
    poster = collection_posters.find_one({
        "nanoid": nanoid_poster,
        "codigo_evento": codigo_evento
    })
    
    if not poster:
        flash('Póster no encontrado.', 'error')
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))
    
    # Agregar URL de archivo al póster
    poster['archivo_url'] = get_poster_file_url(poster.get('archivo_poster'), codigo_evento)
    
    if request.method == 'POST':
        # Actualizar datos básicos
        nombres = request.form.get('nombres', '').strip()
        apellidos = request.form.get('apellidos', '').strip()
        email = request.form.get('email', '').strip()
        telefono = request.form.get('telefono', '').strip()
        institucion = request.form.get('institucion', '').strip()
        titulo_poster = request.form.get('titulo_poster', '').strip()
        nueva_passphrase = request.form.get('nueva_passphrase', '').strip()
        
        # Validar campos requeridos
        if not all([nombres, apellidos, titulo_poster]):
            flash('Los campos nombres, apellidos y título son obligatorios.', 'error')
            return render_template('editar_poster_admin.html', evento=evento, poster=poster)
        
        update_data = {
            'nombres': nombres,
            'apellidos': apellidos,
            'email': email,
            'telefono': telefono,
            'institucion': institucion,
            'titulo_poster': titulo_poster
        }
        
        # La contraseña se valida aquí; si no cumple el mínimo se informa y se
        # conserva la anterior, sin descartar los demás cambios del formulario.
        cambiar_contrasena = bool(nueva_passphrase)
        if cambiar_contrasena and len(nueva_passphrase) < LONGITUD_MINIMA_CONTRASENA:
            flash(f'La contraseña debe tener al menos {LONGITUD_MINIMA_CONTRASENA} caracteres. '
                  'Se conservó la anterior.', 'error')
            cambiar_contrasena = False
        
        # Manejar subida de archivo PDF (opcional)
        poster_file = request.files.get('poster_file')
        if poster_file and poster_file.filename:
            if poster_file.filename.endswith('.pdf'):
                # Crear carpeta del evento si no existe
                carpeta_posters = os.path.join(current_app.config['UPLOAD_FOLDER'], codigo_evento, 'posters')
                os.makedirs(carpeta_posters, exist_ok=True)
                
                # Nombre del archivo
                nombre_archivo = f"{codigo_evento}_poster_{poster['numero_poster']:02d}.pdf"
                ruta_archivo = os.path.join(carpeta_posters, nombre_archivo)
                
                # Guardar archivo
                poster_file.save(ruta_archivo)
                update_data['archivo_poster'] = nombre_archivo
                
                flash('Póster actualizado exitosamente incluyendo el archivo PDF.', 'success')
            else:
                flash('Solo se permiten archivos PDF para el póster.', 'error')
        else:
            flash('Póster actualizado exitosamente.', 'success')
        
        # Actualizar en base de datos
        collection_posters.update_one(
            {"nanoid": nanoid_poster},
            {"$set": update_data}
        )
        
        # La contraseña se actualiza en todos los pósters del concursante:
        # poster_login busca por cédula, así que todos sus registros deben
        # quedar con el hash nuevo para no depender del orden de lectura.
        if cambiar_contrasena:
            collection_posters.update_many(
                {"codigo_evento": codigo_evento, "cedula": poster.get('cedula')},
                {"$set": {"passphrase": generate_password_hash(nueva_passphrase)}}
            )
        
        # También actualizar en participantes si existe
        collection_participantes.update_one(
            {"nanoid": nanoid_poster},
            {"$set": {
                'nombres': nombres,
                'apellidos': apellidos,
                'perfil': institucion
            }}
        )
        
        # Crear mensaje de log detallado
        cambios = []
        if nombres != poster.get('nombres', ''):
            cambios.append('nombres')
        if apellidos != poster.get('apellidos', ''):
            cambios.append('apellidos')
        if titulo_poster != poster.get('titulo_poster', ''):
            cambios.append('título')
        if nueva_passphrase:
            cambios.append('passphrase')
        if poster_file and poster_file.filename:
            cambios.append('archivo PDF')
        
        cambios_str = ', '.join(cambios) if cambios else 'información general'
        log_event(f"Usuario [{current_user.email}] editó el póster #{poster['numero_poster']:02d} de {nombres} {apellidos} en el evento {codigo_evento}. Cambios: {cambios_str}.")
        
        return redirect(url_for('posters.admin_posters', codigo_evento=codigo_evento))
    
    return render_template('editar_poster_admin.html', evento=evento, poster=poster)


###
### Certificado de Podio (1er, 2do, 3er lugar)
###
@posters_bp.route('/tablero/posters/<codigo_evento>/resultados/podio/<nanoid_poster>/certificado')
@login_required
def certificado_podio(codigo_evento, nanoid_poster):
    from app.pdf_utils import generar_pdf_participante
    evento = collection_eventos.find_one({"codigo": codigo_evento})
    if not evento:
        abort(404)

    if not evento.get('concurso_poster', False):
        flash('El concurso de póster no está habilitado para este evento.', 'error')
        return redirect(url_for('events.listar_participantes', codigo_evento=codigo_evento))

    # Verificar permisos: administrador, denadoi, autor del evento o coorganizador
    es_admin = current_user.rol in ['administrador', 'denadoi']
    es_autor = (str(current_user.id) == str(evento.get('autor')) or str(current_user.id) == str(evento.get('creado_por')))
    es_coorganizador = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": str(current_user.cedula),
        "rol": "coorganizador"
    })
    if not es_admin and not es_autor and not es_coorganizador:
        flash('No tienes permisos para descargar certificados de podio.', 'error')
        return redirect(url_for('posters.resultados_poster', codigo_evento=codigo_evento))

    # Verificar que exista plantilla de certificado
    afiche_path = evento.get('certificado')
    if not afiche_path:
        abort(404)

    # Recalcular ranking al vuelo
    posters = list(collection_posters.find({"codigo_evento": codigo_evento}))
    resultados = []
    for poster in posters:
        evaluaciones = list(collection_evaluaciones_poster.find({
            "codigo_evento": codigo_evento,
            "nanoid_poster": poster['nanoid']
        }))
        recalcular_puntuaciones(evaluaciones)
        if evaluaciones:
            promedio = sum(e['puntuacion_final'] for e in evaluaciones) / len(evaluaciones)
            resultados.append({
                'poster': poster,
                'promedio': promedio,
                'num_evaluaciones': len(evaluaciones)
            })
    resultados.sort(key=lambda x: x['promedio'], reverse=True)

    # Verificar que el poster esté en el top 3
    posicion = None
    for i, r in enumerate(resultados):
        if r['poster']['nanoid'] == nanoid_poster:
            posicion = i + 1
            break

    if posicion is None or posicion > 3:
        flash('Este póster no se encuentra en los tres primeros lugares del podio.', 'error')
        return redirect(url_for('posters.resultados_poster', codigo_evento=codigo_evento))

    # Buscar el poster y su participante (presentador_poster)
    poster = collection_posters.find_one({
        "codigo_evento": codigo_evento,
        "nanoid": nanoid_poster
    })
    if not poster:
        abort(404)

    participante = collection_participantes.find_one({
        "codigo_evento": codigo_evento,
        "cedula": poster['cedula'],
        "rol": "presentador_poster"
    })
    if not participante:
        flash('No se encontró el registro del participante para este póster.', 'error')
        return redirect(url_for('posters.resultados_poster', codigo_evento=codigo_evento))

    pdf_file = generar_pdf_participante(participante, afiche_path, lugar=posicion)
    return send_file(pdf_file)
