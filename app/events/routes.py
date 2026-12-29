from flask import Blueprint, request, redirect, url_for, flash, render_template, jsonify, abort
from flask_login import current_user, login_required
from datetime import datetime, timedelta
from bson.objectid import ObjectId
import re

from app.auth.services import roles_required, UserRole
from app.logs import log_event
from app.unidades_data import REGION_LABEL as _REGION_ETIQUETAS
from app.events.services import enrich_event_with_authors

events_bp = Blueprint('events', __name__, url_prefix='/tablero')

_POR_PAGINA_OPCIONES = (20, 50, 100)


def _tiene_permiso(usuario, permiso):
    comprobador = getattr(usuario, 'has_permission', None)
    if callable(comprobador):
        return bool(comprobador(permiso))
    return False

# Parametro de filtro -> campo en la coleccion de eventos
_CAMPOS_FILTRO = {
    'estado': 'estado_evento',
    'tipo': 'tipo',
    'modalidad': 'modalidad',
    'region': 'region',
    'unidad_ejecutora': 'unidad_ejecutora',
}


def init_events_routes():
    pass


@events_bp.route('/eventos/proximos')
@events_bp.route('/eventos/proximos/page/<int:page>')
@login_required
def listar_eventos_proximos(page=1):
    """Compatibilidad: redirige a la vista unificada con el filtro de periodo."""
    destino = {'periodo': 'proximos'}
    if page > 1:
        destino['page'] = page
    return redirect(url_for('events.listar_eventos', **destino))


@events_bp.route('/eventos/anteriores')
@events_bp.route('/eventos/anteriores/page/<int:page>')
@login_required
def listar_eventos_anteriores(page=1):
    """Compatibilidad: redirige a la vista unificada con el filtro de periodo."""
    destino = {'periodo': 'anteriores'}
    if page > 1:
        destino['page'] = page
    return redirect(url_for('events.listar_eventos', **destino))


def _parsear_fecha_filtro(valor):
    """Parsea una fecha del filtro (YYYY-MM-DD). Devuelve date o None.

    Las fechas invalidas se ignoran (filtro sin fecha) en vez de romper el listado.
    """
    valor = (valor or '').strip()
    if not valor:
        return None
    try:
        return datetime.strptime(valor, '%Y-%m-%d').date()
    except ValueError:
        return None


def _condicion_filtro_fechas(fecha_desde, fecha_hasta):
    """Condicion de rango: la fecha de inicio del evento dentro del rango.

    Se generan dos ramas para tolerar los eventos legacy que guardan las
    fechas como texto ISO en vez de fecha BSON: sin la segunda rama esos
    eventos quedarian fuera del filtro en silencio.
    """
    ramas = []
    desde_dt = hasta_dt = desde_str = hasta_str = None

    if fecha_desde:
        desde_dt = datetime(fecha_desde.year, fecha_desde.month, fecha_desde.day)
        desde_str = desde_dt.strftime('%Y-%m-%d %H:%M:%S')
    if fecha_hasta:
        hasta_dt = datetime(fecha_hasta.year, fecha_hasta.month, fecha_hasta.day,
                            23, 59, 59, 999999)
        hasta_str = fecha_hasta.strftime('%Y-%m-%d') + ' 23:59:59'

    for limite_inferior, limite_superior in ((desde_dt, hasta_dt),
                                             (desde_str, hasta_str)):
        condicion = {}
        if limite_inferior is not None:
            condicion['$gte'] = limite_inferior
        if limite_superior is not None:
            condicion['$lte'] = limite_superior
        if condicion:
            ramas.append({'fecha_inicio': condicion})

    return {'$or': ramas}


def _construir_filtros_listado(args):
    """
    Construye el filtro Mongo y los argumentos activos del listado unificado.
    Devuelve (filtro, filtros_args, periodo, por_pagina).
    """
    periodo = args.get('periodo', 'todos')
    if periodo not in ('todos', 'proximos', 'anteriores'):
        periodo = 'todos'

    por_pagina = args.get('por_pagina', type=int)
    if por_pagina not in _POR_PAGINA_OPCIONES:
        por_pagina = 20

    filtro = {
        'registro_abierto': {'$ne': True},
    }

    # Rango de fechas (opcional). Si viene invertido se corrige.
    fecha_desde = _parsear_fecha_filtro(args.get('fecha_desde'))
    fecha_hasta = _parsear_fecha_filtro(args.get('fecha_hasta'))
    if fecha_desde and fecha_hasta and fecha_desde > fecha_hasta:
        fecha_desde, fecha_hasta = fecha_hasta, fecha_desde
    rango_activo = bool(fecha_desde or fecha_hasta)

    # El rango de fechas reemplaza al filtro de periodo (proximos/anteriores).
    if rango_activo:
        periodo = 'todos'

    ahora = datetime.now()
    if periodo == 'proximos':
        filtro['fecha_inicio'] = {'$gte': ahora.replace(hour=0, minute=0, second=0, microsecond=0)}
    elif periodo == 'anteriores':
        filtro['fecha_inicio'] = {'$lt': ahora}

    q = (args.get('q') or '').strip()
    if q:
        patron = {'$regex': re.escape(q), '$options': 'i'}
        filtro['$or'] = [{'nombre': patron}, {'codigo': patron}]

    if rango_activo:
        # Va en $and: el filtro de busqueda ya usa el $or de nivel raiz.
        filtro['$and'] = filtro.get('$and', []) + [
            _condicion_filtro_fechas(fecha_desde, fecha_hasta)
        ]

    filtros_args = {}
    if q:
        filtros_args['q'] = q
    if fecha_desde:
        filtros_args['fecha_desde'] = fecha_desde.strftime('%Y-%m-%d')
    if fecha_hasta:
        filtros_args['fecha_hasta'] = fecha_hasta.strftime('%Y-%m-%d')
    for campo, campo_mongo in _CAMPOS_FILTRO.items():
        valor = (args.get(campo) or '').strip()
        if valor:
            filtro[campo_mongo] = valor
            filtros_args[campo] = valor

    if periodo != 'todos':
        filtros_args['periodo'] = periodo
    if por_pagina != _POR_PAGINA_OPCIONES[0]:
        filtros_args['por_pagina'] = por_pagina

    return filtro, filtros_args, periodo, por_pagina


@events_bp.route('/eventos')
@events_bp.route('/eventos/page/<int:page>')
@login_required
def listar_eventos(page=1):
    from app.events.services import (
        get_collection_eventos,
        get_collection_participantes,
        get_collection_usuarios,
        paginate_events
    )

    filtro, filtros_args, periodo, por_pagina = _construir_filtros_listado(request.args)

    # Con rango de fechas el listado va en orden cronologico (mas antiguo
    # primero); el rango de fechas reemplaza al filtro de periodo.
    rango_activo = bool(filtros_args.get('fecha_desde') or filtros_args.get('fecha_hasta'))
    sort_order = 1 if (periodo == 'proximos' or rango_activo) else -1
    eventos, total_eventos, total_paginas = paginate_events(
        get_collection_eventos(),
        filtro,
        page,
        por_pagina,
        sort_field="fecha_inicio",
        sort_order=sort_order
    )

    collection_participantes = get_collection_participantes()
    collection_usuarios = get_collection_usuarios()

    for evento in eventos:
        es_organizador = collection_participantes.find_one({
            "codigo_evento": evento["codigo"],
            "cedula": str(current_user.cedula),
            "rol": "coorganizador"
        }) is not None
        evento["es_organizador"] = es_organizador
        enrich_event_with_authors(evento, collection_usuarios, collection_participantes)

    collection_eventos = get_collection_eventos()

    # Unidades en cascada: con región seleccionada, listar solo las unidades de esa región
    region_filtro = filtros_args.get('region')
    if region_filtro:
        unidades_distintas = collection_eventos.distinct(
            'unidad_ejecutora', {'region': region_filtro}
        )
    else:
        unidades_distintas = collection_eventos.distinct('unidad_ejecutora')

    opciones = {
        'estados': sorted(e for e in collection_eventos.distinct('estado_evento') if e),
        'tipos': sorted(t for t in collection_eventos.distinct('tipo') if t),
        'modalidades': sorted(m for m in collection_eventos.distinct('modalidad') if m),
        'regiones': sorted(
            (r for r in collection_eventos.distinct('region') if r),
            key=lambda r: _REGION_ETIQUETAS.get(r, r)
        ),
        'unidades': sorted(u for u in unidades_distintas if u),
    }

    return render_template('eventos.html',
        eventos=eventos,
        total_eventos=total_eventos,
        page=page,
        total_paginas=total_paginas,
        periodo=periodo,
        rango_activo=rango_activo,
        por_pagina=por_pagina,
        por_pagina_opciones=_POR_PAGINA_OPCIONES,
        filtros=filtros_args,
        opciones=opciones,
        region_etiquetas=_REGION_ETIQUETAS,
        q=(request.args.get('q') or '').strip()
    )


@events_bp.route('/eventos/mios')
@events_bp.route('/eventos/mios/page/<int:page>')
@login_required
def mis_eventos(page=1):
    from app.events.services import (
        get_collection_eventos, 
        get_collection_participantes,
        get_collection_usuarios,
        paginate_events
    )
    
    eventos_por_pagina = 20
    filtro = {
        "$or": [
            {"autor": current_user.id},
            {"creado_por": current_user.id},
        ],
        'registro_abierto': {'$ne': True}
    }
    
    eventos, total_eventos, total_paginas = paginate_events(
        get_collection_eventos(),
        filtro, 
        page, 
        eventos_por_pagina,
        sort_field="fecha_inicio",
        sort_order=-1
    )
    
    collection_participantes = get_collection_participantes()
    collection_usuarios = get_collection_usuarios()

    for evento in eventos:
        es_organizador = collection_participantes.find_one({
            "codigo_evento": evento["codigo"],
            "cedula": str(current_user.cedula),
            "rol": "coorganizador"
        }) is not None
        evento["es_organizador"] = es_organizador
        enrich_event_with_authors(evento, collection_usuarios, collection_participantes)

    return render_template('mis_eventos.html',
        eventos=eventos,
        total_eventos=total_eventos,
        page=page,
        total_paginas=total_paginas
    )


@events_bp.route('/eventos/coorganizados')
@events_bp.route('/eventos/coorganizados/page/<int:page>')
@login_required
def mis_coorganizados(page=1):
    from app.events.services import (
        get_collection_eventos,
        get_collection_participantes,
        get_collection_usuarios,
        paginate_events
    )

    eventos_por_pagina = 20
    collection_participantes = get_collection_participantes()
    codigos_coorganizados = collection_participantes.distinct(
        'codigo_evento',
        {'cedula': str(current_user.cedula), 'rol': 'coorganizador'}
    )

    filtro = {
        'codigo': {'$in': codigos_coorganizados},
        'registro_abierto': {'$ne': True}
    }

    eventos, total_eventos, total_paginas = paginate_events(
        get_collection_eventos(),
        filtro,
        page,
        eventos_por_pagina,
        sort_field="fecha_inicio",
        sort_order=-1
    )

    collection_usuarios = get_collection_usuarios()

    for evento in eventos:
        evento["es_organizador"] = True
        enrich_event_with_authors(evento, collection_usuarios, collection_participantes)

    return render_template('eventos_coorganizados.html',
        eventos=eventos,
        total_eventos=total_eventos,
        page=page,
        total_paginas=total_paginas
    )


def _construir_filtros_live(args):
    """Filtros de la vista en vivo: estado, tipo, modalidad, región, unidad y búsqueda.

    A diferencia de _construir_filtros_listado, no aplica exclusión de registro
    abierto ni periodo, porque la vista en vivo tiene su propio filtro base.
    """
    filtro = {}
    filtros_args = {}

    q = (args.get('q') or '').strip()
    if q:
        patron = {'$regex': re.escape(q), '$options': 'i'}
        filtro['$or'] = [{'nombre': patron}, {'codigo': patron}]
        filtros_args['q'] = q

    for campo, campo_mongo in _CAMPOS_FILTRO.items():
        valor = (args.get(campo) or '').strip()
        if valor:
            filtro[campo_mongo] = valor
            filtros_args[campo] = valor

    por_pagina = args.get('por_pagina', type=int)
    if por_pagina not in _POR_PAGINA_OPCIONES:
        por_pagina = 20

    return filtro, filtros_args, por_pagina


@events_bp.route('/live')
@events_bp.route('/live/page/<int:page>')
@login_required
@roles_required(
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
def eventos_live(page=1):
    from app.events.services import (
        get_collection_eventos,
        get_collection_participantes,
        get_collection_usuarios,
    )

    collection_eventos = get_collection_eventos()
    collection_participantes = get_collection_participantes()
    collection_usuarios = get_collection_usuarios()

    ahora = datetime.now()
    filtro_base = {
        "fecha_inicio": {"$lte": ahora},
        "fecha_fin": {"$gte": ahora},
        "estado_evento": {"$ne": "borrador"},
        "modalidad": {"$ne": "Virtual asincrónica"},
        "$nor": [
            {"registro_abierto": True, "lms_activo": True}
        ]
    }

    filtro_extra, filtros_args, por_pagina = _construir_filtros_live(request.args)
    filtro = {**filtro_base, **filtro_extra}

    total_eventos = collection_eventos.count_documents(filtro)
    total_paginas = (total_eventos + por_pagina - 1) // por_pagina if total_eventos > 0 else 1

    if page < 1 or (total_eventos > 0 and page > total_paginas):
        abort(404)

    eventos = list(
        collection_eventos.find(filtro)
        .sort([("fecha_fin", 1), ("codigo", 1)])
        .skip((page - 1) * por_pagina)
        .limit(por_pagina)
    )

    for evento in eventos:
        es_organizador = collection_participantes.find_one({
            "codigo_evento": evento["codigo"],
            "cedula": str(current_user.cedula),
            "rol": "coorganizador"
        }) is not None
        evento["es_organizador"] = es_organizador
        enrich_event_with_authors(evento, collection_usuarios, collection_participantes)

    region_filtro = filtros_args.get('region')
    if region_filtro:
        unidades_distintas = collection_eventos.distinct(
            'unidad_ejecutora', {'region': region_filtro}
        )
    else:
        unidades_distintas = collection_eventos.distinct('unidad_ejecutora')

    opciones = {
        'estados': sorted(e for e in collection_eventos.distinct('estado_evento') if e),
        'tipos': sorted(t for t in collection_eventos.distinct('tipo') if t),
        'modalidades': sorted(m for m in collection_eventos.distinct('modalidad') if m),
        'regiones': sorted(
            (r for r in collection_eventos.distinct('region') if r),
            key=lambda r: _REGION_ETIQUETAS.get(r, r)
        ),
        'unidades': sorted(u for u in unidades_distintas if u),
    }

    return render_template('live.html',
        eventos=eventos,
        total_eventos=total_eventos,
        page=page,
        total_paginas=total_paginas,
        por_pagina=por_pagina,
        por_pagina_opciones=_POR_PAGINA_OPCIONES,
        filtros=filtros_args,
        opciones=opciones,
        region_etiquetas=_REGION_ETIQUETAS,
        q=(request.args.get('q') or '').strip()
    )


@events_bp.route('/eventos/nuevo', methods=['GET', 'POST'])
@login_required
def crear_evento():
    from app.events.services import (
        obtener_codigo_unico, get_collection_eventos, error_tipo_graduacion,
        get_collection_usuarios, obtener_equipo_docente_por_unidad,
    )
    from app import app
    import os
    from PIL import Image

    prefill = {}
    if request.args:
        prefill = {
            'nombre': request.args.get('nombre', ''),
            'region': request.args.get('region', ''),
            'unidad_ejecutora': request.args.get('unidad_ejecutora', ''),
            'lugar': request.args.get('lugar', ''),
            'modalidad': request.args.get('modalidad', ''),
            'tipo': request.args.get('tipo', ''),
            'cupos': request.args.get('cupos', ''),
            'carga_horaria': request.args.get('carga_horaria', ''),
            'descripcion': request.args.get('descripcion', ''),
            'dias_programados': request.args.get('dias_programados', ''),
            'responsable_evento': request.args.get('responsable_evento', ''),
        }

    if request.method == 'POST':
        nombre = request.form['nombre']
        region = request.form['region']
        unidad_ejecutora = request.form['unidad_ejecutora']
        lugar = request.form['lugar']
        tipo = request.form['tipo']
        cupos = request.form['cupos']
        carga_horaria = request.form['carga_horaria'].strip()
        modalidad = request.form['modalidad']
        descripcion = request.form['descripcion']
        responsable_evento_id = (request.form.get('responsable_evento') or '').strip()
        from app.events.services import resolver_autor_creacion_evento
        autor_evento_id, error_responsable = resolver_autor_creacion_evento(
            responsable_evento_id, unidad_ejecutora, region, current_user,
            collection_usuarios=get_collection_usuarios(),
        )
        if error_responsable:
            flash(error_responsable, 'danger')
            return redirect(url_for('events.crear_evento',
                                    nombre=nombre, region=region,
                                    unidad_ejecutora=unidad_ejecutora,
                                    lugar=lugar, tipo=tipo, cupos=cupos,
                                    carga_horaria=carga_horaria,
                                    modalidad=modalidad, descripcion=descripcion,
                                    responsable_evento=responsable_evento_id))
        error_graduacion = error_tipo_graduacion(tipo, rol=current_user.rol)
        if error_graduacion:
            flash(error_graduacion, 'danger')
            return redirect(url_for('events.crear_evento',
                                    nombre=nombre, region=region,
                                    unidad_ejecutora=unidad_ejecutora,
                                    lugar=lugar, tipo=tipo, cupos=cupos,
                                    carga_horaria=carga_horaria,
                                    modalidad=modalidad, descripcion=descripcion,
                                    responsable_evento=responsable_evento_id))
        if not carga_horaria or not carga_horaria.isdigit() or int(carga_horaria) < 1:
            flash('La carga horaria debe ser un número entero válido mayor a cero.', 'danger')
            return redirect(url_for('events.crear_evento',
                                    nombre=nombre, region=region,
                                    unidad_ejecutora=unidad_ejecutora,
                                    lugar=lugar, tipo=tipo, cupos=cupos,
                                    carga_horaria=carga_horaria,
                                    modalidad=modalidad, descripcion=descripcion,
                                    responsable_evento=responsable_evento_id))
        checkin_masivo = request.form.get('checkin_masivo') == 'on'
        concurso_poster = request.form.get('concurso_poster') == 'on'
        registro_abierto = request.form.get('registro_abierto') == 'on'
        lms_activo = request.form.get('lms_activo') == 'on'
        certificado_solo_expositores = request.form.get('certificado_solo_expositores') == 'on'
        avales = request.form.getlist('aval')
        # Registro sin OTP: solo con el permiso explicitado y solo aplica a
        # eventos presenciales / virtual sincrónico sin LMS.
        sin_otp = (
            _tiene_permiso(current_user, 'evento_sin_otp')
            and request.form.get('sin_otp') == 'on'
            and modalidad in ('Presencial', 'Virtual sincrónica')
            and not lms_activo
        )

        fecha_inicio_str = request.form['fecha_inicio']
        fecha_fin_str = request.form['fecha_fin']

        fecha_inicio = datetime.strptime(fecha_inicio_str, '%Y-%m-%dT%H:%M')
        fecha_fin = datetime.strptime(fecha_fin_str, '%Y-%m-%dT%H:%M')

        # Días programados de actividad: manda la lista del organizador;
        # vacía significa el defecto (lunes a viernes del rango).
        from app.dias_evento import validar_dias_programados, dias_programados_por_defecto
        dias_texto = request.form.get('dias_programados', '')
        dias_canonicos, errores_dias = validar_dias_programados(
            dias_texto, fecha_inicio, fecha_fin)
        if errores_dias:
            flash('Días programados no válidos: ' + '; '.join(errores_dias), 'danger')
            return redirect(url_for('events.crear_evento',
                                    nombre=nombre, region=region,
                                    unidad_ejecutora=unidad_ejecutora,
                                    lugar=lugar, tipo=tipo, cupos=cupos,
                                    carga_horaria=carga_horaria,
                                    modalidad=modalidad, descripcion=descripcion,
                                    dias_programados=dias_texto,
                                    responsable_evento=responsable_evento_id))
        dias_programados = dias_canonicos or [
            d.isoformat() for d in dias_programados_por_defecto(fecha_inicio, fecha_fin)]

        estado_evento = request.form.get('estado_evento', '')
        timestamp = request.form['timestamp']
        instrumento = request.form.get('instrumento', 'encuesta_v2')
        enlace_virtual = request.form.get('enlace_virtual', '').strip() or None

        if estado_evento not in ('publicado', 'borrador'):
            flash('Debe seleccionar un estado de publicación válido.', 'danger')
            return redirect(url_for('events.crear_evento',
                                    nombre=nombre, region=region,
                                    unidad_ejecutora=unidad_ejecutora,
                                    lugar=lugar, tipo=tipo, cupos=cupos,
                                    carga_horaria=carga_horaria,
                                    modalidad=modalidad, descripcion=descripcion,
                                    responsable_evento=responsable_evento_id))

        codigo = obtener_codigo_unico(get_collection_eventos())

        afiche_file = request.files.get('afiche_evento')
        fondo_file = request.files.get('fondo_evento')
        programa_file = request.files.get('programa_evento')
        certificado_file = request.files.get('certificado_evento')
        constancia_file = request.files.get('constancia_evento')

        afiche_path = None
        fondo_path = None
        programa_path = None
        certificado_path = None
        constancia_path = None
        resized_afiche_path = None

        upload_folder = app.config['UPLOAD_FOLDER']

        if afiche_file:
            afiche_filename = f"{codigo}-afiche.jpg"
            afiche_path = os.path.join(upload_folder, afiche_filename)

            image = Image.open(afiche_file)
            image.convert('RGB').save(afiche_path, 'JPEG')

            image.thumbnail((750, 750))
            resized_afiche_path = os.path.join(upload_folder, f"{codigo}-afiche-750.jpg")
            image.save(resized_afiche_path, 'JPEG')

        if fondo_file:
            fondo_filename = f"{codigo}-fondo.jpg"
            fondo_path = os.path.join(upload_folder, fondo_filename)

            image = Image.open(fondo_file)
            image.convert('RGB').save(fondo_path, 'JPEG')

        if programa_file:
            programa_filename = f"{codigo}-programa.pdf"
            programa_path = os.path.join(upload_folder, programa_filename)
            programa_file.save(programa_path)

        if certificado_file:
            certificado_filename = f"{codigo}-certificado.pdf"
            certificado_path = os.path.join(upload_folder, certificado_filename)
            certificado_file.save(certificado_path)

        if constancia_file:
            constancia_filename = f"{codigo}-constancia.pdf"
            constancia_path = os.path.join(upload_folder, constancia_filename)
            constancia_file.save(constancia_path)

        get_collection_eventos().insert_one({
            'nombre': nombre,
            'codigo': codigo,
            'region': region,
            'unidad_ejecutora': unidad_ejecutora,
            'lugar': lugar,
            'tipo': tipo,
            'modalidad': modalidad,
            'descripcion': descripcion,
            'cupos': cupos,
            'carga_horaria': int(carga_horaria),
            'fecha_inicio': fecha_inicio,
            'fecha_fin': fecha_fin,
            'dias_programados': dias_programados,
            'estado_evento': estado_evento,
            'afiche': afiche_path if afiche_file else None,
            'afiche_750': resized_afiche_path if afiche_file else None,
            'fondo': fondo_path if fondo_file else None,
            'programa': programa_path if programa_file else None,
            'certificado': certificado_path if certificado_file else None,
            'constancia': constancia_path if constancia_file else None,
            'timestamp': timestamp,
            'autor': autor_evento_id,
            'creado_por': current_user.id,
            'checkin_masivo': checkin_masivo,
            'concurso_poster': concurso_poster,
            'registro_abierto': registro_abierto,
            'lms_activo': lms_activo,
            'sin_otp': sin_otp,
            'certificado_solo_expositores': certificado_solo_expositores,
            'avales': avales,
            'instrumento': instrumento,
            'enlace_virtual': enlace_virtual
        })
        
        log_event(f"Usuario [{current_user.email}] ha creado el evento {codigo} exitosamente.")
        return redirect(url_for('events.mis_eventos'))

    equipo_docente_por_unidad = {}
    if current_user.rol == UserRole.SECRETARIO_DOCENCIA.value:
        equipo_docente_por_unidad = obtener_equipo_docente_por_unidad()
    return render_template('crear_evento.html', prefill=prefill,
                           equipo_docente_por_unidad=equipo_docente_por_unidad)


@events_bp.route('/eventos/<codigo_evento>/copiar')
@login_required
def copiar_evento(codigo_evento):
    from app.events.services import get_event_by_code, get_collection_eventos, error_tipo_graduacion

    evento = get_event_by_code(get_collection_eventos(), codigo_evento)

    if not evento:
        flash("Evento no encontrado", "danger")
        return redirect(url_for('events.listar_eventos'))

    error_graduacion = error_tipo_graduacion(
        evento.get('tipo', ''), rol=current_user.rol)
    if error_graduacion:
        flash(error_graduacion, 'danger')
        return redirect(url_for('events.mis_eventos'))

    campos_copiar = {
        'nombre': evento.get('nombre', ''),
        'region': evento.get('region', ''),
        'unidad_ejecutora': evento.get('unidad_ejecutora', ''),
        'lugar': evento.get('lugar', ''),
        'modalidad': evento.get('modalidad', ''),
        'tipo': evento.get('tipo', ''),
        'cupos': evento.get('cupos', ''),
        'carga_horaria': evento.get('carga_horaria', '0') or '0',
        'descripcion': evento.get('descripcion', ''),
    }
    
    return redirect(url_for('events.crear_evento', **campos_copiar))


@events_bp.route('/eventos/<codigo_evento>')
@login_required
def ver_evento(codigo_evento):
    from app.events.services import get_event_by_code, get_collection_eventos
    
    evento = get_event_by_code(get_collection_eventos(), codigo_evento)
    
    if not evento:
        abort(404)
    
    from app.events.services import get_collection_participantes, get_collection_usuarios
    from app.helpers import validate_certificate_template, validate_attendance_template
    
    collection_participantes = get_collection_participantes()
    collection_usuarios = get_collection_usuarios()
    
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

    return render_template('ver_evento.html', 
        evento=evento, 
        validate_certificate_template=validate_certificate_template, 
        validate_attendance_template=validate_attendance_template, 
        usuarios=usuarios, 
        autor_evento=autor_evento
    )


@events_bp.route('/eventos/<codigo_evento>/cambiar_autor', methods=['POST'])
@login_required
def cambiar_autor_evento(codigo_evento):
    from app.events.services import get_event_by_code, get_collection_eventos, get_collection_usuarios
    
    if current_user.rol != 'administrador':
        flash("No tienes permisos para realizar esta acción", "danger")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))
    
    nuevo_autor_id = request.form.get('nuevo_autor_id')
    if not nuevo_autor_id:
        flash("Selecciona un usuario", "danger")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))
    
    evento = get_event_by_code(get_collection_eventos(), codigo_evento)
    if not evento:
        flash("Evento no encontrado", "danger")
        return redirect(url_for('events.listar_eventos'))
    
    nuevo_autor = get_collection_usuarios().find_one({"_id": ObjectId(nuevo_autor_id)})
    if not nuevo_autor:
        flash("Usuario no encontrado", "danger")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))
    
    get_collection_eventos().update_one(
        {"codigo": codigo_evento},
        {"$set": {"autor": nuevo_autor_id}}
    )
    
    flash(f"Autor cambiado a {nuevo_autor.get('nombres', '')} {nuevo_autor.get('apellidos', '')} ({nuevo_autor.get('email', '')})", "success")
    return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))


@events_bp.route('/eventos/<codigo_evento>/editar', methods=['GET', 'POST'])
@login_required
def editar_evento(codigo_evento):
    from app.events.services import get_event_by_code, get_collection_eventos, check_user_can_edit_event, get_collection_participantes, error_tipo_graduacion
    from app import app
    import os
    from PIL import Image

    evento = get_event_by_code(get_collection_eventos(), codigo_evento)

    if not evento:
        flash("Evento no encontrado", "danger")
        return redirect(url_for('events.listar_eventos'))

    if not check_user_can_edit_event(evento, current_user, get_collection_participantes()):
        if evento.get('estado_evento') == 'cerrado':
            flash("Los eventos cerrados solo pueden ser editados por un administrador.", "danger")
        else:
            flash("No tienes permisos para editar este evento", "danger")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))
    
    if request.method == 'POST':
        nombre = request.form['nombre']
        region = request.form['region']
        unidad_ejecutora = request.form['unidad_ejecutora']
        lugar = request.form['lugar']
        # Sin 'tipo' en el POST se conserva el actual: la opción Graduación
        # se renderiza deshabilitada para quien no puede gestionarla.
        tipo = request.form.get('tipo', evento.get('tipo', ''))
        modalidad = request.form['modalidad']
        descripcion = request.form['descripcion']
        cupos = request.form['cupos']
        carga_horaria = request.form['carga_horaria'].strip()
        checkin_masivo = request.form.get('checkin_masivo') == 'on'
        concurso_poster = request.form.get('concurso_poster') == 'on'
        registro_abierto = request.form.get('registro_abierto') == 'on'
        lms_activo = request.form.get('lms_activo') == 'on'
        certificado_solo_expositores = request.form.get('certificado_solo_expositores') == 'on'
        avales = request.form.getlist('aval')
        # Registro sin OTP: quien no tiene el permiso no puede cambiarlo
        # (se preserva el valor actual); solo aplica a Presencial / Virtual
        # sincrónico sin LMS.
        if _tiene_permiso(current_user, 'evento_sin_otp'):
            sin_otp_solicitado = request.form.get('sin_otp') == 'on'
        else:
            sin_otp_solicitado = bool(evento.get('sin_otp', False))
        sin_otp = (
            sin_otp_solicitado
            and modalidad in ('Presencial', 'Virtual sincrónica')
            and not lms_activo
        )
        aval_cmp_tipo = request.form.get('aval_cmp_tipo')
        aval_cmp_horas = request.form.get('aval_cmp_horas')
        aval_cmp_codigo = request.form.get('aval_cmp_codigo')
        enlace_virtual = request.form.get('enlace_virtual', '').strip() or None
        fecha_inicio_str = request.form['fecha_inicio']
        fecha_fin_str = request.form['fecha_fin']

        if not carga_horaria or not carga_horaria.isdigit() or int(carga_horaria) < 1:
            flash('La carga horaria debe ser un número entero válido mayor a cero.', 'danger')
            return redirect(url_for('events.editar_evento', codigo_evento=codigo_evento))

        error_graduacion = error_tipo_graduacion(
            tipo, tipo_actual=evento.get('tipo', ''), rol=current_user.rol)
        if error_graduacion:
            flash(error_graduacion, 'danger')
            return redirect(url_for('events.editar_evento', codigo_evento=codigo_evento))

        fecha_inicio = datetime.strptime(fecha_inicio_str, '%Y-%m-%dT%H:%M')
        fecha_fin = datetime.strptime(fecha_fin_str, '%Y-%m-%dT%H:%M')

        # Días programados de actividad: manda la lista del organizador;
        # vacía significa el defecto (lunes a viernes del rango).
        from app.dias_evento import validar_dias_programados, dias_programados_por_defecto
        dias_canonicos, errores_dias = validar_dias_programados(
            request.form.get('dias_programados', ''), fecha_inicio, fecha_fin)
        if errores_dias:
            flash('Días programados no válidos: ' + '; '.join(errores_dias), 'danger')
            return redirect(url_for('events.editar_evento', codigo_evento=codigo_evento))
        dias_programados = dias_canonicos or [
            d.isoformat() for d in dias_programados_por_defecto(fecha_inicio, fecha_fin)]

        estado_evento = request.form.get('estado_evento', '')
        timestamp = request.form['timestamp']

        if estado_evento not in ('publicado', 'borrador', 'cerrado'):
            flash('Debe seleccionar un estado de evento válido.', 'danger')
            return redirect(url_for('events.editar_evento', codigo_evento=codigo_evento))

        afiche_file = request.files.get('afiche_evento')
        fondo_file = request.files.get('fondo_evento')
        programa_file = request.files.get('programa_evento')
        certificado_file = request.files.get('certificado_evento')
        constancia_file = request.files.get('constancia_evento')
        
        afiche_path = evento.get('afiche')
        fondo_path = evento.get('fondo')
        resized_afiche_path = evento.get('afiche_750')
        programa_path = evento.get('programa')
        certificado_path = evento.get('certificado')
        constancia_path = evento.get('constancia')
        
        upload_folder = app.config['UPLOAD_FOLDER']
        
        if afiche_file:
            afiche_filename = f"{codigo_evento}-afiche.jpg"
            afiche_path = os.path.join(upload_folder, afiche_filename)
            
            image = Image.open(afiche_file)
            image.convert('RGB').save(afiche_path, 'JPEG')
            
            image.thumbnail((750, 750))
            resized_afiche_path = os.path.join(upload_folder, f"{codigo_evento}-afiche-750.jpg")
            image.save(resized_afiche_path, 'JPEG')
        
        if fondo_file:
            fondo_filename = f"{codigo_evento}-fondo.jpg"
            fondo_path = os.path.join(upload_folder, fondo_filename)
            
            image = Image.open(fondo_file)
            image.convert('RGB').save(fondo_path, 'JPEG')
        
        if programa_file:
            programa_filename = f"{codigo_evento}-programa.pdf"
            programa_path = os.path.join(upload_folder, programa_filename)
            programa_file.save(programa_path)
        
        if certificado_file:
            certificado_filename = f"{codigo_evento}-certificado.pdf"
            certificado_path = os.path.join(upload_folder, certificado_filename)
            certificado_file.save(certificado_path)
        
        if constancia_file:
            constancia_filename = f"{codigo_evento}-constancia.pdf"
            constancia_path = os.path.join(upload_folder, constancia_filename)
            constancia_file.save(constancia_path)
        
        update_data = {
            'nombre': nombre,
            'region': region,
            'unidad_ejecutora': unidad_ejecutora,
            'lugar': lugar,
            'tipo': tipo,
            'modalidad': modalidad,
            'descripcion': descripcion,
            'cupos': cupos,
            'carga_horaria': int(carga_horaria),
            'fecha_inicio': fecha_inicio,
            'fecha_fin': fecha_fin,
            'dias_programados': dias_programados,
            'estado_evento': estado_evento,
            'afiche': afiche_path,
            'afiche_750': resized_afiche_path,
            'fondo': fondo_path,
            'programa': programa_path,
            'certificado': certificado_path,
            'constancia': constancia_path,
            'timestamp': timestamp,
            'checkin_masivo': checkin_masivo,
            'concurso_poster': concurso_poster,
            'registro_abierto': registro_abierto,
            'lms_activo': lms_activo,
            'sin_otp': sin_otp,
            'certificado_solo_expositores': certificado_solo_expositores,
            'avales': avales,
            'aval_cmp_tipo': aval_cmp_tipo,
            'aval_cmp_horas': aval_cmp_horas,
            'aval_cmp_codigo': aval_cmp_codigo,
            'enlace_virtual': enlace_virtual
        }
        
        get_collection_eventos().update_one(
            {"codigo": codigo_evento},
            {"$set": update_data}
        )
        
        log_event(f"Usuario [{current_user.email}] ha editado el evento {codigo_evento}.")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))
    
    return render_template('editar_evento.html', evento=evento)


@events_bp.route('/eventos/<codigo_evento>/metadatos', methods=['GET', 'POST'])
@login_required
def editar_metadatos(codigo_evento):
    from app.events.services import (
        get_event_by_code, get_collection_eventos, check_user_can_edit_event,
        get_collection_participantes, get_metadata_by_codigo, upsert_event_metadata,
        list_especialidades, create_especialidad, rename_especialidad, delete_especialidad,
    )

    evento = get_event_by_code(get_collection_eventos(), codigo_evento)
    if not evento:
        flash("Evento no encontrado", "danger")
        return redirect(url_for('events.listar_eventos'))

    if not check_user_can_edit_event(evento, current_user, get_collection_participantes()):
        flash("No tienes permisos para editar los metadatos de este evento", "danger")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))

    if request.method == 'POST':
        accion = request.form.get('accion', 'guardar')

        if accion == 'crear_especialidad':
            nombre = request.form.get('nueva_especialidad', '').strip()
            if nombre:
                create_especialidad(nombre, creada_por=str(current_user.id))
                flash(f'Especialidad "{nombre}" creada.', 'success')
            return redirect(url_for('events.editar_metadatos', codigo_evento=codigo_evento))

        if accion == 'renombrar_especialidad':
            viejo = request.form.get('old_nombre', '').strip()
            nuevo = request.form.get('new_nombre', '').strip()
            if viejo and nuevo:
                rename_especialidad(viejo, nuevo)
                flash('Especialidad renombrada.', 'success')
            return redirect(url_for('events.editar_metadatos', codigo_evento=codigo_evento))

        if accion == 'eliminar_especialidad':
            nombre = request.form.get('nombre_eliminar', '').strip()
            if nombre:
                delete_especialidad(nombre)
                flash('Especialidad eliminada.', 'success')
            return redirect(url_for('events.editar_metadatos', codigo_evento=codigo_evento))

        especialidades = request.form.getlist('especialidades')
        nueva = request.form.get('especialidad_nueva', '').strip()
        if nueva:
            existente = create_especialidad(nueva, creada_por=str(current_user.id))
            nombre_final = existente['nombre'] if existente and isinstance(existente, dict) else nueva
            if nombre_final not in especialidades:
                especialidades.append(nombre_final)

        upsert_event_metadata(codigo_evento, {
            'es_nuevo': request.form.get('es_nuevo') == 'on',
            'es_destacado': request.form.get('es_destacado') == 'on',
            'especialidades': [e.strip() for e in especialidades if e.strip()],
            'es_modulo_aprendizaje': request.form.get('es_modulo_aprendizaje') == 'on',
        }, actualizado_por=str(current_user.cedula))

        log_event(f"Usuario [{current_user.email}] ha actualizado metadatos del evento {codigo_evento}.")
        flash('Metadatos guardados correctamente.', 'success')
        return redirect(url_for('events.editar_metadatos', codigo_evento=codigo_evento))

    metadata = get_metadata_by_codigo(codigo_evento) or {}
    especialidades = list_especialidades()
    return render_template('editar_metadatos.html', evento=evento, metadata=metadata, especialidades=especialidades)


@events_bp.route('/eventos/<codigo_evento>/cerrar', methods=['POST'])
@login_required
def cerrar_evento(codigo_evento):
    from app.events.services import get_event_by_code, get_collection_eventos, check_user_can_edit_event, get_collection_participantes
    
    evento = get_event_by_code(get_collection_eventos(), codigo_evento)
    if not evento:
        flash("Evento no encontrado", "danger")
        return redirect(url_for('events.listar_eventos'))
    
    if not check_user_can_edit_event(evento, current_user, get_collection_participantes()):
        flash("No tienes permisos para cerrar este evento", "danger")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))
    
    get_collection_eventos().update_one(
        {"codigo": codigo_evento},
        {"$set": {"estado_evento": "cerrado"}}
    )
    
    log_event(f"Usuario [{current_user.email}] ha cerrado el evento {codigo_evento}.")
    flash(f"Evento {codigo_evento} cerrado exitosamente.", "success")
    return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))


@events_bp.route('/eventos/<codigo_evento>/eliminar', methods=['POST'])
@login_required
def eliminar_evento(codigo_evento):
    from app.events.services import get_event_by_code, get_collection_eventos, get_collection_participantes

    collection_participantes = get_collection_participantes()
    evento = get_event_by_code(get_collection_eventos(), codigo_evento)
    if not evento:
        flash("Evento no encontrado", "danger")
        return redirect(url_for('events.listar_eventos'))

    if evento.get('evento_padre') and evento.get('eventos_hijos'):
        flash("No puede eliminar un evento padre que tiene eventos hijos asignados.", "danger")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))

    es_autor = (str(current_user.id) == str(evento.get('autor')) or str(current_user.id) == str(evento.get('creado_por')))
    total_participantes = collection_participantes.count_documents({"codigo_evento": codigo_evento})

    if current_user.rol != 'administrador' and not (es_autor and total_participantes == 0):
        flash("No tienes permisos para eliminar este evento", "danger")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))

    get_collection_eventos().delete_one({"codigo": codigo_evento})

    log_event(f"Usuario [{current_user.email}] ha eliminado el evento {codigo_evento}.")
    flash(f"Evento {codigo_evento} eliminado exitosamente.", "success")
    return redirect(url_for('events.listar_eventos'))


@events_bp.route('/eventos/digitales')
@events_bp.route('/eventos/digitales/page/<int:page>')
@login_required
def listar_eventos_digitales(page=1):
    from app.events.services import (
        get_collection_eventos, 
        get_collection_participantes,
        get_collection_usuarios,
        get_collection_eva,
        paginate_events
    )
    
    eventos_por_pagina = 20

    if current_user.rol in ("denadoi", "administrador"):
        filtro = {
            "lms_activo": True,
            'registro_abierto': {'$ne': True}
        }
    else:
        filtro = {
            "$or": [
                {"autor": current_user.id},
                {"creado_por": current_user.id},
            ],
            "lms_activo": True,
            'registro_abierto': {'$ne': True}
        }
    
    eventos, total_eventos, total_paginas = paginate_events(
        get_collection_eventos(),
        filtro, 
        page, 
        eventos_por_pagina,
        sort_field="fecha_inicio",
        sort_order=-1
    )
    
    collection_participantes = get_collection_participantes()
    collection_usuarios = get_collection_usuarios()
    collection_eva = get_collection_eva()
    
    for evento in eventos:
        codigo_evento = evento["codigo"]
        
        es_organizador = collection_participantes.find_one({
            "codigo_evento": codigo_evento,
            "cedula": str(current_user.cedula),
            "rol": "coorganizador"
        }) is not None 
        evento["es_organizador"] = es_organizador
        
        evento["total_participantes"] = collection_participantes.count_documents({
            "codigo_evento": codigo_evento,
            "rol": "participante"
        })
        
        evento["total_contenidos"] = collection_eva.count_documents({
            "codigo_evento": codigo_evento
        })
        
        evento["total_examenes"] = collection_eva.count_documents({
            "codigo_evento": codigo_evento,
            "tipo": "examen"
        })
        
        evento["tiene_lms"] = evento["total_contenidos"] > 0
        enrich_event_with_authors(evento, collection_usuarios, collection_participantes)

    return render_template('docencia_digital.html',
        eventos=eventos,
        total_eventos=total_eventos,
        page=page,
        total_paginas=total_paginas
    )


@events_bp.route('/eventos/sesiones')
@events_bp.route('/eventos/sesiones/page/<int:page>')
@login_required
def mis_sesiones_docentes(page=1):
    from app.events.services import (
        get_collection_eventos, 
        get_collection_participantes,
        paginate_events
    )
    
    eventos_por_pagina = 20
    filtro = {
        "$or": [
            {"autor": current_user.id},
            {"creado_por": current_user.id},
        ],
        'registro_abierto': {'$ne': True},
        "tipo": "Sesión Docente"
    }
    
    eventos, total_eventos, total_paginas = paginate_events(
        get_collection_eventos(),
        filtro, 
        page, 
        eventos_por_pagina,
        sort_field="fecha_inicio",
        sort_order=-1
    )
    
    collection_participantes = get_collection_participantes()
    
    for evento in eventos:
        es_organizador = collection_participantes.find_one({
            "codigo_evento": evento["codigo"],
            "cedula": str(current_user.cedula),
            "rol": "coorganizador"
        }) is not None 
        evento["es_organizador"] = es_organizador
    
    return render_template('mis_sesiones_docentes.html',
        eventos=eventos,
        total_eventos=total_eventos,
        page=page,
        total_paginas=total_paginas
    )


@events_bp.route('/eventos/abiertos')
@events_bp.route('/eventos/abiertos/page/<int:page>')
@login_required
def listar_eventos_abiertos(page=1):
    from app.events.services import (
        get_collection_eventos, 
        get_collection_participantes,
        get_collection_usuarios,
        get_collection_eva,
        paginate_events
    )
    
    eventos_por_pagina = 20
    filtro = {
        "registro_abierto": True,
        "estado_evento": "publicado"
    }
    
    eventos, total_eventos, total_paginas = paginate_events(
        get_collection_eventos(),
        filtro, 
        page, 
        eventos_por_pagina,
        sort_field="fecha_inicio",
        sort_order=-1
    )
    
    collection_participantes = get_collection_participantes()
    collection_usuarios = get_collection_usuarios()
    collection_eva = get_collection_eva()
    
    for evento in eventos:
        codigo_evento = evento["codigo"]
        
        es_organizador = collection_participantes.find_one({
            "codigo_evento": codigo_evento,
            "cedula": str(current_user.cedula),
            "rol": "coorganizador"
        }) is not None 
        evento["es_organizador"] = es_organizador
        enrich_event_with_authors(evento, collection_usuarios, collection_participantes)

        evento["total_participantes"] = collection_participantes.count_documents({
            "codigo_evento": codigo_evento,
            "rol": "participante"
        })
        
        evento["total_contenidos"] = collection_eva.count_documents({
            "codigo_evento": codigo_evento
        })
        
        evento["total_examenes"] = collection_eva.count_documents({
            "codigo_evento": codigo_evento,
            "tipo": "examen"
        })
        
        evento["tiene_lms"] = evento["total_contenidos"] > 0
    
    return render_template('docencia_abiertas.html',
        eventos=eventos,
        total_eventos=total_eventos,
        page=page,
        total_paginas=total_paginas
    )


@events_bp.route('/bases-de-datos')
@events_bp.route('/bases-de-datos/page/<int:page>')
@login_required
def db_eventos(page=1):
    from app.events.services import (
        get_collection_eventos,
        paginate_events
    )
    
    if current_user.rol != 'administrador':
        flash('No tienes permiso para acceder a esta página.', 'error')
        return redirect(url_for('home'))
    
    eventos_por_pagina = 50
    
    eventos, total_eventos, total_paginas = paginate_events(
        get_collection_eventos(),
        {}, 
        page, 
        eventos_por_pagina,
        sort_field="fecha_inicio",
        sort_order=-1
    )
    
    campos = set()
    for evento in eventos:
        campos.update(evento.keys())
    
    campos_importantes = ['codigo_evento', 'nombre', 'fecha_inicio', 'fecha_fin', 'estado_evento', 'unidad_ejecutora', 'tipo', 'modalidad', 'carga_horaria']
    campos.update(campos_importantes)
    
    campos = sorted(campos)
    
    return render_template('bd.html',
        eventos=eventos,
        campos=campos,
        page=page,
        total_paginas=total_paginas,
        total_eventos=total_eventos)


@events_bp.route('/eventos/<codigo_evento>/participantes')
@login_required
def listar_participantes(codigo_evento):
    from app import listar_participantes as original
    return original(codigo_evento)


@events_bp.route('/registrar_ponente/<codigo_evento>', methods=['GET', 'POST'])
@login_required
def registrar_ponente(codigo_evento):
    from main_app import registrar_ponente as original
    return original(codigo_evento)


@events_bp.route('/registrar_organizador/<codigo_evento>', methods=['GET', 'POST'])
@login_required
def registrar_organizador(codigo_evento):
    from main_app import registrar_organizador as original
    return original(codigo_evento)


@events_bp.route('/registrar_extemporaneo/<codigo_evento>', methods=['GET', 'POST'])
@login_required
def registrar_extemporaneo(codigo_evento):
    from main_app import registrar_extemporaneo as original
    return original(codigo_evento)


@events_bp.route('/asistencia-controlada/<codigo_evento>')
@login_required
def checkin_evento(codigo_evento):
    from main_app import checkin_evento as original
    return original(codigo_evento)


@events_bp.route('/asistencia-controlada/<codigo_evento>/upload', methods=['GET', 'POST'])
@login_required
def upload_participantes_csv(codigo_evento):
    from main_app import upload_participantes_csv as original
    return original(codigo_evento)


@events_bp.route('/asistencia-controlada/<codigo_evento>/validar', methods=['GET', 'POST'])
@login_required
def validar_asistencia(codigo_evento):
    from main_app import validar_asistencia as original
    return original(codigo_evento)


@events_bp.route('/asistencia-controlada/<codigo_evento>/listado-preregistro')
@login_required
def listar_participantes_temporales(codigo_evento):
    from main_app import listar_participantes_temporales as original
    return original(codigo_evento)


@events_bp.route('/asistencia-controlada/<codigo_evento>/preregistro', methods=['GET', 'POST'])
@login_required
def preregistro_manual(codigo_evento):
    from main_app import preregistro_manual as original
    return original(codigo_evento)


@events_bp.route('/asistencia-controlada/<codigo_evento>/exportar')
@login_required
def export_checkin_data(codigo_evento):
    from main_app import export_checkin_data as original
    return original(codigo_evento)


@events_bp.route('/asistencia-controlada/<codigo_evento>/material')
@login_required
def listado_material_educativo(codigo_evento):
    from main_app import listado_material_educativo as original
    return original(codigo_evento)


@events_bp.route('/preregistro/<codigo_evento>', methods=['GET', 'POST'])
@login_required
def preregistro(codigo_evento):
    from main_app import preregistro as original
    return original(codigo_evento)


@events_bp.route('/bases-de-datos/participantes-huerfanos')
@events_bp.route('/tablero/bases-de-datos/participantes-huerfanos')
@events_bp.route('/tablero/bases-de-datos/participantes-huerfanos/page/<int:page>')
@login_required
def participantes_huerfanos(page=1):
    from main_app import participantes_huerfanos as original
    return original(page)


@events_bp.route('/bases-de-datos/evaluaciones')
@events_bp.route('/tablero/bases-de-datos/evaluaciones')
@events_bp.route('/tablero/bases-de-datos/evaluaciones/page/<int:page>')
@login_required
def db_evaluaciones(page=1):
    from main_app import db_evaluaciones as original
    return original(page)


@events_bp.route('/bases-de-datos/resultados-examenes')
@events_bp.route('/tablero/bases-de-datos/resultados-examenes')
@events_bp.route('/tablero/bases-de-datos/resultados-examenes/page/<int:page>')
@login_required
def db_resultados_examenes(page=1):
    from main_app import db_resultados_examenes as original
    return original(page)


@events_bp.route('/bases-de-datos/encuestas')
@events_bp.route('/tablero/bases-de-datos/encuestas')
@events_bp.route('/tablero/bases-de-datos/encuestas/page/<int:page>')
@login_required
def db_encuestas(page=1):
    from main_app import db_encuestas as original
    return original(page)


@events_bp.route('/eventos-padre/crear', methods=['GET', 'POST'])
@login_required
def crear_evento_padre():
    from app.events.services import obtener_codigo_unico, get_collection_eventos, error_tipo_graduacion
    from app import app
    import os
    from PIL import Image

    if current_user.rol == UserRole.SECRETARIO_DOCENCIA.value:
        flash('El rol secretaría no puede crear eventos padre.', 'danger')
        return redirect(url_for('events.mis_eventos'))

    if request.method == 'POST':
        nombre = request.form['nombre']
        region = request.form['region']
        unidad_ejecutora = request.form['unidad_ejecutora']
        lugar = request.form.get('lugar', '')
        tipo = request.form['tipo']
        modalidad = request.form['modalidad']
        descripcion = request.form.get('descripcion', '')
        estado_evento = request.form.get('estado_evento', 'borrador')
        enlace_virtual = request.form.get('enlace_virtual', '').strip() or None
        eventos_hijos = [c.strip() for c in request.form.get('eventos_hijos', '').split(',') if c.strip()]

        error_graduacion = error_tipo_graduacion(tipo, rol=current_user.rol)
        if error_graduacion:
            flash(error_graduacion, 'danger')
            return redirect(url_for('events.crear_evento_padre'))

        if estado_evento not in ('publicado', 'borrador'):
            flash('Debe seleccionar un estado de publicación válido.', 'danger')
            return redirect(url_for('events.crear_evento_padre'))

        codigo = obtener_codigo_unico(get_collection_eventos())

        afiche_file = request.files.get('afiche_evento')
        fondo_file = request.files.get('fondo_evento')
        programa_file = request.files.get('programa_evento')
        certificado_file = request.files.get('certificado_evento')
        constancia_file = request.files.get('constancia_evento')

        afiche_path = None
        fondo_path = None
        programa_path = None
        certificado_path = None
        constancia_path = None
        resized_afiche_path = None

        upload_folder = app.config['UPLOAD_FOLDER']

        if afiche_file:
            afiche_filename = f"{codigo}-afiche.jpg"
            afiche_path = os.path.join(upload_folder, afiche_filename)
            image = Image.open(afiche_file)
            image.convert('RGB').save(afiche_path, 'JPEG')
            image.thumbnail((750, 750))
            resized_afiche_path = os.path.join(upload_folder, f"{codigo}-afiche-750.jpg")
            image.save(resized_afiche_path, 'JPEG')

        if fondo_file:
            fondo_filename = f"{codigo}-fondo.jpg"
            fondo_path = os.path.join(upload_folder, fondo_filename)
            image = Image.open(fondo_file)
            image.convert('RGB').save(fondo_path, 'JPEG')

        if programa_file:
            programa_filename = f"{codigo}-programa.pdf"
            programa_path = os.path.join(upload_folder, programa_filename)
            programa_file.save(programa_path)

        if certificado_file:
            certificado_filename = f"{codigo}-certificado.pdf"
            certificado_path = os.path.join(upload_folder, certificado_filename)
            certificado_file.save(certificado_path)

        if constancia_file:
            constancia_filename = f"{codigo}-constancia.pdf"
            constancia_path = os.path.join(upload_folder, constancia_filename)
            constancia_file.save(constancia_path)

        from datetime import datetime
        get_collection_eventos().insert_one({
            'nombre': nombre,
            'codigo': codigo,
            'region': region,
            'unidad_ejecutora': unidad_ejecutora,
            'lugar': lugar,
            'tipo': tipo,
            'modalidad': modalidad,
            'descripcion': descripcion,
            'cupos': '0',
            'carga_horaria': '0',
            'fecha_inicio': datetime.now(),
            'fecha_fin': datetime.now(),
            'estado_evento': estado_evento,
            'afiche': afiche_path,
            'afiche_750': resized_afiche_path,
            'fondo': fondo_path,
            'programa': programa_path,
            'certificado': certificado_path,
            'constancia': constancia_path,
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'autor': current_user.id,
            'creado_por': current_user.id,
            'checkin_masivo': False,
            'concurso_poster': False,
            'registro_abierto': False,
            'lms_activo': False,
            'evento_padre': True,
            'eventos_hijos': eventos_hijos,
            'avales': [],
            'instrumento': 'encuesta_v2',
            'enlace_virtual': enlace_virtual
        })

        log_event(f"Usuario [{current_user.email}] ha creado el evento padre {codigo} exitosamente.")
        return redirect(url_for('events.mis_eventos'))

    return render_template('crear_evento_padre.html')


@events_bp.route('/eventos-padre/<codigo_evento>/editar', methods=['GET', 'POST'])
@login_required
def editar_evento_padre(codigo_evento):
    from app.events.services import get_event_by_code, get_collection_eventos, check_user_can_edit_event, get_collection_participantes, error_tipo_graduacion
    from app import app
    import os
    from PIL import Image
    from datetime import datetime

    evento = get_event_by_code(get_collection_eventos(), codigo_evento)

    if not evento:
        flash("Evento no encontrado", "danger")
        return redirect(url_for('events.listar_eventos'))

    if not check_user_can_edit_event(evento, current_user, get_collection_participantes()):
        flash("No tienes permisos para editar este evento", "danger")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))

    if request.method == 'POST':
        nombre = request.form['nombre']
        region = request.form['region']
        unidad_ejecutora = request.form['unidad_ejecutora']
        lugar = request.form.get('lugar', '')
        # Sin 'tipo' en el POST se conserva el actual (opción Graduación
        # deshabilitada para quien no puede gestionarla).
        tipo = request.form.get('tipo', evento.get('tipo', ''))
        modalidad = request.form['modalidad']
        descripcion = request.form.get('descripcion', '')
        estado_evento = request.form.get('estado_evento', 'borrador')
        enlace_virtual = request.form.get('enlace_virtual', '').strip() or None
        eventos_hijos = [c.strip() for c in request.form.get('eventos_hijos', '').split(',') if c.strip()]

        error_graduacion = error_tipo_graduacion(
            tipo, tipo_actual=evento.get('tipo', ''), rol=current_user.rol)
        if error_graduacion:
            flash(error_graduacion, 'danger')
            return redirect(url_for('events.editar_evento_padre', codigo_evento=codigo_evento))

        if estado_evento not in ('publicado', 'borrador', 'cerrado'):
            flash('Debe seleccionar un estado de evento válido.', 'danger')
            return redirect(url_for('events.editar_evento_padre', codigo_evento=codigo_evento))

        afiche_file = request.files.get('afiche_evento')
        fondo_file = request.files.get('fondo_evento')
        programa_file = request.files.get('programa_evento')
        certificado_file = request.files.get('certificado_evento')
        constancia_file = request.files.get('constancia_evento')

        afiche_path = evento.get('afiche')
        fondo_path = evento.get('fondo')
        resized_afiche_path = evento.get('afiche_750')
        programa_path = evento.get('programa')
        certificado_path = evento.get('certificado')
        constancia_path = evento.get('constancia')

        upload_folder = app.config['UPLOAD_FOLDER']

        if afiche_file:
            afiche_filename = f"{codigo_evento}-afiche.jpg"
            afiche_path = os.path.join(upload_folder, afiche_filename)
            image = Image.open(afiche_file)
            image.convert('RGB').save(afiche_path, 'JPEG')
            image.thumbnail((750, 750))
            resized_afiche_path = os.path.join(upload_folder, f"{codigo_evento}-afiche-750.jpg")
            image.save(resized_afiche_path, 'JPEG')

        if fondo_file:
            fondo_filename = f"{codigo_evento}-fondo.jpg"
            fondo_path = os.path.join(upload_folder, fondo_filename)
            image = Image.open(fondo_file)
            image.convert('RGB').save(fondo_path, 'JPEG')

        if programa_file:
            programa_filename = f"{codigo_evento}-programa.pdf"
            programa_path = os.path.join(upload_folder, programa_filename)
            programa_file.save(programa_path)

        if certificado_file:
            certificado_filename = f"{codigo_evento}-certificado.pdf"
            certificado_path = os.path.join(upload_folder, certificado_filename)
            certificado_file.save(certificado_path)

        if constancia_file:
            constancia_filename = f"{codigo_evento}-constancia.pdf"
            constancia_path = os.path.join(upload_folder, constancia_filename)
            constancia_file.save(constancia_path)

        update_data = {
            'nombre': nombre,
            'region': region,
            'unidad_ejecutora': unidad_ejecutora,
            'lugar': lugar,
            'tipo': tipo,
            'modalidad': modalidad,
            'descripcion': descripcion,
            'estado_evento': estado_evento,
            'afiche': afiche_path,
            'afiche_750': resized_afiche_path,
            'fondo': fondo_path,
            'programa': programa_path,
            'certificado': certificado_path,
            'constancia': constancia_path,
            'eventos_hijos': eventos_hijos,
            'enlace_virtual': enlace_virtual
        }

        get_collection_eventos().update_one(
            {"codigo": codigo_evento},
            {"$set": update_data}
        )

        log_event(f"Usuario [{current_user.email}] ha editado el evento padre {codigo_evento}.")
        return redirect(url_for('events.ver_evento', codigo_evento=codigo_evento))

    return render_template('editar_evento_padre.html', evento=evento)