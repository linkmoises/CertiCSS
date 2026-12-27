from datetime import datetime, timedelta
from typing import Optional, Tuple, List, Dict, Any
import re
import unicodedata


_collection_eventos = None
_collection_participantes = None
_collection_usuarios = None
_collection_preregistro = None
_collection_eva = None
_collection_eventos_metadata = None
_collection_especialidades = None
_collection_unidades = None


def init_events_services(collection_eventos, collection_participantes, collection_usuarios, collection_preregistro, collection_eva=None, collection_eventos_metadata=None, collection_especialidades=None, collection_unidades=None):
    global _collection_eventos, _collection_participantes, _collection_usuarios, _collection_preregistro, _collection_eva, _collection_eventos_metadata, _collection_especialidades, _collection_unidades
    _collection_eventos = collection_eventos
    _collection_participantes = collection_participantes
    _collection_usuarios = collection_usuarios
    _collection_preregistro = collection_preregistro
    _collection_eva = collection_eva
    _collection_eventos_metadata = collection_eventos_metadata
    _collection_especialidades = collection_especialidades
    _collection_unidades = collection_unidades

    if _collection_eventos_metadata is not None:
        try:
            _collection_eventos_metadata.create_index('codigo_evento', unique=True)
        except Exception:
            pass


def get_collection_eventos():
    return _collection_eventos


def get_collection_participantes():
    return _collection_participantes


def get_collection_usuarios():
    return _collection_usuarios


def get_collection_unidades():
    return _collection_unidades


ROLES_EQUIPO_DOCENTE = (
    'subdirector-docencia',
    'coordinador-local',
    'coordinador-departamental',
)
ETIQUETAS_EQUIPO_DOCENTE = {
    'subdirector-docencia': 'Subdirector de Docencia e Investigación',
    'coordinador-local': 'Coordinador Local de Docencia e Investigación',
    'coordinador-departamental': 'Coordinador de Docencia de Servicio',
}
_ORDEN_EQUIPO_DOCENTE = {
    'subdirector-docencia': 0,
    'coordinador-local': 1,
    'coordinador-departamental': 2,
}


def _formatear_equipo_docente(usuario):
    nombre = (
        f"{usuario.get('nombres') or ''} {usuario.get('apellidos') or ''}"
    ).strip() or 'Sin nombre'
    rol = usuario.get('rol', '')
    rol_legible = ETIQUETAS_EQUIPO_DOCENTE.get(rol, rol)
    departamento = (usuario.get('departamento') or '').strip()
    etiqueta = f"{nombre} — {rol_legible}"
    if departamento:
        etiqueta += f" · {departamento}"
    return {
        'id': str(usuario.get('_id', '')),
        'nombre': nombre,
        'rol': rol,
        'rol_legible': rol_legible,
        'departamento': departamento,
        'etiqueta': etiqueta,
    }


def obtener_equipo_docente_por_unidad(collection_usuarios=None, collection_unidades=None):
    """Equipo docente activo por unidad, para el selector de responsable.

    Devuelve `{region_slug|nombre_unidad: [coordinador, ...]}`. Si el nombre de
    la unidad es homónimo de otra, filtra por la región de la unidad.
    """
    from app.unidades_data import (
        nombres_equivalentes,
        region_de_unidad,
        region_usuario_de_unidad,
    )

    collection_usuarios = collection_usuarios or get_collection_usuarios()
    collection_unidades = collection_unidades or get_collection_unidades()
    if collection_usuarios is None or collection_unidades is None:
        return {}

    unidades = list(collection_unidades.find(
        {"activo": True, "categoria": {"$ne": "administrativa"}}))
    usuarios = list(collection_usuarios.find(
        {"activo": True, "rol": {"$in": list(ROLES_EQUIPO_DOCENTE)}}))

    alias_a_unidades = {}
    for idx, unidad in enumerate(unidades):
        for nombre in nombres_equivalentes(unidad):
            alias_a_unidades.setdefault(nombre, set()).add(idx)

    resultado = {}
    for unidad in unidades:
        nombres = set(nombres_equivalentes(unidad))
        es_homonimo = any(len(alias_a_unidades.get(n, ())) > 1 for n in nombres)
        region_usuario = region_usuario_de_unidad(unidad)
        equipo = [
            u for u in usuarios
            if u.get('unidad_ejecutora') in nombres
            and (not es_homonimo or u.get('region') == region_usuario)
        ]
        equipo.sort(key=lambda u: (
            _ORDEN_EQUIPO_DOCENTE.get(u.get('rol', ''), 99),
            (u.get('departamento') or '').strip().lower(),
            (u.get('apellidos') or '').lower(),
            (u.get('nombres') or '').lower(),
        ))
        clave = f"{region_de_unidad(unidad)}|{unidad.get('nombre', '')}"
        resultado[clave] = [_formatear_equipo_docente(u) for u in equipo]
    return resultado


def buscar_responsable_evento(responsable_id, unidad_nombre, region_slug,
                              collection_usuarios=None, collection_unidades=None):
    """Devuelve el coordinador elegido si pertenece al equipo docente de la unidad."""
    if not responsable_id:
        return None
    mapa = obtener_equipo_docente_por_unidad(
        collection_usuarios=collection_usuarios,
        collection_unidades=collection_unidades,
    )
    candidatos = mapa.get(f"{region_slug}|{unidad_nombre}")
    if candidatos is None:
        coincidencias = [
            equipo for clave, equipo in mapa.items()
            if clave.endswith(f"|{unidad_nombre}")
        ]
        if len(coincidencias) == 1:
            candidatos = coincidencias[0]
    for coordinador in candidatos or []:
        if str(coordinador.get('id')) == str(responsable_id):
            return coordinador
    return None


def resolver_autor_creacion_evento(responsable_id, unidad_nombre, region_slug, usuario,
                                   collection_usuarios=None, collection_unidades=None):
    """Devuelve `(autor_id, error)` al crear un evento.

    Para secretaría, `autor` es el coordinador responsable elegido; para el
    resto de roles, el autor es la propia cuenta creadora (comportamiento previo).
    """
    if getattr(usuario, 'rol', None) != 'secretario-docencia':
        return getattr(usuario, 'id', None), None
    responsable_id = (responsable_id or '').strip()
    if not responsable_id:
        return None, 'Seleccione un coordinador responsable del equipo docente de la unidad.'
    coordinador = buscar_responsable_evento(
        responsable_id, unidad_nombre, region_slug,
        collection_usuarios=collection_usuarios,
        collection_unidades=collection_unidades,
    )
    if not coordinador:
        return None, 'Seleccione un coordinador responsable válido del equipo docente de la unidad.'
    return coordinador['id'], None


def enrich_event_with_authors(evento, collection_usuarios, collection_participantes):
    from bson.objectid import ObjectId
    if evento.get("autor"):
        evento["autor_info"] = collection_usuarios.find_one(
            {"_id": ObjectId(evento["autor"])},
            {"nombres": 1, "apellidos": 1, "foto": 1}
        )
    coorganizadores = list(collection_participantes.find({
        "codigo_evento": evento.get("codigo"),
        "rol": "coorganizador"
    }))
    coorganizadores_info = []
    cedulas_vistas = set()
    for coorg in coorganizadores:
        # El mismo coorganizador puede estar registrado más de una vez
        # (registros históricos en fechas distintas). Solo se muestra una vez.
        if coorg["cedula"] in cedulas_vistas:
            continue
        cedulas_vistas.add(coorg["cedula"])
        usuario = collection_usuarios.find_one({"cedula": coorg["cedula"]})
        if usuario:
            coorganizadores_info.append(usuario)
        else:
            coorganizadores_info.append({
                "nombres": coorg["nombres"],
                "apellidos": coorg["apellidos"],
                "foto": None,
                "_id": None
            })
    evento["coorganizadores_info"] = coorganizadores_info
    return evento


def get_collection_preregistro():
    return _collection_preregistro


def get_collection_eva():
    return _collection_eva


def get_collection_eventos_metadata():
    return _collection_eventos_metadata


def get_collection_especialidades():
    return _collection_especialidades


def get_metadata_by_codigo(codigo_evento):
    if _collection_eventos_metadata is None:
        return None
    return _collection_eventos_metadata.find_one({'codigo_evento': codigo_evento})


def get_metadata_map(codigos):
    if _collection_eventos_metadata is None:
        return {}
    docs = _collection_eventos_metadata.find({'codigo_evento': {'$in': list(codigos)}})
    return {d['codigo_evento']: d for d in docs}


def upsert_event_metadata(codigo_evento, data, actualizado_por=None):
    if _collection_eventos_metadata is None:
        return None
    data = dict(data)
    data['actualizado_en'] = datetime.now()
    if actualizado_por:
        data['actualizado_por'] = actualizado_por
    return _collection_eventos_metadata.update_one(
        {'codigo_evento': codigo_evento},
        {'$set': data, '$setOnInsert': {'codigo_evento': codigo_evento}},
        upsert=True
    )


def list_especialidades():
    if _collection_especialidades is None:
        return []
    return sorted(_collection_especialidades.find(), key=lambda e: e.get('nombre', '').lower())


def create_especialidad(nombre, creada_por=None):
    nombre = (nombre or '').strip()
    if not nombre or _collection_especialidades is None:
        return None
    existente = _collection_especialidades.find_one({'nombre': {'$regex': f'^{re.escape(nombre)}$', '$options': 'i'}})
    if existente:
        return existente
    doc = {'nombre': nombre, 'creada_por': creada_por, 'fecha': datetime.now()}
    _collection_especialidades.insert_one(doc)
    return doc


def rename_especialidad(old_nombre, new_nombre):
    new_nombre = (new_nombre or '').strip()
    if not new_nombre or _collection_especialidades is None:
        return False
    _collection_especialidades.update_one({'nombre': old_nombre}, {'$set': {'nombre': new_nombre}})
    if _collection_eventos_metadata is not None:
        for doc in _collection_eventos_metadata.find({'especialidades': old_nombre}):
            nuevas = [new_nombre if e == old_nombre else e for e in doc.get('especialidades', [])]
            _collection_eventos_metadata.update_one({'_id': doc['_id']}, {'$set': {'especialidades': nuevas}})
    return True


def delete_especialidad(nombre):
    if _collection_especialidades is None:
        return False
    _collection_especialidades.delete_one({'nombre': nombre})
    if _collection_eventos_metadata is not None:
        _collection_eventos_metadata.update_many(
            {'especialidades': nombre},
            {'$pull': {'especialidades': nombre}}
        )
    return True


def parse_event_date(date_value):
    from app.template_selection import parse_event_date as parse_date
    return parse_date(date_value)


def generate_nanoid(cedula, codigo_evento, titulo_ponencia=None):
    from app.helpers import generate_nanoid as _generate_nanoid
    return _generate_nanoid(cedula, codigo_evento, titulo_ponencia)


def obtener_codigo_unico(collection_eventos):
    from app.helpers import obtener_codigo_unico as _obtener_codigo_unico
    return _obtener_codigo_unico(collection_eventos)


def log_event(message):
    from app.logs import log_event as _log_event
    return _log_event(message)


def cargar_funcionarios_css(db):
    from app import cargar_funcionarios_css as _cargar_funcionarios_css
    return _cargar_funcionarios_css()


def format_event_stats(collection_eventos, collection_participantes, collection_usuarios, current_user, exclude_open_registration=True):
    inicio_hoy = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    fin_hoy = inicio_hoy.replace(hour=23, minute=59, second=59, microsecond=999999)
    
    query_filter = {}
    if exclude_open_registration:
        query_filter['registro_abierto'] = {'$ne': True}
    
    total_eventos = collection_eventos.count_documents(query_filter)
    
    eventos_cursor = collection_eventos.find({
        "$or": [
            {"fecha_inicio": {"$gte": inicio_hoy}},
            {
                "fecha_inicio": {"$lte": fin_hoy},
                "fecha_fin": {"$gte": inicio_hoy}
            }
        ],
        "estado_evento": {"$ne": "borrador"},
        **query_filter
    }).sort("fecha_inicio", 1).limit(5)

    eventos = list(eventos_cursor)

    for evento in eventos:
        from bson.objectid import ObjectId
        es_organizador = collection_participantes.find_one({
            "codigo_evento": evento.get("codigo"),
            "cedula": str(current_user.cedula),
            "rol": "coorganizador",
        }) is not None or ((str(current_user.id) == str(evento.get("autor")) or str(current_user.id) == str(evento.get("creado_por"))))
        evento["es_organizador"] = es_organizador
        
        enrich_event_with_authors(evento, collection_usuarios, collection_participantes)

    return {
        'total_eventos': total_eventos,
        'eventos': eventos,
        'num_eventos': len(eventos)
    }


def get_event_dates(evento):
    fecha_inicio = parse_event_date(evento.get('fecha_inicio'))
    fecha_fin = parse_event_date(evento.get('fecha_fin'))
    
    if not fecha_inicio:
        return []
    
    if not fecha_fin or fecha_inicio.date() == fecha_fin.date():
        return [fecha_inicio.strftime('%Y-%m-%d')]
    
    dates = []
    current_date = fecha_inicio
    while current_date.date() <= fecha_fin.date():
        dates.append(current_date.strftime('%Y-%m-%d'))
        current_date += timedelta(days=1)
    
    return dates


def extract_extemporaneous_form_data(request_form):
    return {
        'nombres': request_form.get('nombres', '').strip(),
        'apellidos': request_form.get('apellidos', '').strip(),
        'cedula': request_form.get('cedula', '').strip(),
        'perfil_profesional': request_form.get('perfil_profesional', '').strip(),
        'region': request_form.get('region', '').strip(),
        'unidad': request_form.get('unidad', '').strip(),
        'fecha_evento': request_form.get('fecha_evento', '').strip(),
        'registro_extemporaneo': request_form.get('registro_extemporaneo') == 'true'
    }


def validate_extemporaneous_form_data(form_data, evento):
    errors = []
    
    required_fields = ['nombres', 'apellidos', 'cedula', 'perfil_profesional', 'region', 'unidad']
    field_names = {
        'nombres': 'Nombres',
        'apellidos': 'Apellidos', 
        'cedula': 'Cédula',
        'perfil_profesional': 'Perfil profesional',
        'region': 'Región',
        'unidad': 'Unidad'
    }
    
    for field in required_fields:
        if not form_data.get(field):
            errors.append(f'{field_names[field]} es requerido.')
    
    if form_data.get('cedula'):
        cedula = form_data['cedula']
        cedula_pattern = r'^(PE|E|N|\d{1,2}(AV|PI)?)-\d{1,4}-\d{1,6}$|^[A-Z]{2}\d{6,20}$'
        if not re.match(cedula_pattern, cedula):
            errors.append('Formato de cédula inválido.')
    
    if evento:
        fecha_inicio = parse_event_date(evento.get('fecha_inicio'))
        fecha_fin = parse_event_date(evento.get('fecha_fin'))
        
        if fecha_inicio and fecha_fin and fecha_inicio.date() != fecha_fin.date():
            if not form_data.get('fecha_evento'):
                errors.append('Debe seleccionar una fecha para este evento de múltiples días.')
            else:
                try:
                    selected_date = datetime.strptime(form_data['fecha_evento'], '%Y-%m-%d').date()
                    if selected_date < fecha_inicio.date() or selected_date > fecha_fin.date():
                        errors.append('La fecha seleccionada no está dentro del rango del evento.')
                except ValueError:
                    errors.append('Formato de fecha inválido.')
    
    return len(errors) == 0, errors


def check_duplicate_extemporaneous_registration(cedula, codigo_evento, collection_participantes, fecha_evento=None):
    if not fecha_evento:
        fecha_evento = datetime.now().strftime('%Y-%m-%d')
    
    indice_registro = datetime.strptime(fecha_evento, '%Y-%m-%d').strftime('%Y%m%d')
    
    existing_registration = collection_participantes.find_one({
        "cedula": cedula,
        "codigo_evento": codigo_evento,
        "rol": "participante",
        "$or": [
            {"fecha_evento": fecha_evento},
            {"indice_registro": indice_registro}
        ]
    })
    
    if existing_registration:
        existing_fecha = existing_registration.get('fecha_evento')
        existing_indice = existing_registration.get('indice_registro')
        
        is_same_date = (
            existing_fecha == fecha_evento or 
            existing_indice == indice_registro
        )
        
        if is_same_date:
            return True, "El participante ya está registrado en este evento para la fecha seleccionada."
    
    return False, None


# El tipo Graduación está reservado a denadoi y administradores: ni la
# plantilla (ocultar la opción) ni el rol de autor/coorganizador bastan,
# el gate debe aplicarse en el servidor en cada handler que asigna `tipo`.
TIPO_GRADUACION = 'Graduación'
ROLES_TIPO_GRADUACION = ('administrador', 'denadoi')


def es_tipo_graduacion(tipo):
    """True si `tipo` es Graduación, sin importar mayúsculas ni tildes."""
    if not tipo:
        return False
    normalizado = unicodedata.normalize('NFD', str(tipo).strip().lower())
    sin_tildes = ''.join(
        c for c in normalizado if unicodedata.category(c) != 'Mn')
    return sin_tildes == 'graduacion'


def es_evento_solo_constancia(evento):
    """True si el evento es de tipo Graduación.

    Graduación no lleva certificado: solo genera constancia de asistencia
    y sin encuesta previa (la encuesta condiciona el certificado académico,
    no la constancia). La constancia conserva el bloqueo por horario de
    finalización de los eventos regulares.
    """
    if not evento:
        return False
    return es_tipo_graduacion(evento.get('tipo', ''))


def rol_puede_gestionar_graduacion(rol):
    return rol in ROLES_TIPO_GRADUACION


def error_tipo_graduacion(tipo_solicitado, tipo_actual=None, rol=None):
    """Mensaje de error si el rol no puede asignar el tipo solicitado.

    Devuelve None cuando la asignación es válida. Un usuario sin privilegio
    puede conservar Graduación en un evento que ya la tiene (editar otros
    campos), pero no asignarla a un evento nuevo ni cambiarla en ninguna
    dirección. Los demás tipos no se ven afectados.
    """
    if rol_puede_gestionar_graduacion(rol):
        return None
    if es_tipo_graduacion(tipo_solicitado) and not es_tipo_graduacion(tipo_actual):
        return ('Solo denadoi y los administradores pueden asignar el tipo '
                'Graduación a un evento.')
    if es_tipo_graduacion(tipo_actual) and not es_tipo_graduacion(tipo_solicitado):
        return ('Solo denadoi y los administradores pueden cambiar el tipo '
                'de un evento de graduación.')
    return None


def check_user_can_edit_event(evento, current_user, collection_participantes):
    # Los eventos cerrados solo pueden ser editados por un administrador
    if evento.get('estado_evento') == 'cerrado' and current_user.rol != 'administrador':
        return False

    if current_user.rol == 'administrador':
        return True
    
    if current_user.rol == 'denadoi':
        return True
    
    if (str(current_user.id) == str(evento.get('autor')) or str(current_user.id) == str(evento.get('creado_por'))):
        return True
    
    es_organizador = collection_participantes.find_one({
        "codigo_evento": evento.get('codigo'),
        "cedula": str(current_user.cedula),
        "rol": {"$in": ["organizador", "coorganizador"]}
    }) is not None
    
    return es_organizador


def check_user_can_register_extemporaneo(evento, current_user, collection_participantes):
    es_organizador = collection_participantes.find_one({
        "codigo_evento": evento.get('codigo'),
        "cedula": current_user.cedula,
        "rol": {"$in": ["organizador", "coorganizador"]}
    }) is not None
    
    puede_registrar = (
        current_user.rol == 'administrador' or
        (evento.get('estado_evento') != 'cerrado' and (
            current_user.rol == 'denadoi' or
            (current_user.id == evento.get('autor') or current_user.id == evento.get('creado_por')) or
            es_organizador
        ))
    )
    
    return puede_registrar


def get_upcoming_events(collection_eventos, exclude_open_registration=True, limit=20):
    inicio_hoy = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
    
    filtro = {'fecha_inicio': {'$gte': inicio_hoy}}
    if exclude_open_registration:
        filtro['registro_abierto'] = {'$ne': True}
    
    return list(collection_eventos.find(filtro).sort('fecha_inicio').limit(limit))


def get_past_events(collection_eventos, exclude_open_registration=True, limit=20):
    ahora = datetime.utcnow()
    
    filtro = {"fecha_inicio": {"$lt": ahora}}
    if exclude_open_registration:
        filtro['registro_abierto'] = {'$ne': True}
    
    return list(collection_eventos.find(filtro).sort("fecha_inicio", -1).limit(limit))


def get_user_events(collection_eventos, user_id, exclude_open_registration=True, event_type=None, limit=20):
    filtro = {"$or": [{"autor": user_id}, {"creado_por": user_id}]}
    if exclude_open_registration:
        filtro['registro_abierto'] = {'$ne': True}
    if event_type:
        filtro['tipo'] = event_type
    
    return list(collection_eventos.find(filtro).sort("fecha_inicio", -1).limit(limit))


def paginate_events(collection_eventos, filtro, page=1, per_page=20, sort_field="fecha_inicio", sort_order=-1):
    skip = (page - 1) * per_page
    
    total = collection_eventos.count_documents(filtro)
    total_pages = (total + per_page - 1) // per_page
    
    eventos = list(
        collection_eventos.find(filtro)
        .sort(sort_field, sort_order)
        .skip(skip)
        .limit(per_page)
    )
    
    return eventos, total, total_pages


def get_event_by_code(collection_eventos, codigo_evento):
    return collection_eventos.find_one({"codigo": codigo_evento})


def create_event(collection_eventos, event_data):
    return collection_eventos.insert_one(event_data)


def update_event(collection_eventos, codigo_evento, update_data):
    return collection_eventos.update_one({"codigo": codigo_evento}, {"$set": update_data})


def delete_event(collection_eventos, codigo_evento):
    return collection_eventos.delete_one({"codigo": codigo_evento})


def close_event(collection_eventos, codigo_evento):
    return collection_eventos.update_one(
        {"codigo": codigo_evento},
        {"$set": {"estado_evento": "cerrado"}}
    )