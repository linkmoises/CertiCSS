"""Agenda interna del tablero (/tablero/agenda).

Vista mensual navegable (enero-diciembre de cada año) con dos tipos de
marcas por día:
- Convocatorias publicadas: marca en su fecha de examen, con enlace a la
  página pública (/docencia/convocatorias/<slug>).
- Actividades (eventos) de la unidad ejecutora del usuario logueado en
  modalidad Presencial, Híbrida o Virtual sincrónica. No aparecen
  actividades de otras unidades ejecutoras.

Los borradores (convocatorias y actividades) también se muestran, en gris,
para detectar solapes de fechas antes de publicar. Es una vista interna:
las convocatorias borrador enlazan igual a su ruta pública, que solo
responde si están publicadas.

Por ahora la visibilidad está restringida al rol DENADOI (fase de pruebas):
la ruta responde 403 a cualquier otro rol y el menú lateral solo se lo
muestra a DENADOI.

Reuniones internas: compromiso liviano en su propia colección
(`reuniones_internas`), separado de los eventos docentes para que ninguna
ruta pública pueda mostrarlos. Mismo gate de rol en su CRUD; las series
pueden repetirse (semanal, quincenal o mensual) hasta una fecha de fin.
"""

from calendar import monthrange
from datetime import date, datetime, time, timedelta

from flask import (Blueprint, abort, flash, redirect, render_template,
                   request, url_for)
from flask_login import current_user, login_required

from app.publicaciones.services import ahora_panama, estado_convocatoria
from app.unidades_data import nombres_equivalentes

agenda_bp = Blueprint('agenda', __name__)

collection_eventos = None
collection_convocatorias = None
collection_usuarios = None
collection_unidades = None
collection_reuniones = None

MODALIDADES_AGENDA = ('Presencial', 'Híbrida', 'Virtual sincrónica')
MAX_DIAS_ACTIVIDAD = 31
TIPOS_REUNION = ('Comisión', 'Administrativa', 'Otra')
FRECUENCIAS_REUNION = ('', 'semanal', 'quincenal', 'mensual')
INTERVALO_DIAS_REUNION = {'semanal': 7, 'quincenal': 14}
MAX_OCURRENCIAS_REUNION = 200


def init_agenda_services(eventos_collection, convocatorias_collection,
                         usuarios_collection, unidades_collection,
                         reuniones_collection=None):
    global collection_eventos, collection_convocatorias
    global collection_usuarios, collection_unidades, collection_reuniones
    collection_eventos = eventos_collection
    collection_convocatorias = convocatorias_collection
    collection_usuarios = usuarios_collection
    collection_unidades = unidades_collection
    collection_reuniones = reuniones_collection


def _a_date(valor):
    """Normaliza date/datetime/str ISO a date (o None si no se puede)."""
    if valor is None:
        return None
    if isinstance(valor, datetime):
        return valor.date()
    if isinstance(valor, date):
        return valor
    if isinstance(valor, str):
        texto = valor.strip()
        if not texto:
            return None
        try:
            return datetime.fromisoformat(texto.replace('Z', '+00:00')).date()
        except ValueError:
            try:
                return date.fromisoformat(texto[:10])
            except ValueError:
                return None
    return None


def _rango_fechas(inicio, fin):
    """Días ISO entre inicio y fin inclusive (acotado a MAX_DIAS_ACTIVIDAD)."""
    if fin is None or fin < inicio:
        fin = inicio
    dias = []
    actual = inicio
    while actual <= fin and len(dias) < MAX_DIAS_ACTIVIDAD:
        dias.append(actual.isoformat())
        actual += timedelta(days=1)
    return dias


def _a_hora(valor):
    """Normaliza 'HH:MM' (u objetos time) a time, o None si no se puede."""
    if valor is None:
        return None
    if isinstance(valor, time):
        return valor
    if isinstance(valor, str):
        texto = valor.strip()[:5]
        try:
            return datetime.strptime(texto, '%H:%M').time()
        except ValueError:
            return None
    return None


def _sumar_meses(fecha, meses):
    """Suma meses anclada al día del mes base (31 ene -> 28 feb -> 31 mar)."""
    total = (fecha.year * 12 + fecha.month - 1) + meses
    anio, mes = divmod(total, 12)
    mes += 1
    dia = min(fecha.day, monthrange(anio, mes)[1])
    return date(anio, mes, dia)


def _inicios_reunion(inicio, frecuencia, hasta):
    """Fechas de inicio de cada ocurrencia de una serie (sin excepciones)."""
    if frecuencia in INTERVALO_DIAS_REUNION:
        if hasta is None:
            hasta = inicio
        inicios = []
        actual = inicio
        while actual <= hasta and len(inicios) < MAX_OCURRENCIAS_REUNION:
            inicios.append(actual)
            actual += timedelta(days=INTERVALO_DIAS_REUNION[frecuencia])
        return inicios
    if frecuencia == 'mensual':
        if hasta is None:
            hasta = inicio
        inicios = []
        k = 0
        while len(inicios) < MAX_OCURRENCIAS_REUNION:
            candidata = _sumar_meses(inicio, k)
            if candidata > hasta:
                break
            inicios.append(candidata)
            k += 1
        return inicios
    return [inicio]


def construir_datos_agenda(convocatorias_docs, eventos_docs, nombres_unidad, hoy,
                           url_convocatoria=None, url_actividad=None,
                           reuniones_docs=None, url_reunion=None):
    """Arma el JSON del calendario: convocatorias publicadas y borrador
    (fecha de examen) y actividades de la unidad en las modalidades de la
    agenda, borradores incluidos (marcados con `borrador: True` para que
    la vista los pinte en gris).

    `nombres_unidad` es el conjunto de nombres equivalentes de la unidad
    ejecutora del usuario (nombre actual + anteriores). Sin unidad, no hay
    actividades.
    """
    if url_convocatoria is None:
        url_convocatoria = lambda slug: f'/docencia/convocatorias/{slug}'
    if url_actividad is None:
        url_actividad = lambda codigo: f'/eventos/{codigo}'

    convocatorias = []
    for conv in convocatorias_docs or []:
        if conv.get('estado') not in ('publicada', 'borrador'):
            continue
        fecha_examen = _a_date(conv.get('fecha_examen'))
        if not fecha_examen:
            continue
        slug = conv.get('slug') or ''
        convocatorias.append({
            'titulo': conv.get('titulo') or '',
            'slug': slug,
            'fecha': fecha_examen.isoformat(),
            'estado_derivado': estado_convocatoria(conv, hoy),
            'borrador': conv.get('estado') == 'borrador',
            'url': url_convocatoria(slug),
        })
    convocatorias.sort(key=lambda c: (c['fecha'], c['titulo'].lower()))

    actividades = []
    if nombres_unidad:
        for evento in eventos_docs or []:
            if evento.get('modalidad') not in MODALIDADES_AGENDA:
                continue
            if (evento.get('unidad_ejecutora') or '') not in nombres_unidad:
                continue
            inicio = _a_date(evento.get('fecha_inicio'))
            if not inicio:
                continue
            fin = _a_date(evento.get('fecha_fin'))
            codigo = evento.get('codigo') or ''
            actividades.append({
                'nombre': evento.get('nombre') or '',
                'codigo': codigo,
                'modalidad': evento.get('modalidad') or '',
                'fecha_inicio': inicio.isoformat(),
                'fecha_fin': fin.isoformat() if fin else None,
                'borrador': evento.get('estado_evento') == 'borrador',
                'fechas': _rango_fechas(inicio, fin),
                'url': url_actividad(codigo),
            })
        actividades.sort(key=lambda a: (a['fecha_inicio'], a['nombre'].lower()))

    if url_reunion is None:
        def url_reunion(reunion_id, fecha=None):
            url = f'/tablero/agenda/reuniones/{reunion_id}/editar'
            return f'{url}?ocurrencia={fecha}' if fecha else url

    # Reuniones internas: una entrada por ocurrencia de cada serie visible
    # para la unidad del usuario, sin las fechas canceladas (excepciones).
    reuniones = []
    if nombres_unidad:
        for reunion in reuniones_docs or []:
            unidades_reunion = set(reunion.get('unidades') or [])
            if not unidades_reunion & set(nombres_unidad):
                continue
            inicio = _a_date(reunion.get('fecha_inicio'))
            if not inicio:
                continue
            fin = _a_date(reunion.get('fecha_fin')) or inicio
            if fin < inicio:
                fin = inicio
            duracion = fin - inicio
            recurrencia = reunion.get('recurrencia') or {}
            frecuencia = recurrencia.get('frecuencia') or ''
            hasta = _a_date(recurrencia.get('hasta'))
            excepciones = {
                d.isoformat() for d in (
                    _a_date(f) for f in (recurrencia.get('excepciones') or [])) if d
            }
            reunion_id = str(reunion.get('_id') or '')
            for ini in _inicios_reunion(inicio, frecuencia, hasta):
                if ini.isoformat() in excepciones:
                    continue
                fin_ocurrencia = ini + duracion
                reuniones.append({
                    'id': reunion_id,
                    'titulo': reunion.get('titulo') or '',
                    'tipo': reunion.get('tipo') or 'Otra',
                    'fecha': ini.isoformat(),
                    'fecha_inicio': ini.isoformat(),
                    'fecha_fin': fin_ocurrencia.isoformat(),
                    'fechas': _rango_fechas(ini, fin_ocurrencia),
                    'hora_inicio': (_a_hora(reunion.get('hora_inicio')) or time(0, 0)).strftime('%H:%M'),
                    'hora_fin': (_a_hora(reunion.get('hora_fin')) or time(0, 0)).strftime('%H:%M'),
                    'lugar': reunion.get('lugar') or '',
                    'recurrente': bool(frecuencia),
                    'url': url_reunion(reunion_id, ini.isoformat()),
                })
        reuniones.sort(key=lambda r: (r['fecha'], r['hora_inicio'], r['titulo'].lower()))

    prefijo_actual = hoy.strftime('%Y-%m')
    conteo_mes_actual = {
        'convocatorias': sum(
            1 for c in convocatorias if c['fecha'].startswith(prefijo_actual)),
        'actividades': sum(
            1 for a in actividades
            if any(f.startswith(prefijo_actual) for f in a['fechas'])),
        'reuniones': sum(
            1 for r in reuniones
            if any(f.startswith(prefijo_actual) for f in r['fechas'])),
    }

    return {
        'hoy': hoy.isoformat(),
        'convocatorias': convocatorias,
        'actividades': actividades,
        'reuniones': reuniones,
        'conteo_mes_actual': conteo_mes_actual,
    }


def _nombres_unidad_usuario():
    """Nombres equivalentes de la unidad ejecutora del usuario logueado.

    La clase User no carga `unidad_ejecutora`, así que se lee el documento
    del usuario. Si la unidad resuelve a un documento canónico se usan sus
    aliases históricos; si no, el nombre escalar del usuario.
    Retorna (nombres, etiqueta) con nombres como conjunto.
    """
    nombre_usuario = ''
    region_usuario = getattr(current_user, 'region', '') or ''
    if collection_usuarios is not None:
        try:
            from bson.objectid import ObjectId
            doc_usuario = collection_usuarios.find_one(
                {'_id': ObjectId(str(current_user.id))})
        except Exception:
            doc_usuario = None
        if doc_usuario:
            nombre_usuario = (doc_usuario.get('unidad_ejecutora') or '').strip()

    if not nombre_usuario:
        return set(), ''

    doc_unidad = None
    if collection_unidades is not None:
        docs = list(collection_unidades.find({
            '$or': [
                {'nombre': nombre_usuario},
                {'nombres_anteriores': nombre_usuario},
            ]
        }))
        if len(docs) == 1:
            doc_unidad = docs[0]
        elif len(docs) > 1 and region_usuario:
            for doc in docs:
                # La región del usuario es código CSS (css00…); la de la
                # unidad puede ser slug territorial. Se compara directo y,
                # si no hay coincidencia, se conserva el nombre escalar.
                if doc.get('region') == region_usuario:
                    doc_unidad = doc
                    break

    if doc_unidad is not None:
        nombres = nombres_equivalentes(doc_unidad)
        return set(nombres), (doc_unidad.get('nombre') or nombre_usuario)
    return {nombre_usuario}, nombre_usuario


def _solo_denadoi():
    if getattr(current_user, 'rol', None) != 'denadoi':
        abort(403)


@agenda_bp.route('/tablero/agenda')
@login_required
def tablero_agenda():
    _solo_denadoi()

    nombres_unidad, etiqueta_unidad = _nombres_unidad_usuario()
    hoy = ahora_panama().date()

    convocatorias_docs = []
    if collection_convocatorias is not None:
        convocatorias_docs = list(collection_convocatorias.find(
            {'estado': {'$in': ['publicada', 'borrador']}}))

    eventos_docs = []
    if nombres_unidad and collection_eventos is not None:
        eventos_docs = list(collection_eventos.find({
            'unidad_ejecutora': {'$in': sorted(nombres_unidad)},
            'modalidad': {'$in': list(MODALIDADES_AGENDA)},
        }))

    reuniones_docs = []
    if nombres_unidad and collection_reuniones is not None:
        reuniones_docs = list(collection_reuniones.find({
            'unidades': {'$in': sorted(nombres_unidad)},
        }))

    def _url_convocatoria(slug):
        try:
            return url_for('publicaciones.ver_convocatoria', slug=slug)
        except Exception:
            return f'/docencia/convocatorias/{slug}'

    def _url_actividad(codigo):
        try:
            return url_for('events.ver_evento', codigo_evento=codigo)
        except Exception:
            return f'/eventos/{codigo}'

    def _url_reunion(reunion_id, fecha=None):
        try:
            url = url_for('agenda.editar_reunion', reunion_id=reunion_id)
        except Exception:
            url = f'/tablero/agenda/reuniones/{reunion_id}/editar'
        return f'{url}?ocurrencia={fecha}' if fecha else url

    datos = construir_datos_agenda(
        convocatorias_docs, eventos_docs, nombres_unidad, hoy,
        url_convocatoria=_url_convocatoria, url_actividad=_url_actividad,
        reuniones_docs=reuniones_docs, url_reunion=_url_reunion)

    return render_template('tablero_agenda.html',
                           agenda=datos,
                           unidad_ejecutora=etiqueta_unidad,
                           active_section='agenda')


# --- Reuniones internas: formulario simple y CRUD (solo DENADOI) ---

def _datos_reunion_desde_form(formulario):
    """Valida el formulario de reunión. Retorna (datos, error)."""
    titulo = (formulario.get('titulo') or '').strip()
    if not titulo:
        return None, 'El título es obligatorio.'
    tipo = (formulario.get('tipo') or '').strip()
    if tipo not in TIPOS_REUNION:
        tipo = 'Otra'
    fecha_inicio = _a_date(formulario.get('fecha_inicio'))
    if not fecha_inicio:
        return None, 'La fecha de inicio es obligatoria.'
    fecha_fin = _a_date(formulario.get('fecha_fin')) or fecha_inicio
    if fecha_fin < fecha_inicio:
        return None, 'La fecha de fin no puede ser anterior a la de inicio.'
    hora_inicio = _a_hora(formulario.get('hora_inicio'))
    if not hora_inicio:
        return None, 'La hora de inicio es obligatoria.'
    hora_fin = _a_hora(formulario.get('hora_fin'))
    if not hora_fin:
        return None, 'La hora de fin es obligatoria.'
    if fecha_fin == fecha_inicio and hora_fin <= hora_inicio:
        return None, 'La hora de fin debe ser posterior a la de inicio.'
    frecuencia = (formulario.get('recurrencia') or '').strip().lower()
    if frecuencia not in FRECUENCIAS_REUNION:
        return None, 'La recurrencia no es válida.'
    hasta = _a_date(formulario.get('recurrencia_hasta'))
    if frecuencia:
        if not hasta:
            return None, 'La recurrencia necesita una fecha de fin.'
        if hasta < fecha_inicio:
            return None, 'La fecha de fin de la recurrencia no puede ser anterior a la de inicio.'
        try:
            limite = fecha_inicio.replace(year=fecha_inicio.year + 2)
        except ValueError:  # 29 de febrero
            limite = fecha_inicio.replace(year=fecha_inicio.year + 2, day=28)
        if hasta > limite:
            return None, 'La recurrencia no puede superar los 2 años.'
    return {
        'titulo': titulo[:200],
        'tipo': tipo,
        'fecha_inicio': fecha_inicio.isoformat(),
        'fecha_fin': fecha_fin.isoformat(),
        'hora_inicio': hora_inicio.strftime('%H:%M'),
        'hora_fin': hora_fin.strftime('%H:%M'),
        'lugar': (formulario.get('lugar') or '').strip()[:200],
        'descripcion': (formulario.get('descripcion') or '').strip()[:1000],
        'recurrencia': {
            'frecuencia': frecuencia,
            'hasta': hasta.isoformat() if (frecuencia and hasta) else None,
        },
    }, None


def _reunion_visible(reunion_id):
    """Serie visible para la unidad del usuario actual; si no, 404."""
    if collection_reuniones is None:
        abort(404)
    try:
        from bson.objectid import ObjectId
        oid = ObjectId(str(reunion_id))
    except Exception:
        abort(404)
    doc = collection_reuniones.find_one({'_id': oid})
    if not doc:
        abort(404)
    nombres_unidad, _etiqueta = _nombres_unidad_usuario()
    if not nombres_unidad or not (set(doc.get('unidades') or []) & nombres_unidad):
        abort(404)
    return doc


def _valores_form_reunion(doc=None):
    """Valores listos para rellenar el formulario (crear o editar)."""
    doc = doc or {}
    recurrencia = doc.get('recurrencia') or {}
    return {
        'titulo': doc.get('titulo') or '',
        'tipo': doc.get('tipo') or 'Otra',
        'fecha_inicio': (_a_date(doc.get('fecha_inicio')) or date.today()).isoformat()
        if doc.get('fecha_inicio') else '',
        'fecha_fin': (_a_date(doc.get('fecha_fin')) or date.today()).isoformat()
        if doc.get('fecha_fin') else '',
        'hora_inicio': doc.get('hora_inicio') or '',
        'hora_fin': doc.get('hora_fin') or '',
        'lugar': doc.get('lugar') or '',
        'descripcion': doc.get('descripcion') or '',
        'recurrencia_frecuencia': recurrencia.get('frecuencia') or '',
        'recurrencia_hasta': (_a_date(recurrencia.get('hasta')) or date.today()).isoformat()
        if recurrencia.get('hasta') else '',
    }


def _render_form_reunion(editando, reunion_id=None, doc=None, ocurrencia=None):
    return render_template(
        'tablero_agenda_reunion_form.html',
        editando=editando,
        reunion_id=reunion_id or '',
        reunion=_valores_form_reunion(doc),
        ocurrencia=ocurrencia,
        tipos_reunion=TIPOS_REUNION,
        active_section='agenda')


@agenda_bp.route('/tablero/agenda/reuniones/nueva', methods=['GET', 'POST'])
@login_required
def nueva_reunion():
    _solo_denadoi()
    if request.method == 'POST':
        nombres_unidad, _etiqueta = _nombres_unidad_usuario()
        if not nombres_unidad:
            flash('Tu usuario no tiene una unidad ejecutora asignada: no podés crear reuniones internas.', 'danger')
            return redirect(url_for('agenda.tablero_agenda'))
        datos, error = _datos_reunion_desde_form(request.form)
        if error:
            flash(error, 'danger')
            return redirect(url_for('agenda.nueva_reunion'))
        if collection_reuniones is None:
            abort(404)
        doc = dict(datos)
        doc['unidades'] = sorted(nombres_unidad)
        doc['recurrencia'] = dict(datos['recurrencia'], excepciones=[])
        doc['creado_por'] = str(current_user.id)
        doc['creado_en'] = ahora_panama()
        collection_reuniones.insert_one(doc)
        flash('Reunión interna creada.', 'success')
        return redirect(url_for('agenda.tablero_agenda'))
    return _render_form_reunion(editando=False)


@agenda_bp.route('/tablero/agenda/reuniones/<reunion_id>/editar', methods=['GET', 'POST'])
@login_required
def editar_reunion(reunion_id):
    _solo_denadoi()
    doc = _reunion_visible(reunion_id)
    if request.method == 'POST':
        datos, error = _datos_reunion_desde_form(request.form)
        if error:
            flash(error, 'danger')
            return redirect(url_for('agenda.editar_reunion', reunion_id=reunion_id))
        recurrencia_previa = doc.get('recurrencia') or {}
        cambios = dict(datos)
        cambios['recurrencia'] = dict(
            datos['recurrencia'],
            excepciones=list(recurrencia_previa.get('excepciones') or []))
        cambios['actualizado_por'] = str(current_user.id)
        cambios['actualizado_en'] = ahora_panama()
        collection_reuniones.update_one(
            {'_id': doc['_id']}, {'$set': cambios})
        flash('Reunión interna actualizada.', 'success')
        return redirect(url_for('agenda.tablero_agenda'))
    ocurrencia = _a_date(request.args.get('ocurrencia'))
    return _render_form_reunion(
        editando=True, reunion_id=reunion_id, doc=doc,
        ocurrencia=ocurrencia.isoformat() if ocurrencia else None)


@agenda_bp.route('/tablero/agenda/reuniones/<reunion_id>/eliminar', methods=['POST'])
@login_required
def eliminar_reunion(reunion_id):
    _solo_denadoi()
    doc = _reunion_visible(reunion_id)
    collection_reuniones.delete_one({'_id': doc['_id']})
    flash('Reunión interna eliminada.', 'success')
    return redirect(url_for('agenda.tablero_agenda'))


@agenda_bp.route('/tablero/agenda/reuniones/<reunion_id>/cancelar-ocurrencia', methods=['POST'])
@login_required
def cancelar_ocurrencia(reunion_id):
    _solo_denadoi()
    doc = _reunion_visible(reunion_id)
    fecha = _a_date(request.form.get('fecha') or request.args.get('fecha'))
    if not fecha:
        abort(400)
    recurrencia = doc.get('recurrencia') or {}
    inicio = _a_date(doc.get('fecha_inicio'))
    inicios = _inicios_reunion(
        inicio, recurrencia.get('frecuencia') or '',
        _a_date(recurrencia.get('hasta'))) if inicio else []
    if fecha not in inicios:
        abort(404)
    excepciones = list(recurrencia.get('excepciones') or [])
    if fecha.isoformat() not in excepciones:
        excepciones.append(fecha.isoformat())
    collection_reuniones.update_one(
        {'_id': doc['_id']},
        {'$set': {
            'recurrencia.excepciones': excepciones,
            'actualizado_por': str(current_user.id),
            'actualizado_en': ahora_panama(),
        }})
    flash('Ocurrencia cancelada.', 'success')
    return redirect(url_for('agenda.tablero_agenda'))
