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
"""

from datetime import date, datetime, timedelta

from flask import Blueprint, abort, render_template, url_for
from flask_login import current_user, login_required

from app.publicaciones.services import ahora_panama, estado_convocatoria
from app.unidades_data import nombres_equivalentes

agenda_bp = Blueprint('agenda', __name__)

collection_eventos = None
collection_convocatorias = None
collection_usuarios = None
collection_unidades = None

MODALIDADES_AGENDA = ('Presencial', 'Híbrida', 'Virtual sincrónica')
MAX_DIAS_ACTIVIDAD = 31


def init_agenda_services(eventos_collection, convocatorias_collection,
                         usuarios_collection, unidades_collection):
    global collection_eventos, collection_convocatorias
    global collection_usuarios, collection_unidades
    collection_eventos = eventos_collection
    collection_convocatorias = convocatorias_collection
    collection_usuarios = usuarios_collection
    collection_unidades = unidades_collection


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


def construir_datos_agenda(convocatorias_docs, eventos_docs, nombres_unidad, hoy,
                           url_convocatoria=None, url_actividad=None):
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

    prefijo_actual = hoy.strftime('%Y-%m')
    conteo_mes_actual = {
        'convocatorias': sum(
            1 for c in convocatorias if c['fecha'].startswith(prefijo_actual)),
        'actividades': sum(
            1 for a in actividades
            if any(f.startswith(prefijo_actual) for f in a['fechas'])),
    }

    return {
        'hoy': hoy.isoformat(),
        'convocatorias': convocatorias,
        'actividades': actividades,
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


@agenda_bp.route('/tablero/agenda')
@login_required
def tablero_agenda():
    if getattr(current_user, 'rol', None) != 'denadoi':
        abort(403)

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

    datos = construir_datos_agenda(
        convocatorias_docs, eventos_docs, nombres_unidad, hoy,
        url_convocatoria=_url_convocatoria, url_actividad=_url_actividad)

    return render_template('tablero_agenda.html',
                           agenda=datos,
                           unidad_ejecutora=etiqueta_unidad,
                           active_section='agenda')
