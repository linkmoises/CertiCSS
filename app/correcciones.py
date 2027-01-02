"""Correcciones públicas de nombre/apellidos desde /buscar_certificados.

La persona llega desde sus resultados (con el token de búsqueda ya emitido)
y propone nombres/apellidos corregidos. Los typos menores se aplican al
instante; los cambios mayores quedan como solicitud pendiente en la
colección `solicitudes_correccion` para aprobación del administrador.

Al aplicarse —automático o aprobado— la corrección se propaga a TODOS los
registros de la colección `participantes` con la misma cédula, con la misma
semántica del normalizador interno (`update_many` por cédula), guardando
en la solicitud la foto del antes de cada registro afectado.

La cédula nunca es editable desde aquí: eso sigue siendo del normalizador.
"""

import re
import unicodedata
from collections import Counter
from difflib import SequenceMatcher

from flask import Blueprint, abort, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.publicaciones.services import ahora_panama

correcciones_bp = Blueprint('correcciones', __name__)

collection_participantes_c = None
collection_solicitudes = None
_verificar_token = None


def init_correcciones_services(participantes_collection, solicitudes_collection,
                               verify_token_fn=None):
    global collection_participantes_c, collection_solicitudes, _verificar_token
    collection_participantes_c = participantes_collection
    collection_solicitudes = solicitudes_collection
    if verify_token_fn is not None:
        _verificar_token = verify_token_fn
    else:
        try:
            from app.auth.services import verify_token as _verify
            _verificar_token = _verify
        except Exception:
            _verificar_token = lambda cedula, token: False


# --- Normalización y clasificación ---

def normalizar_texto(valor):
    """Minúsculas, sin acentos, solo alfanumérico y espacios colapsados."""
    descompuesto = unicodedata.normalize('NFKD', valor or '')
    sin_acento = ''.join(c for c in descompuesto if not unicodedata.combining(c))
    return re.sub(r'\s+', ' ', re.sub(r'[^a-z0-9]+', ' ', sin_acento.lower())).strip()


def _nombre_completo_norm(nombres, apellidos):
    return normalizar_texto(f'{nombres or ""} {apellidos or ""}')


def _levenshtein(a, b):
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    fila = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        nueva = [i]
        for j, cb in enumerate(b, 1):
            nueva.append(min(
                fila[j] + 1,
                nueva[j - 1] + 1,
                fila[j - 1] + (0 if ca == cb else 1),
            ))
        fila = nueva
    return fila[-1]


def _variante_mayoritaria(registros):
    """Grafía normalizada más frecuente entre los registros de la cédula."""
    conteo = Counter(
        _nombre_completo_norm(d.get('nombres'), d.get('apellidos'))
        for d in (registros or [])
    )
    conteo.pop('', None)
    if not conteo:
        return None
    maximo = max(conteo.values())
    mayoritarias = [nombre for nombre, veces in conteo.items() if veces == maximo]
    # Empate: no hay una grafía claramente mayoritaria.
    return mayoritarias[0] if len(mayoritarias) == 1 else None


def clasificar_correccion(nombres_antes, apellidos_antes, nombres_despues, apellidos_despues,
                          registros=None):
    """Categoría de la corrección propuesta, comparando normalizado.

    - sin_cambio: el nombre completo propuesto es el mismo (salvo espacios).
    - menor: solo acentos/caso, mismas palabras en otro orden (intercambio),
      distancia de edición <= 2 sobre el nombre completo normalizado, o
      exactamente la grafía mayoritaria de sus registros (p. ej. agregar el
      segundo apellido que usó en casi todas las actividades, aunque existan
      otras variantes).
    - mayor: cualquier otra cosa (agregar/quitar palabras, cambiarlas).
    """
    antes_norm = _nombre_completo_norm(nombres_antes, apellidos_antes)
    despues_norm = _nombre_completo_norm(nombres_despues, apellidos_despues)
    crudo_antes = ' '.join(f'{nombres_antes or ""} {apellidos_antes or ""}'.split())
    crudo_despues = ' '.join(f'{nombres_despues or ""} {apellidos_despues or ""}'.split())
    similitud = round(SequenceMatcher(None, antes_norm, despues_norm).ratio(), 4)
    if crudo_antes == crudo_despues:
        return {'categoria': 'sin_cambio', 'similitud': similitud, 'regla': 'sin_cambios'}
    if antes_norm == despues_norm:
        return {'categoria': 'menor', 'similitud': similitud, 'regla': 'acentos_o_caso'}
    if sorted(antes_norm.split()) == sorted(despues_norm.split()):
        return {'categoria': 'menor', 'similitud': similitud, 'regla': 'intercambio'}
    if _levenshtein(antes_norm, despues_norm) <= 2:
        return {'categoria': 'menor', 'similitud': similitud, 'regla': 'typo_menor'}
    if despues_norm == _variante_mayoritaria(registros):
        return {'categoria': 'menor', 'similitud': similitud, 'regla': 'variante_mayoritaria'}
    return {'categoria': 'mayor', 'similitud': similitud, 'regla': 'cambio_mayor'}


# --- Aplicación propagada por cédula ---

def _registros_cedula(cedula):
    if collection_participantes_c is None:
        return []
    return list(collection_participantes_c.find({'cedula': cedula}))


def _snapshot_registros(registros):
    return [{
        'nanoid': d.get('nanoid') or '',
        'codigo_evento': d.get('codigo_evento') or '',
        'rol': d.get('rol') or '',
        'nombres': d.get('nombres') or '',
        'apellidos': d.get('apellidos') or '',
    } for d in registros]


def _hay_grafia_distinta(registros, antes_norm, despues_norm):
    """True si algún registro de la cédula usa una tercera grafía."""
    conocidas = {antes_norm, despues_norm}
    for doc in registros:
        actual = _nombre_completo_norm(doc.get('nombres'), doc.get('apellidos'))
        if actual not in conocidas:
            return True
    return False


def _aplicar_correccion(solicitud, estado_final, resuelta_por):
    """Propaga el nombre aprobado a todos los registros de la cédula.

    Misma semántica que el normalizador: `update_many` por cédula. Antes de
    tocar nada se guarda la foto de cada registro afectado en la solicitud.
    Retorna la cantidad de registros modificados.
    """
    cedula = solicitud['cedula']
    registros = _registros_cedula(cedula)
    snapshot = _snapshot_registros(registros)
    resultado = collection_participantes_c.update_many(
        {'cedula': cedula},
        {'$set': {
            'nombres': solicitud['nombres_despues'],
            'apellidos': solicitud['apellidos_despues'],
        }})
    modificados = getattr(resultado, 'modified_count', 0)
    cambios = {
        'estado': estado_final,
        'afectados': snapshot,
        'modificados': modificados,
        'resuelta_por': str(resuelta_por),
        'resuelta_en': ahora_panama(),
    }
    collection_solicitudes.update_one({'_id': solicitud['_id']}, {'$set': cambios})
    solicitud.update(cambios)
    return modificados


# --- Formulario público ---

def _token_ok(cedula, token):
    return bool(cedula and token and _verificar_token is not None
                and _verificar_token(cedula, token))


def _sugerencia_nombre(registros):
    """Grafía más usada entre los registros de la cédula, o None si hay empate."""
    agrupados = {}
    total = 0
    for doc in registros or []:
        norm = _nombre_completo_norm(doc.get('nombres'), doc.get('apellidos'))
        if not norm:
            continue
        total += 1
        if norm not in agrupados:
            agrupados[norm] = {
                'nombres': doc.get('nombres') or '',
                'apellidos': doc.get('apellidos') or '',
                'veces': 0,
            }
        agrupados[norm]['veces'] += 1
    if not agrupados:
        return None
    maximo = max(dato['veces'] for dato in agrupados.values())
    top = [dato for dato in agrupados.values() if dato['veces'] == maximo]
    if len(top) != 1:
        return None
    sugerencia = dict(top[0])
    sugerencia['total'] = total
    return sugerencia


def _render_formulario(cedula, token, origen, error=None, confirmacion=None,
                       nombres='', apellidos='', motivo=''):
    return render_template(
        'correccion_solicitar.html',
        cedula=cedula, token=token, nanoid=origen.get('nanoid') or '',
        participante=origen, error=error, confirmacion=confirmacion,
        nombres_propuestos=nombres, apellidos_propuestos=apellidos,
        motivo=motivo,
        sugerencia=_sugerencia_nombre(_registros_cedula(cedula)))


def _origen_valido(cedula, nanoid):
    if collection_participantes_c is None:
        abort(404)
    origen = collection_participantes_c.find_one({'nanoid': nanoid})
    if not origen or (origen.get('cedula') or '') != cedula:
        abort(404)
    return origen


@correcciones_bp.route('/buscar_certificados/corregir', methods=['GET', 'POST'])
def solicitar_correccion():
    if request.method == 'POST':
        cedula = (request.form.get('cedula') or '').strip()
        token = (request.form.get('token') or '').strip()
        nanoid = (request.form.get('nanoid') or '').strip()
    else:
        cedula = (request.args.get('cedula') or '').strip()
        token = (request.args.get('token') or '').strip()
        nanoid = (request.args.get('nanoid') or '').strip()
    if not _token_ok(cedula, token):
        abort(403)
    origen = _origen_valido(cedula, nanoid)

    if request.method == 'GET':
        return _render_formulario(
            cedula, token, origen,
            nombres=origen.get('nombres') or '',
            apellidos=origen.get('apellidos') or '')

    nombres_despues = (request.form.get('nombres') or '').strip()
    apellidos_despues = (request.form.get('apellidos') or '').strip()
    motivo = (request.form.get('motivo') or '').strip()[:500]
    nombres_antes = origen.get('nombres') or ''
    apellidos_antes = origen.get('apellidos') or ''

    def _error(mensaje):
        return _render_formulario(
            cedula, token, origen, error=mensaje,
            nombres=nombres_despues, apellidos=apellidos_despues, motivo=motivo)

    if not nombres_despues or not apellidos_despues:
        return _error('Complete nombres y apellidos propuestos.')
    registros = _registros_cedula(cedula)
    clasificacion = clasificar_correccion(
        nombres_antes, apellidos_antes, nombres_despues, apellidos_despues,
        registros=registros)
    if clasificacion['categoria'] == 'sin_cambio':
        return _error('El nombre propuesto es igual al actual: no hay cambios que aplicar.')

    # Deduplicación: una sola solicitud pendiente por cédula.
    despues_norm = _nombre_completo_norm(nombres_despues, apellidos_despues)
    pendientes = [s for s in _registros_pendientes(cedula)]
    for previa in pendientes:
        previa_norm = _nombre_completo_norm(
            previa.get('nombres_despues'), previa.get('apellidos_despues'))
        if previa_norm == despues_norm:
            return _render_formulario(
                cedula, token, origen,
                confirmacion={
                    'titulo': 'Solicitud recibida',
                    'texto': 'Ya existe una solicitud pendiente con este nombre propuesto; '
                             'la revisará el administrador.',
                },
                nombres=nombres_despues, apellidos=apellidos_despues, motivo=motivo)
    if pendientes:
        return _error('Ya hay una solicitud pendiente para esta cédula; espere su resolución.')

    antes_norm = _nombre_completo_norm(nombres_antes, apellidos_antes)
    grafia_distinta = _hay_grafia_distinta(registros, antes_norm, despues_norm)
    es_mayoritaria = despues_norm == _variante_mayoritaria(registros)
    destino_pendiente = (
        clasificacion['categoria'] == 'mayor'
        or (grafia_distinta and not es_mayoritaria)
    )
    if destino_pendiente and not motivo:
        return _error('El motivo es obligatorio para este cambio.')

    if collection_solicitudes is None:
        abort(404)
    solicitud = {
        'cedula': cedula,
        'nanoid_origen': nanoid,
        'codigo_evento_origen': origen.get('codigo_evento') or '',
        'nombres_antes': nombres_antes,
        'apellidos_antes': apellidos_antes,
        'nombres_despues': nombres_despues,
        'apellidos_despues': apellidos_despues,
        'motivo': motivo,
        'estado': 'pendiente',
        'regla': clasificacion['regla'],
        'categoria': clasificacion['categoria'],
        'similitud': clasificacion['similitud'],
        'grafia_distinta': bool(grafia_distinta),
        'afectados': _snapshot_registros(registros),
        'modificados': 0,
        'creador_ip': (request.headers.get('X-Forwarded-For', '').split(',')[0].strip()
                       or request.remote_addr or ''),
        'creado_en': ahora_panama(),
        'resuelta_por': '',
        'resuelta_en': None,
        'motivo_resolucion': '',
    }
    collection_solicitudes.insert_one(solicitud)
    # insert_one puede asignar _id sobre una copia (Mongo real): recuperarla.
    guardada = collection_solicitudes.find_one({'cedula': cedula, 'estado': 'pendiente'})
    if guardada is not None:
        solicitud = guardada

    if destino_pendiente:
        return _render_formulario(
            cedula, token, origen,
            confirmacion={
                'titulo': 'Solicitud recibida',
                'texto': 'La revisará el administrador. Si se aprueba, la corrección '
                         'se aplicará a todos sus registros.',
            },
            nombres=nombres_despues, apellidos=apellidos_despues, motivo=motivo)

    modificados = _aplicar_correccion(solicitud, 'aplicada_auto', 'sistema')
    return _render_formulario(
        cedula, token, origen,
        confirmacion={
            'titulo': 'Corrección aplicada',
            'texto': f'Se corrigió el nombre en {modificados} registro(s). '
                     'Si ya descargó certificados, vuelva a descargarlos para ver el cambio.',
        },
        nombres=nombres_despues, apellidos=apellidos_despues, motivo=motivo)


def _registros_pendientes(cedula):
    if collection_solicitudes is None:
        return []
    return [s for s in collection_solicitudes.find({'cedula': cedula})
            if s.get('estado') == 'pendiente']


# --- Cola de aprobación (solo administrador, como el normalizador) ---

def _solo_administrador():
    if getattr(current_user, 'rol', None) != 'administrador':
        abort(403)


def _obtener_solicitud(solicitud_id):
    if collection_solicitudes is None:
        abort(404)
    try:
        from bson.objectid import ObjectId
        oid = ObjectId(str(solicitud_id))
    except Exception:
        abort(404)
    solicitud = collection_solicitudes.find_one({'_id': oid})
    if not solicitud:
        abort(404)
    return solicitud


@correcciones_bp.route('/tablero/solicitudes-correccion')
@login_required
def listar_solicitudes():
    _solo_administrador()
    solicitudes = (list(collection_solicitudes.find({}))
                   if collection_solicitudes is not None else [])
    solicitudes.sort(key=lambda s: s.get('creado_en') or '', reverse=True)
    return render_template('correcciones_lista.html', solicitudes=solicitudes,
                           active_section='correcciones')


@correcciones_bp.route('/tablero/solicitudes-correccion/<solicitud_id>')
@login_required
def detalle_solicitud(solicitud_id):
    _solo_administrador()
    solicitud = _obtener_solicitud(solicitud_id)
    registros = _registros_cedula(solicitud['cedula'])
    return render_template('correcciones_detalle.html', solicitud=solicitud,
                           registros=registros, active_section='correcciones')


@correcciones_bp.route('/tablero/solicitudes-correccion/<solicitud_id>/aprobar',
                       methods=['POST'])
@login_required
def aprobar_solicitud(solicitud_id):
    _solo_administrador()
    solicitud = _obtener_solicitud(solicitud_id)
    if solicitud.get('estado') == 'pendiente':
        _aplicar_correccion(solicitud, 'aprobada', current_user.id)
        flash('Corrección aprobada y aplicada.', 'success')
    return redirect(url_for('correcciones.detalle_solicitud', solicitud_id=solicitud_id))


@correcciones_bp.route('/tablero/solicitudes-correccion/<solicitud_id>/rechazar',
                       methods=['POST'])
@login_required
def rechazar_solicitud(solicitud_id):
    _solo_administrador()
    solicitud = _obtener_solicitud(solicitud_id)
    if solicitud.get('estado') == 'pendiente':
        cambios = {
            'estado': 'rechazada',
            'motivo_resolucion': (request.form.get('motivo_resolucion') or '').strip()[:500],
            'resuelta_por': str(current_user.id),
            'resuelta_en': ahora_panama(),
        }
        collection_solicitudes.update_one({'_id': solicitud['_id']}, {'$set': cambios})
        solicitud.update(cambios)
        flash('Solicitud rechazada.', 'success')
    return redirect(url_for('correcciones.detalle_solicitud', solicitud_id=solicitud_id))
