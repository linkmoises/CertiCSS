"""
Eventos abiertos (registro abierto) en el tablero:

- `/tablero/eventos/abiertos` muestra el enlace «Ver Métricas LMS» por
  actividad con contenidos (hoy está comentado en HTML y no se ve).
- La ruta de métricas LMS por evento acepta el evento con
  `es_evento_lms` (incluye el fallback legacy sin `lms_activo`), no solo
  el flag estricto, para que ese enlace no responda 404.
- Solo para eventos con registro abierto, sus métricas muestran la
  «Gráfica No 1. Participantes según perfil profesional» (misma gráfica
  de `informe_v2`, generada con `generar_grafica_perfil`).

Ejecutar desde la raíz:
python tests/test_metricas_lms_abiertos.py
"""
import os
import sys

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, RAIZ)

# Mongo mockeado ANTES de importar cualquier módulo de `app`: el paquete
# `app/__init__.py` crea su propio MongoClient al importarse y, si no,
# intentaría conectar a localhost:27017 (timeouts de 30 s).
class _Cur(list):
    def sort(self, *a, **k): return self
    def limit(self, *a, **k): return self
    def skip(self, *a, **k): return self


def _eq(a, b):
    return a == b or (a is not None and b is not None and str(a) == str(b))


def _match(doc, q):
    for k, v in (q or {}).items():
        if k == '$or':
            if not any(_match(doc, s) for s in v): return False
            continue
        val = doc.get(k)
        if isinstance(v, dict):
            if '$in' in v and not any(_eq(val, x) for x in v['$in']): return False
            if '$exists' in v and (k in doc) != bool(v['$exists']): return False
        elif v is None:
            if val is not None: return False
        elif not _eq(val, v):
            return False
    return True


class _Col:
    def __init__(self): self.docs = []
    def find_one(self, q=None, *a, **k):
        return next((d for d in self.docs if _match(d, q)), None)
    def find(self, q=None, *a, **k):
        return _Cur(d for d in self.docs if _match(d, q))
    def aggregate(self, *a, **k): return _Cur()
    def create_index(self, *a, **k): return 'idx'
    def drop_indexes(self, *a, **k): return None
    def index_information(self): return {}
    def count_documents(self, q=None, *a, **k): return len(self.find(q))
    def distinct(self, *a, **k): return []
    def __getattr__(self, name):
        if name.startswith('_'): raise AttributeError(name)
        return lambda *a, **k: None


_COLS = {}
class _DB:
    def __getitem__(self, n): return _COLS.setdefault(n, _Col())
    def __getattr__(self, n): return _COLS.setdefault(n, _Col())
    def command(self, *a, **k): return {}


class _Client:
    def __init__(self, *a, **k): self._db = _DB()
    def __getitem__(self, n): return _DB()
    def __getattr__(self, n): return _DB()


import pymongo
pymongo.MongoClient = _Client  # antes de importar el paquete app


def _tpl(nombre):
    return open(os.path.join(RAIZ, 'templates', nombre),
                encoding='utf-8').read()


def test_enlace_metricas_lms_en_abiertos():
    tpl = _tpl('docencia_abiertas.html')
    # El enlace existe y ya no está dentro de un comentario HTML.
    assert '<!-- {% if evento.tiene_lms %}' not in tpl
    i_enlace = tpl.index("url_for('tablero_metricas_lms_evento'")
    seg = tpl[max(0, i_enlace - 400):i_enlace]
    assert '<!--' not in seg.rsplit('{% if evento.tiene_lms %}', 1)[-1]
    assert 'Ver Métricas LMS' in tpl[i_enlace:i_enlace + 300]


def test_grafica_perfil_solo_en_metricas_de_abiertos():
    tpl = _tpl('metricas_lms_evento.html')
    assert 'Gráfica No 1. Participantes según perfil profesional' in tpl
    i_titulo = tpl.index('Gráfica No 1. Participantes según perfil profesional')
    # Debe estar debajo de las tarjetas de calificaciones.
    assert tpl.index('MÉTRICAS DE CALIFICACIONES') < i_titulo
    assert 'Promedio de Intentos' in tpl[:i_titulo]
    i_if = tpl.rfind('evento.registro_abierto', 0, i_titulo)
    assert i_if != -1
    assert 'grafica_perfil' in tpl
    assert 'Distribución de Participantes por Rol' not in tpl
    # No debe reaparecer el cuadro de roles retirado.
    assert 'distribucion_roles' not in tpl
    # Leyenda explicativa del dato de aprobados.
    assert 'Leyenda:' in tpl
    assert 'aprobados_examen' in tpl


def test_grafica_perfil_dos_columnas_por_perfil():
    src = open(os.path.join(RAIZ, 'app.py'), encoding='utf-8').read()
    seg = src.split('def generar_grafica_perfil')[1] \
             .split('def generar_grafica_region')[0]
    # Una columna de participantes y otra de aprobados por perfil.
    assert "'Participantes'" in seg
    assert "'Aprobaron examen (≥ 80%)'" in seg
    assert 'aprobados_por_perfil' in seg
    assert '#10B981' in seg
    # Tercera columna: aprobados necesitando más de un intento.
    assert 'reintentos_por_perfil' in seg
    assert "'Con +1 intento para aprobar'" in seg
    assert '#F59E0B' in seg
    # Total de participantes en la leyenda.
    assert 'total_participantes' in seg
    assert 'Total de participantes:' in seg


def test_ruta_lms_evento_acepta_fallback_y_pasa_grafica_perfil():
    src = open(os.path.join(RAIZ, 'app.py'), encoding='utf-8').read()
    seg = src.split('def tablero_metricas_lms_evento')[1] \
             .split('def listar_eventos_abiertos')[0]
    assert 'es_evento_lms(evento)' in seg
    assert 'grafica_perfil=grafica_perfil' in seg
    assert 'aprobados_examen=aprobados_examen' in seg
    assert 'generar_grafica_perfil(' in seg
    assert 'aprobados_examen=aprobados_examen' in seg
    assert 'participantes_con_examenes=participantes_con_examenes' in seg
    assert 'aprobados_por_perfil=aprobados_por_perfil' in seg
    assert 'reintentos_por_perfil=reintentos_por_perfil' in seg
    assert 'total_participantes=len(participantes_lista)' in seg
    assert 'total_participantes_unicos=len(participantes_lista)' in seg


def test_metricas_lms_evento_http():
    import pymongo
    pymongo.MongoClient = _Client  # antes de cargar app.py
    import importlib.util
    from bson.objectid import ObjectId

    os.chdir(RAIZ)
    spec = importlib.util.spec_from_file_location(
        'certicss_app_main2', os.path.join(RAIZ, 'app.py'))
    mod = importlib.util.module_from_spec(spec)
    sys.modules['certicss_app_main2'] = mod
    spec.loader.exec_module(mod)

    uid = ObjectId()
    mod.collection_usuarios.docs.append({
        '_id': uid, 'email': 'a@t.pa', 'password': 'x',
        'rol': 'administrador', 'cedula': '8-999-9999',
        'nombres': 'Admin', 'apellidos': 'User'})

    def ev(codigo, **kw):
        base = {'codigo': codigo, 'tipo': 'Curso', 'nombre': codigo,
                'unidad_ejecutora': 'UE', 'estado_evento': 'publicado',
                'modalidad': 'Virtual asincrónica'}
        base.update(kw)
        return base

    # ABILEG: legacy sin campo lms_activo, con registro abierto.
    # REG001: LMS regular (sin registro abierto). PRES001: presencial.
    mod.collection_eventos.docs += [
        ev('ABILEG', registro_abierto=True),
        ev('REG001', registro_abierto=False, lms_activo=True),
        ev('PRES001', registro_abierto=False, modalidad='Presencial'),
    ]
    mod.collection_eva.docs.append({
        '_id': ObjectId(), 'codigo_evento': 'ABILEG', 'tipo': 'examen',
        'orden': 1, 'titulo': 'Examen 1', 'descripcion': 'Prueba'})
    for i, perfil in enumerate(['medico_general', 'medico_general', 'enfermero']):
        mod.collection_participantes.docs.append({
            'codigo_evento': 'ABILEG', 'rol': 'participante',
            'cedula': f'8-111-111{i}', 'nombres': 'Ana',
            'apellidos': f'P{i}', 'perfil': perfil})
    mod.collection_participantes.docs.append({
        'codigo_evento': 'ABILEG', 'rol': 'ponente',
        'cedula': '8-222-2222', 'nombres': 'Pablo', 'apellidos': 'Ponente'})

    # Resultados de examen: 3 de 3 participantes aprueban (>=80%);
    # el enfermero necesitó 2 intentos (falló el 1º con 50).
    examen_id = str(mod.collection_eva.docs[-1]['_id'])
    for cedula, nota in (('8-111-1110', 90), ('8-111-1111', 85),
                         ('8-111-1112', 50)):
        mod.collection_exam_results.docs.append({
            'codigo_evento': 'ABILEG', 'cedula_participante': cedula,
            'orden_examen': 1, 'examen_id': examen_id,
            'calificacion': nota, 'numero_intento': 1})
    mod.collection_exam_results.docs.append({
        'codigo_evento': 'ABILEG', 'cedula_participante': '8-111-1112',
        'orden_examen': 1, 'examen_id': examen_id,
        'calificacion': 88, 'numero_intento': 2})

    # El mock genérico no ejecuta pipelines: se emula el $group de intentos
    # por cédula/examen que usa la vista.
    def agg_exam_results(pipeline):
        match = pipeline[0].get('$match', {})
        group = pipeline[1].get('$group') or {}
        if isinstance(group.get('_id'), dict) and 'cedula' in group['_id']:
            docs = [d for d in mod.collection_exam_results.docs
                    if _match(d, match)]
            agrupados = {}
            for d in docs:
                clave = (d.get('cedula_participante'), d.get('orden_examen'),
                         d.get('examen_id'))
                g = agrupados.setdefault(clave, {
                    '_id': {'cedula': clave[0], 'orden': clave[1],
                            'eid': clave[2]},
                    'total_intentos': 0, 'mejor_calificacion': 0,
                })
                g['total_intentos'] = max(
                    g['total_intentos'], d.get('numero_intento', 0))
                g['mejor_calificacion'] = max(
                    g['mejor_calificacion'], d.get('calificacion', 0))
            return _Cur(agrupados.values())
        return _Cur()
    mod.collection_exam_results.aggregate = agg_exam_results

    capturado = {}
    _grafica_original = mod.generar_grafica_perfil

    def _grafica_spy(participantes, nombre, **kw):
        capturado.update(kw)
        capturado['participantes'] = len(participantes)
        return _grafica_original(participantes, nombre, **kw)
    mod.generar_grafica_perfil = _grafica_spy

    mod.app.config['TESTING'] = True
    c = mod.app.test_client()
    with c.session_transaction() as s:
        s['_user_id'] = str(uid)
        s['_fresh'] = True

    # Legacy abierto: la ruta acepta el fallback y muestra la Gráfica No 1
    # de perfil profesional (imagen PNG embebida) con el dato de aprobados.
    r = c.get('/tablero/metricas/lms/ABILEG')
    assert r.status_code == 200, r.status_code
    cuerpo = r.get_data(as_text=True)
    assert 'Gráfica No 1. Participantes según perfil profesional' in cuerpo
    assert 'alt="Gráfica de perfil profesional"' in cuerpo
    assert 'data:image/png;base64,' in cuerpo
    assert 'Distribución de Participantes por Rol' not in cuerpo
    assert 'Leyenda:' in cuerpo
    assert 'Con +1 intento' in cuerpo
    assert 'Total de participantes:' in cuerpo
    assert '<strong>3</strong> de' in cuerpo
    assert 'participantes con exámenes' in cuerpo
    assert capturado.get('aprobados_examen') == 3, capturado
    assert capturado.get('participantes_con_examenes') == 3, capturado
    assert capturado.get('participantes') == 3, capturado
    assert capturado.get('total_participantes') == 3, capturado
    # Columnas por perfil: aprobados y quiénes necesitaron +1 intento.
    assert capturado.get('aprobados_por_perfil') == {
        'medico_general': 2, 'enfermero': 1}, capturado
    assert capturado.get('reintentos_por_perfil') == {'enfermero': 1}, \
        capturado

    # LMS regular: entra a sus métricas, sin la gráfica de abiertos.
    r = c.get('/tablero/metricas/lms/REG001')
    assert r.status_code == 200, r.status_code
    cuerpo_reg = r.get_data(as_text=True)
    assert 'Gráfica No 1. Participantes según perfil profesional' not in cuerpo_reg
    assert 'data:image/png;base64,' not in cuerpo_reg

    # Presencial sin LMS: sigue 404.
    assert c.get('/tablero/metricas/lms/PRES001').status_code == 404

    # La lista de abiertos muestra el enlace cuando hay contenidos LMS.
    r = c.get('/tablero/eventos/abiertos')
    assert r.status_code == 200, r.status_code
    cuerpo = r.get_data(as_text=True)
    assert 'Ver Métricas LMS' in cuerpo
    assert '/tablero/metricas/lms/ABILEG' in cuerpo


if __name__ == '__main__':
    pruebas = [(n, f) for n, f in sorted(globals().items())
               if n.startswith('test_') and callable(f)]
    for nombre, fn in pruebas:
        fn()
        print(f'OK {nombre}')
    print(f'{len(pruebas)} pruebas superadas')
