"""
Eventos abiertos (registro abierto) en el tablero:

- `/tablero/eventos/abiertos` muestra el enlace «Ver Métricas LMS» por
  actividad con contenidos (hoy está comentado en HTML y no se ve).
- La ruta de métricas LMS por evento acepta el evento con
  `es_evento_lms` (incluye el fallback legacy sin `lms_activo`), no solo
  el flag estricto, para que ese enlace no responda 404.
- Solo para eventos con registro abierto, sus métricas muestran el
  cuadro «Distribución de Participantes por Rol» (conteos y % por rol
  del participante en el evento).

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

from app.metricas_dinamicas import filas_distribucion_roles


def _tpl(nombre):
    return open(os.path.join(RAIZ, 'templates', nombre),
                encoding='utf-8').read()


def test_filas_distribucion_roles():
    filas = filas_distribucion_roles({'participante': 3, 'ponente': 1})
    assert [f['etiqueta'] for f in filas] == ['Participante', 'Ponente']
    assert filas[0]['total'] == 3 and filas[0]['porcentaje'] == 75.0
    assert filas[1]['total'] == 1 and filas[1]['porcentaje'] == 25.0
    assert filas_distribucion_roles({}) == []
    assert filas_distribucion_roles(None) == []
    # Sin rol y roles fuera del catálogo de métricas dinámicas.
    filas = filas_distribucion_roles({None: 2, 'organizador': 2,
                                      'jurado_poster': 1})
    etiquetas = {f['etiqueta'] for f in filas}
    assert 'Sin especificar' in etiquetas
    assert 'Organizador' in etiquetas
    assert 'Jurado poster' in etiquetas
    assert sum(f['total'] for f in filas) == 5


def test_enlace_metricas_lms_en_abiertos():
    tpl = _tpl('docencia_abiertas.html')
    # El enlace existe y ya no está dentro de un comentario HTML.
    assert '<!-- {% if evento.tiene_lms %}' not in tpl
    i_enlace = tpl.index("url_for('tablero_metricas_lms_evento'")
    seg = tpl[max(0, i_enlace - 400):i_enlace]
    assert '<!--' not in seg.rsplit('{% if evento.tiene_lms %}', 1)[-1]
    assert 'Ver Métricas LMS' in tpl[i_enlace:i_enlace + 300]


def test_cuadro_roles_solo_en_metricas_de_abiertos():
    tpl = _tpl('metricas_lms_evento.html')
    assert 'Distribución de Participantes por Rol' in tpl
    i_titulo = tpl.index('Distribución de Participantes por Rol')
    seg = tpl[max(0, i_titulo - 400):i_titulo]
    assert 'evento.registro_abierto' in seg
    assert 'distribucion_roles' in tpl


def test_ruta_lms_evento_acepta_fallback_y_pasa_roles():
    src = open(os.path.join(RAIZ, 'app.py'), encoding='utf-8').read()
    seg = src.split('def tablero_metricas_lms_evento')[1] \
             .split('def listar_eventos_abiertos')[0]
    assert 'es_evento_lms(evento)' in seg
    assert 'distribucion_roles=distribucion_roles' in seg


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
    for i in range(3):
        mod.collection_participantes.docs.append({
            'codigo_evento': 'ABILEG', 'rol': 'participante',
            'cedula': f'8-111-111{i}', 'nombres': 'Ana',
            'apellidos': f'P{i}'})
    mod.collection_participantes.docs.append({
        'codigo_evento': 'ABILEG', 'rol': 'ponente',
        'cedula': '8-222-2222', 'nombres': 'Pablo', 'apellidos': 'Ponente'})

    # El mock genérico no ejecuta pipelines: se resuelve el $group por rol.
    def agg_roles(pipeline):
        codigo = pipeline[0]['$match']['codigo_evento']
        conteos = {}
        for d in mod.collection_participantes.docs:
            if d.get('codigo_evento') == codigo:
                conteos[d.get('rol')] = conteos.get(d.get('rol'), 0) + 1
        return _Cur({'_id': rol, 'total': total}
                    for rol, total in conteos.items())
    mod.collection_participantes.aggregate = agg_roles

    mod.app.config['TESTING'] = True
    c = mod.app.test_client()
    with c.session_transaction() as s:
        s['_user_id'] = str(uid)
        s['_fresh'] = True

    # Legacy abierto: la ruta acepta el fallback y muestra el cuadro.
    r = c.get('/tablero/metricas/lms/ABILEG')
    assert r.status_code == 200, r.status_code
    cuerpo = r.get_data(as_text=True)
    assert 'Distribución de Participantes por Rol' in cuerpo
    assert '75.0%' in cuerpo and 'Ponente' in cuerpo

    # LMS regular: entra a sus métricas, sin el cuadro de abiertos.
    r = c.get('/tablero/metricas/lms/REG001')
    assert r.status_code == 200, r.status_code
    assert 'Distribución de Participantes por Rol' not in \
        r.get_data(as_text=True)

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
