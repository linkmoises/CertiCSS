"""
S9: Graduación no lleva certificado ni encuesta, pero su constancia conserva
el bloqueo por horario de los eventos regulares (corrección del usuario).

- GET /certificado/<nanoid> y GET /preview-certificado/<codigo> -> 404 para
  Graduación aunque tenga plantilla de certificado adjunta.
- La constancia de Graduación se bloquea antes de fecha_fin igual que Curso
  (302) y descarga tras fecha_fin (200); sin requisito de encuesta.
- Curso conserva su comportamiento (certificado 302 antes, 200 después).

Sin MongoDB real: se parchea pymongo.MongoClient antes de importar el
monolito. Ejecutar desde la raíz: python tests/test_graduacion_sin_certificado.py
"""
import copy
import os
import sys
from datetime import datetime, timedelta

RAIZ = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, RAIZ)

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
    def __getitem__(self, n): return self._db
    def __getattr__(self, n): return self._db


import pymongo
pymongo.MongoClient = _Client  # antes de importar el paquete app (ligadura temprana)


from app.events.services import es_evento_solo_constancia


def test_predicado_solo_constancia():
    for tipo in ('Graduación', 'graduacion', 'GRADUACIÓN', ' Graduación '):
        ev = {'tipo': tipo}
        antes = copy.deepcopy(ev)
        assert es_evento_solo_constancia(ev) is True, tipo
        assert ev == antes  # puro: no muta la entrada
    for ev in ({'tipo': 'Curso'}, {'tipo': 'Sesión Docente'}, {'tipo': ''},
               {'tipo': None}, {'tipo': 'Graduaciónx'}, {}, None):
        assert es_evento_solo_constancia(ev) is False, ev


def test_fuente_constancia_sin_guardia_ni_encuesta():
    app_src = open(os.path.join(RAIZ, 'app.py'), encoding='utf-8').read()
    tpl = open(os.path.join(RAIZ, 'templates', 'lista_certificados.html'),
               encoding='utf-8').read()
    seg = app_src.split('def descargar_constancia')[1].split('###')[0]
    # constancia: mismo bloqueo horario regular, sin exención ni encuesta
    assert 'es_evento_solo_constancia' not in seg
    assert 'encuesta' not in seg.lower() and 'survey' not in seg.lower()
    assert 'La constancia estará disponible al finalizar el evento.' in seg
    # lista: el bloque certificado/encuesta se oculta para Graduación, pero
    # el cálculo temporal (certificado_disponible) no tiene exención
    assert "resultado.tipo_evento != 'Graduación'" in tpl
    assert tpl.index('certificado_disponible = false') < \
        tpl.index("url_for('descargar_constancia'")


def test_rutas_certificado_404_y_constancia_con_horario():
    import pymongo
    pymongo.MongoClient = _Client
    import importlib.util
    from bson.objectid import ObjectId

    os.chdir(RAIZ)
    spec = importlib.util.spec_from_file_location(
        'certicss_app_main', os.path.join(RAIZ, 'app.py'))
    mod = importlib.util.module_from_spec(spec)
    sys.modules['certicss_app_main'] = mod
    spec.loader.exec_module(mod)

    ahora = datetime.now()
    tpl = os.path.join(RAIZ, 'tests', 'plantilla_test.pdf')
    uid = ObjectId()
    mod.collection_usuarios.docs.append({
        '_id': uid, 'email': 'p@t.pa', 'password': 'x',
        'rol': 'coordinador-local', 'cedula': '8-111-1111',
        'nombres': 'Part', 'apellidos': 'User'})

    def ev(codigo, tipo, fin):
        return {'codigo': codigo, 'tipo': tipo, 'nombre': 'Acto',
                'lugar': 'Domo', 'modalidad': 'Presencial',
                'unidad_ejecutora': 'UE', 'carga_horaria': '08',
                'fecha_inicio': fin - timedelta(hours=8), 'fecha_fin': fin,
                'certificado': tpl, 'constancia': tpl, 'autor': 'otro',
                'registro_abierto': False, 'evento_padre': False,
                'lms_activo': False, 'certificado_solo_expositores': False}

    fut, pas = ahora + timedelta(days=10), ahora - timedelta(days=10)
    mod.collection_eventos.docs += [
        ev('GRADFUT', 'Graduación', fut), ev('GRADPAS', 'Graduación', pas),
        ev('CUFUT', 'Curso', fut), ev('CUPAS', 'Curso', pas)]
    for nanoid, codigo in (('gradfut', 'GRADFUT'), ('gradpas', 'GRADPAS'),
                           ('cufut', 'CUFUT'), ('cupas', 'CUPAS')):
        mod.collection_participantes.docs.append({
            'nanoid': nanoid, 'codigo_evento': codigo, 'nombres': 'Ana',
            'apellidos': 'Pérez', 'cedula': '8-111-1111', 'cargo': 'Docente',
            'rol': 'participante'})

    mod.app.config['TESTING'] = True
    c = mod.app.test_client()
    # Graduación: certificado 404 con plantilla adjunta, antes y después
    assert c.get('/certificado/gradfut').status_code == 404
    assert c.get('/certificado/gradpas').status_code == 404
    # constancia de Graduación: bloqueo horario regular, igual que Curso
    r = c.get('/constancia/gradfut')
    assert r.status_code == 302 and '/buscar_certificados' in r.headers['Location']
    r = c.get('/constancia/gradpas')
    assert r.status_code == 200 and r.data[:4] == b'%PDF'
    # Curso intacto: certificado bloqueado antes, disponible después
    assert c.get('/certificado/cufut').status_code == 302
    r = c.get('/certificado/cupas')
    assert r.status_code == 200 and r.data[:4] == b'%PDF'
    assert c.get('/constancia/cufut').status_code == 302
    # preview de certificado: Graduación 404 (antes del 403 de permisos)
    with c.session_transaction() as s:
        s['_user_id'] = str(uid); s['_fresh'] = True
    assert c.get('/preview-certificado/GRADFUT').status_code == 404
    assert c.get('/preview-certificado/CUPAS').status_code == 403


if __name__ == '__main__':
    pruebas = [(n, f) for n, f in sorted(globals().items())
               if n.startswith('test_') and callable(f)]
    for nombre, fn in pruebas:
        fn()
        print(f'OK {nombre}')
    print(f'{len(pruebas)} pruebas superadas')
