"""
Tests de la normalización de renombramientos históricos de unidades.

Cubre:
- Helpers puros: slugify, normalizar_texto, nombres_equivalentes.
- validar_colisiones y revisar_renombramiento (clasificación pre/post/otra/sin).
- aplicar_renombramiento (alias en el canónico + normalización filtrada + estado).
- detectar_renombramientos / resumen_huerfanos / generar_respaldo.
- Jerarquía administrativa (árbol, aplanado, descendientes, anti-ciclos).

Usan colecciones mockeadas en memoria (FakeCollection): sin tocar MongoDB.
"""

import sys
import os
from datetime import datetime

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.unidades_data import (
    REGION_A_CSS,
    slugify,
    normalizar_texto,
    nombres_equivalentes,
)
from app.unidades_normalizacion import (
    validar_colisiones,
    revisar_renombramiento,
    aplicar_renombramiento,
    detectar_renombramientos,
    resumen_huerfanos,
    generar_respaldo,
)


class _InsertResult:
    def __init__(self, inserted_id):
        self.inserted_id = inserted_id


class _UpdateResult:
    def __init__(self, modified_count):
        self.modified_count = modified_count


class FakeCollection:
    """Implementación mínima en memoria de las operaciones usadas."""

    def __init__(self, docs=None):
        self._docs = [dict(d) for d in (docs or [])]

    def _match(self, doc, filtro):
        if not filtro:
            return True
        for k, v in filtro.items():
            if k == '$or':
                if not any(self._match(doc, sub) for sub in v):
                    return False
            elif k == '$and':
                if not all(self._match(doc, sub) for sub in v):
                    return False
            elif not self._match_campo(doc, k, v):
                return False
        return True

    def _match_campo(self, doc, k, v):
        if isinstance(v, dict) and any(str(op).startswith('$') for op in v):
            actual = doc.get(k)
            for op, val in v.items():
                if op == '$in':
                    if isinstance(actual, list):
                        if not any(a in val for a in actual):
                            return False
                    elif actual not in val:
                        return False
                elif op == '$nin':
                    if isinstance(actual, list):
                        if any(a in val for a in actual):
                            return False
                    elif actual in val:
                        return False
                elif op == '$ne':
                    if actual == val or str(actual) == str(val):
                        return False
                else:
                    raise NotImplementedError(op)
            return True
        if k == '_id':
            return doc.get('_id') == v or str(doc.get('_id')) == str(v)
        actual = doc.get(k)
        if isinstance(actual, list):
            return v in actual
        return actual == v

    def _proyectar(self, d, proyeccion):
        out = {}
        if '_id' in d:
            out['_id'] = d['_id']
        for campo in proyeccion:
            if campo in d:
                out[campo] = d[campo]
        return out

    def find(self, filtro=None, proyeccion=None):
        resultado = [d for d in self._docs if self._match(d, filtro or {})]
        if proyeccion is not None:
            resultado = [self._proyectar(d, proyeccion) for d in resultado]
        return resultado

    def find_one(self, filtro=None, proyeccion=None):
        for d in self._docs:
            if self._match(d, filtro or {}):
                if proyeccion is not None:
                    return self._proyectar(d, proyeccion)
                return d
        return None

    def count_documents(self, filtro=None):
        return sum(1 for d in self._docs if self._match(d, filtro or {}))

    def distinct(self, campo, filtro=None):
        vistos = set()
        salida = []
        for d in self._docs:
            if self._match(d, filtro or {}):
                valor = d.get(campo)
                valores = valor if isinstance(valor, list) else [valor]
                for v in valores:
                    if v is not None and v not in vistos:
                        vistos.add(v)
                        salida.append(v)
        return salida

    def insert_one(self, doc):
        nuevo = dict(doc)
        nuevo.setdefault('_id', object())
        self._docs.append(nuevo)
        return _InsertResult(nuevo['_id'])

    def insert_many(self, docs):
        return [self.insert_one(d) for d in docs]

    def update_one(self, filtro, update, upsert=False):
        for d in self._docs:
            if self._match(d, filtro or {}):
                self._apply(d, update)
                return _UpdateResult(1)
        if upsert:
            nuevo = dict(filtro)
            nuevo.setdefault('_id', object())
            self._apply(nuevo, update)
            self._docs.append(nuevo)
            return _UpdateResult(1)
        return _UpdateResult(0)

    def update_many(self, filtro, update):
        n = 0
        for d in self._docs:
            if self._match(d, filtro or {}):
                self._apply(d, update)
                n += 1
        return _UpdateResult(n)

    def _apply(self, doc, update):
        for k, v in update.items():
            if k == '$set':
                for campo, valor in v.items():
                    doc[campo] = valor
            elif k == '$addToSet':
                for campo, valor in v.items():
                    if campo not in doc or doc[campo] is None:
                        doc[campo] = [valor]
                    elif isinstance(doc[campo], list):
                        if valor not in doc[campo]:
                            doc[campo].append(valor)
            elif k == '$setOnInsert':
                for campo, valor in v.items():
                    doc.setdefault(campo, valor)
            elif k == '$inc':
                for campo, valor in v.items():
                    doc[campo] = doc.get(campo, 0) + valor
            else:
                raise NotImplementedError(k)


def _unidad(nombre, region, aliases=None, _id=None):
    doc = {'_id': _id or nombre, 'nombre': nombre, 'region': region}
    if aliases:
        doc['nombres_anteriores'] = list(aliases)
    return doc


def _renombramiento(estado='propuesto', region='panama', fecha_corte=None):
    return {
        '_id': 'r1',
        'nombre_anterior': 'Viejo Hospital',
        'canonico': 'Hospital Nuevo',
        'region': region,
        'fecha_renombre': fecha_corte or datetime(2024, 1, 1),
        'estado': estado,
    }


def _colecciones():
    unidades = FakeCollection([_unidad('Hospital Nuevo', 'panama')])
    eventos = FakeCollection([
        {'_id': 'e1', 'codigo': 'EV1', 'unidad_ejecutora': 'Viejo Hospital',
         'region': 'panama', 'fecha_inicio': datetime(2025, 1, 1)},
        {'_id': 'e2', 'codigo': 'EV2', 'unidad_ejecutora': 'Viejo Hospital',
         'region': 'panama', 'fecha_inicio': datetime(2023, 1, 1)},
        {'_id': 'e3', 'codigo': 'EV3', 'unidad_ejecutora': 'Viejo Hospital',
         'region': 'chiriqui', 'fecha_inicio': datetime(2025, 1, 1)},
        {'_id': 'e4', 'codigo': 'EV4', 'unidad_ejecutora': 'Viejo Hospital',
         'region': 'panama'},
        {'_id': 'e5', 'codigo': 'EV5', 'unidad_ejecutora': 'Otro Nombre',
         'region': 'panama', 'fecha_inicio': datetime(2025, 1, 1)},
    ])
    participantes = FakeCollection([
        {'_id': 'p1', 'unidad': 'Viejo Hospital', 'region': 'panama', 'codigo_evento': 'EV1'},
        {'_id': 'p2', 'unidad': 'Viejo Hospital', 'region': 'panama', 'codigo_evento': 'EV2'},
        {'_id': 'p3', 'unidad': 'Viejo Hospital', 'region': 'chiriqui', 'codigo_evento': 'EV1'},
        {'_id': 'p4', 'unidad': 'Viejo Hospital', 'region': 'panama', 'codigo_evento': 'DESCONOCIDO'},
        {'_id': 'p5', 'unidad': 'Viejo Hospital', 'region': 'panama'},
    ])
    usuarios = FakeCollection([
        {'_id': 'us1', 'unidad_ejecutora': 'Viejo Hospital', 'region': 'css081',
         'timestamp': datetime(2025, 1, 1)},
        {'_id': 'us2', 'unidad_ejecutora': 'Viejo Hospital', 'region': 'css081',
         'timestamp': datetime(2023, 1, 1)},
        {'_id': 'us3', 'unidad_ejecutora': 'Viejo Hospital', 'region': 'css02',
         'timestamp': datetime(2025, 1, 1)},
        {'_id': 'us4', 'unidad_ejecutora': 'Viejo Hospital', 'region': 'css081'},
    ])
    renombramientos = FakeCollection([_renombramiento()])
    return unidades, eventos, participantes, usuarios, renombramientos


def test_slugify():
    assert slugify('Hospital Dr. Arnulfo Arias Madrid') == 'hospital-dr-arnulfo-arias-madrid'
    assert slugify('Coordinación Regional - Coclé') == 'coordinacion-regional-cocle'
    assert slugify('') == 'unidad'
    assert slugify(None) == 'unidad'


def test_normalizar_texto():
    assert normalizar_texto('Hospital DR. Arnulfo Arias ') == 'hospitaldrarnulfoarias'
    assert normalizar_texto('Coclé') == normalizar_texto('cocle')
    assert normalizar_texto(None) == ''


def test_nombres_equivalentes():
    doc = _unidad('Hospital Nuevo', 'panama', aliases=['Viejo Hospital', '', 'Hospital Nuevo'])
    assert nombres_equivalentes(doc) == ['Hospital Nuevo', 'Viejo Hospital']
    assert nombres_equivalentes(_unidad('Solo', 'cocle')) == ['Solo']
    assert nombres_equivalentes({'nombre': None}) == []


def test_validar_colisiones_ok():
    unidades, *_ = _colecciones()
    assert validar_colisiones(_renombramiento(), unidades) == []


def test_validar_colisiones_faltan_nombres():
    unidades, *_ = _colecciones()
    problemas = validar_colisiones({'canonico': 'Hospital Nuevo', 'region': 'panama'}, unidades)
    assert any('nombre anterior' in p for p in problemas)
    problemas = validar_colisiones({'nombre_anterior': 'X', 'region': 'panama'}, unidades)
    assert any('canónico' in p for p in problemas)


def test_validar_colisiones_canonico_inexistente():
    unidades, *_ = _colecciones()
    doc = dict(_renombramiento())
    doc['canonico'] = 'No Existe'
    problemas = validar_colisiones(doc, unidades)
    assert any('No existe una unidad canónica' in p for p in problemas)


def test_validar_colisiones_canonico_ambiguo():
    unidades = FakeCollection([
        _unidad('Hospital Nuevo', 'panama'),
        _unidad('Hospital Nuevo', 'chiriqui'),
    ])
    doc = dict(_renombramiento())
    doc['region'] = None
    problemas = validar_colisiones(doc, unidades)
    assert any('varias regiones' in p for p in problemas)


def test_validar_colisiones_por_homonimo_o_alias():
    unidades, *_ = _colecciones()
    unidades.insert_one(_unidad('Viejo Hospital', 'panama'))
    problemas = validar_colisiones(_renombramiento(), unidades)
    assert any('ya es usado' in p for p in problemas)

    unidades2 = FakeCollection([
        _unidad('Hospital Nuevo', 'panama'),
        _unidad('Otra Unidad', 'panama', aliases=['Viejo Hospital']),
    ])
    problemas = validar_colisiones(_renombramiento(), unidades2)
    assert any('ya es usado' in p for p in problemas)


def test_revisar_renombramiento_clasifica():
    unidades, eventos, participantes, usuarios, _ = _colecciones()
    revision = revisar_renombramiento(_renombramiento(), unidades, eventos, participantes, usuarios)

    assert [e['_id'] for e in revision['eventos']['post_fecha']] == ['e1']
    assert [e['_id'] for e in revision['eventos']['pre_fecha']] == ['e2']
    assert [e['_id'] for e in revision['eventos']['otra_region']] == ['e3']
    assert [e['_id'] for e in revision['eventos']['sin_clasificar']] == ['e4']

    assert [p['_id'] for p in revision['participantes']['post_fecha']] == ['p1']
    assert [p['_id'] for p in revision['participantes']['pre_fecha']] == ['p2']
    assert [p['_id'] for p in revision['participantes']['otra_region']] == ['p3']
    assert sorted(p['_id'] for p in revision['participantes']['sin_clasificar']) == ['p4', 'p5']

    assert [u['_id'] for u in revision['usuarios']['post_fecha']] == ['us1']
    assert [u['_id'] for u in revision['usuarios']['pre_fecha']] == ['us2']
    assert [u['_id'] for u in revision['usuarios']['otra_region']] == ['us3']
    assert [u['_id'] for u in revision['usuarios']['sin_clasificar']] == ['us4']

    assert revision['colisiones'] == []
    assert revision['totales'] == {
        'eventos': {'post_fecha': 1, 'pre_fecha': 1, 'sin_clasificar': 1, 'otra_region': 1},
        'participantes': {'post_fecha': 1, 'pre_fecha': 1, 'sin_clasificar': 2, 'otra_region': 1},
        'usuarios': {'post_fecha': 1, 'pre_fecha': 1, 'sin_clasificar': 1, 'otra_region': 1},
    }


def test_aplicar_renombramiento_normaliza_solo_post():
    unidades, eventos, participantes, usuarios, renombramientos = _colecciones()
    conteo = aplicar_renombramiento(
        _renombramiento(), unidades, eventos, participantes, usuarios,
        renombramientos, usuario_email='admin@css.gob.pa')

    assert conteo == {'unidades': 1, 'eventos': 1, 'participantes': 1, 'usuarios': 1}

    canonico = unidades.find_one({'nombre': 'Hospital Nuevo'})
    assert 'Viejo Hospital' in canonico['nombres_anteriores']

    assert eventos.find_one({'_id': 'e1'})['unidad_ejecutora'] == 'Hospital Nuevo'
    assert eventos.find_one({'_id': 'e2'})['unidad_ejecutora'] == 'Viejo Hospital'
    assert eventos.find_one({'_id': 'e3'})['unidad_ejecutora'] == 'Viejo Hospital'
    assert eventos.find_one({'_id': 'e4'})['unidad_ejecutora'] == 'Viejo Hospital'

    assert participantes.find_one({'_id': 'p1'})['unidad'] == 'Hospital Nuevo'
    assert participantes.find_one({'_id': 'p2'})['unidad'] == 'Viejo Hospital'
    assert participantes.find_one({'_id': 'p3'})['unidad'] == 'Viejo Hospital'
    assert participantes.find_one({'_id': 'p4'})['unidad'] == 'Viejo Hospital'

    assert usuarios.find_one({'_id': 'us1'})['unidad_ejecutora'] == 'Hospital Nuevo'
    assert usuarios.find_one({'_id': 'us2'})['unidad_ejecutora'] == 'Viejo Hospital'
    assert usuarios.find_one({'_id': 'us3'})['unidad_ejecutora'] == 'Viejo Hospital'

    renom = renombramientos.find_one({'_id': 'r1'})
    assert renom['estado'] == 'aplicado'
    assert renom['aplicado_por'] == 'admin@css.gob.pa'


def test_aplicar_renombramiento_doble_falla():
    unidades, eventos, participantes, usuarios, renombramientos = _colecciones()
    aplicar_renombramiento(_renombramiento(), unidades, eventos, participantes, usuarios, renombramientos)
    aplicado = renombramientos.find_one({'_id': 'r1'})
    try:
        aplicar_renombramiento(aplicado, unidades, eventos, participantes, usuarios, renombramientos)
        assert False, 'debería haber lanzado ValueError'
    except ValueError:
        pass


def test_detectar_renombramientos():
    unidades = FakeCollection([
        _unidad('Hospital Central', 'panama', aliases=['Antiguo Central']),
        _unidad('Hospital Norte', 'chiriqui'),
    ])
    eventos = FakeCollection([
        {'_id': 'e1', 'codigo': 'E1', 'unidad_ejecutora': 'Antiguo Central', 'region': 'panama'},
        {'_id': 'e2', 'codigo': 'E2', 'unidad_ejecutora': 'Hospital Central Antiguo', 'region': 'panama'},
        {'_id': 'e3', 'codigo': 'E3', 'unidad_ejecutora': 'Hospital Norte', 'region': 'chiriqui'},
    ])
    participantes = FakeCollection([])
    usuarios = FakeCollection([])
    renombramientos = FakeCollection([])

    resultado = detectar_renombramientos(unidades, eventos, participantes, usuarios, renombramientos)

    assert resultado['total_nombres'] == 3
    assert resultado['total_huerfanos'] == 1
    assert resultado['advertencias'] == []
    huerfano = resultado['huerfanos'][0]
    assert huerfano['nombre'] == 'Hospital Central Antiguo'
    assert huerfano['region'] == 'panama'
    assert huerfano['candidatos'] and huerfano['candidatos'][0]['unidad'] == 'Hospital Central'
    assert len(resultado['propuestas']) == 1

    propuesta = renombramientos.find_one({'nombre_anterior': 'Hospital Central Antiguo'})
    assert propuesta['canonico'] == 'Hospital Central'
    assert propuesta['region'] == 'panama'
    assert propuesta['estado'] == 'propuesto'


def test_detectar_advertencias_homonimas():
    unidades = FakeCollection([
        _unidad('Hospital Nuevo', 'panama'),
        _unidad('Hospital Nuevo', 'panama'),
    ])
    eventos = FakeCollection([])
    participantes = FakeCollection([])
    usuarios = FakeCollection([])
    renombramientos = FakeCollection([])
    resultado = detectar_renombramientos(unidades, eventos, participantes, usuarios, renombramientos)
    assert any(a['nombre'] == 'Hospital Nuevo' and a['region'] == 'panama' and a['cantidad'] == 2
               for a in resultado['advertencias'])


def test_resumen_huerfanos_antes_y_despues():
    unidades = FakeCollection([_unidad('Hospital Central', 'panama')])
    eventos = FakeCollection([
        {'_id': 'e1', 'codigo': 'E1', 'unidad_ejecutora': 'Antiguo Central', 'region': 'panama'},
    ])
    participantes = FakeCollection([])
    usuarios = FakeCollection([])

    resumen = resumen_huerfanos(unidades, eventos, participantes, usuarios)
    assert resumen['total_huerfanos'] == 1
    assert resumen['huerfanos'] == ['Antiguo Central']

    unidades.update_one({'nombre': 'Hospital Central'}, {'$addToSet': {'nombres_anteriores': 'Antiguo Central'}})
    resumen = resumen_huerfanos(unidades, eventos, participantes, usuarios)
    assert resumen['total_huerfanos'] == 0
    assert resumen['resueltos'] == resumen['total_nombres'] == 1


def test_generar_respaldo_solo_post_fecha():
    unidades, eventos, participantes, usuarios, _ = _colecciones()
    respaldo = generar_respaldo(_renombramiento(), unidades, eventos, participantes, usuarios)
    assert [e['_id'] for e in respaldo['eventos']] == ['e1']
    assert [p['_id'] for p in respaldo['participantes']] == ['p1']
    assert [u['_id'] for u in respaldo['usuarios']] == ['us1']
    assert respaldo['renombramiento']['nombre_anterior'] == 'Viejo Hospital'
    assert isinstance(respaldo['generado'], str)


def test_arbol_administrativas_y_aplanado(monkeypatch):
    import app as app_pkg
    from app.unidades_data import arbol_administrativas, aplanar_arbol, opciones_jerarquizadas_por_region

    fake = FakeCollection([
        {'_id': 'a', 'nombre': 'CSS Central', 'categoria': 'administrativa', 'unidad_padre': None, 'activo': True, 'tipo': 'Departamento'},
        {'_id': 'b', 'nombre': 'Dep Farmacia', 'categoria': 'administrativa', 'unidad_padre': 'a', 'activo': True, 'tipo': 'Departamento'},
        {'_id': 'c', 'nombre': 'Sección X', 'categoria': 'administrativa', 'unidad_padre': 'b', 'activo': True, 'tipo': 'Sección'},
        {'_id': 'd', 'nombre': 'CSS Otra', 'categoria': 'administrativa', 'unidad_padre': None, 'activo': True, 'tipo': 'Departamento'},
    ])
    monkeypatch.setattr(app_pkg, 'collection_unidades', fake)

    arbol = arbol_administrativas()
    plano = aplanar_arbol(arbol)
    nombres = [u['nombre'] for u, nivel in plano]
    niveles = [nivel for _, nivel in plano]

    assert nombres == ['CSS Central', 'Dep Farmacia', 'Sección X', 'CSS Otra']
    assert niveles == [0, 1, 2, 0]

    opciones = opciones_jerarquizadas_por_region()
    assert opciones['administrativas'] == [
        ('CSS Central', 0), ('Dep Farmacia', 1), ('Sección X', 2), ('CSS Otra', 0),
    ]


def test_descendientes_y_anti_ciclos(monkeypatch):
    import app as app_pkg
    from app.unidades_data import descendientes_administrativas, unidad_puede_ser_padre

    fake = FakeCollection([
        {'_id': 'a', 'nombre': 'CSS Central', 'categoria': 'administrativa', 'unidad_padre': None, 'activo': True},
        {'_id': 'b', 'nombre': 'Dep Farmacia', 'categoria': 'administrativa', 'unidad_padre': 'a', 'activo': True},
        {'_id': 'c', 'nombre': 'Sección X', 'categoria': 'administrativa', 'unidad_padre': 'b', 'activo': True},
    ])
    monkeypatch.setattr(app_pkg, 'collection_unidades', fake)

    assert descendientes_administrativas('a') == ['b', 'c']
    assert descendientes_administrativas('b') == ['c']
    assert descendientes_administrativas('c') == []

    assert unidad_puede_ser_padre('a', 'a') is False
    assert unidad_puede_ser_padre('a', 'b') is False
    assert unidad_puede_ser_padre('a', 'c') is False
    assert unidad_puede_ser_padre('b', 'a') is True
    assert unidad_puede_ser_padre('a', None) is True
    assert unidad_puede_ser_padre('a', 'x') is True


def test_context_processor_inyecta_unidades_jerarquizadas(monkeypatch):
    import app as app_pkg
    from app import app as flask_app
    from flask import render_template_string

    fake = FakeCollection([
        {'_id': 'a', 'nombre': 'CSS Central', 'categoria': 'administrativa', 'unidad_padre': None, 'activo': True, 'tipo': 'Departamento'},
    ])
    monkeypatch.setattr(app_pkg, 'collection_unidades', fake)

    with flask_app.test_request_context():
        html = render_template_string(
            "{{ unidades_jerarquizadas | tojson }}"
        )
    assert 'CSS Central' in html
    assert 'administrativas' in html


def test_context_processor_nunca_deja_variables_undefined(monkeypatch):
    # Regresión producción: si la data falla, las variables deben existir ({}),
    # no quedar Undefined y reventar el tojson del template.
    import app.unidades_data as ud
    import app as app_pkg
    from app import injectar_unidades

    def boom():
        raise RuntimeError('simula fallo de Mongo en producción')

    monkeypatch.setattr(ud, 'unidades_por_region', boom)
    monkeypatch.setattr(ud, 'unidades_por_region_usuario', boom)
    monkeypatch.setattr(ud, 'opciones_jerarquizadas_por_region', boom)

    ctx = injectar_unidades()
    assert ctx == {
        'unidades_por_region': {},
        'unidades_por_region_usuario': {},
        'unidades_jerarquizadas': {},
    }


def test_tojson_de_globales_con_default(monkeypatch):
    # Los templates toleran variables ausentes: default({}) en vez de error Undefined
    import app as app_pkg
    from app import app as flask_app
    from app.unidades_data import invalidar_cache_unidades
    from flask import render_template_string

    invalidar_cache_unidades()
    monkeypatch.setattr(app_pkg, 'collection_unidades', FakeCollection([]))
    with flask_app.test_request_context():
        html = render_template_string(
            "{{ unidades_por_region | default({}) | tojson }}|"
            "{{ unidades_por_region_usuario | default({}) | tojson }}|"
            "{{ unidades_jerarquizadas | default({}) | tojson }}"
        )
    assert html.startswith('{}|{}|')


def test_app_raiz_wsgi_inyecta_globales_unidades():
    # Regresión producción: la app que corre (wsgi.py) es app.py RAÍZ, no el
    # paquete app/__init__.py. Si el context processor solo vive en el paquete,
    # en producción los selects quedan vacíos (solo "Otra unidad").
    import importlib.util
    import os
    import sys

    raiz = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'app.py')
    spec = importlib.util.spec_from_file_location('main_app_wsgi_test', raiz)
    mod = importlib.util.module_from_spec(spec)
    sys.modules['main_app_wsgi_test'] = mod
    spec.loader.exec_module(mod)

    with mod.app.test_request_context('/'):
        ctx = {}
        mod.app.update_template_context(ctx)
    assert {
        'unidades_por_region',
        'unidades_por_region_usuario',
        'unidades_jerarquizadas',
    } <= set(ctx)
    # La app servida también debe exponer REGION_LABEL (lo usan las
    # plantillas de renombramientos y unidades).
    assert mod.app.jinja_env.globals.get('REGION_LABEL') is not None
