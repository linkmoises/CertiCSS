"""
Tests del filtro por rango de fechas de /tablero/eventos.

Verifica:
- La fecha de inicio del evento debe caer dentro del rango (inclusive).
- El rango reemplaza al filtro de Periodo (proximos/anteriores).
- Se toleran los eventos legacy que guardan las fechas como texto ISO.
- El rango se conserva en los links de paginacion.
- Con rango aplicado el listado va en orden cronologico.

Requiere MongoDB corriendo (mongodb://localhost:27017) — igual que el resto de
los scripts de tests/.

Ejecutar:  python tests/test_filtro_fechas_eventos.py
"""

import sys
import os
import re
import importlib.util
from datetime import datetime, timedelta

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from bson.objectid import ObjectId

# Cargar app.py (módulo raíz) igual que wsgi.py
_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'app.py'))
_spec = importlib.util.spec_from_file_location("main_app", _SRC)
main_app = importlib.util.module_from_spec(_spec)
sys.modules["main_app"] = main_app
_spec.loader.exec_module(main_app)

from app.events.routes import _parsear_fecha_filtro, _condicion_filtro_fechas

PREFIJO = 'TEST_FILTRO_FECHAS_'
COD_USUARIO = 'test_filtro_fechas_admin@x.com'


def _limpiar():
    main_app.collection_eventos.delete_many({'codigo': {'$regex': '^' + PREFIJO}})
    main_app.collection_usuarios.delete_many({'email': COD_USUARIO})
    main_app.collection_participantes.delete_many({'codigo_evento': {'$regex': '^' + PREFIJO}})


def _crear_usuario():
    user_id = ObjectId()
    main_app.collection_usuarios.insert_one({
        '_id': user_id, 'email': COD_USUARIO, 'password': 'x',
        'rol': 'administrador', 'nombres': 'Admin', 'apellidos': 'Filtro',
        'cedula': '1-111-1111'
    })
    return user_id


def _crear_evento(codigo, nombre, fecha_inicio, fecha_fin):
    main_app.collection_eventos.insert_one({
        'codigo': codigo, 'nombre': nombre, 'unidad_ejecutora': 'CSS',
        'region': 'panama', 'modalidad': 'Presencial', 'tipo': 'General',
        'estado_evento': 'publicado', 'carga_horaria': 4, 'certificado': 'x.pdf',
        'fecha_inicio': fecha_inicio, 'fecha_fin': fecha_fin
    })


def _eventos_en_html(html):
    """Códigos de evento presentes en el HTML, en orden de aparición."""
    encontrados, vistos = [], set()
    for codigo in re.findall(rf'{PREFIJO}[A-Z0-9_]+', html):
        if codigo not in vistos:
            encontrados.append(codigo)
            vistos.add(codigo)
    return encontrados


class TestFiltroFechasEventos:
    """Casos del filtro por rango de fechas."""

    def __init__(self):
        self.fallos = []
        self.total = 0
        self.client = None

    def _check(self, nombre, condicion, detalle=''):
        self.total += 1
        if condicion:
            print(f"  OK   {nombre}")
        else:
            print(f"  FALLA {nombre} {detalle}")
            self.fallos.append(nombre)

    def _preparar(self):
        _limpiar()
        user_id = _crear_usuario()
        self.client = main_app.app.test_client()
        with self.client.session_transaction() as sess:
            sess['_user_id'] = str(user_id)

    def _pedir(self, params=''):
        respuesta = self.client.get('/tablero/eventos' + params)
        return respuesta.status_code, respuesta.get_data(as_text=True)

    # ------------------------------------------------------------------
    # Helper de parseo
    # ------------------------------------------------------------------
    def test_parsear_fecha_filtro(self):
        print("\ntest_parsear_fecha_filtro")
        self._check('fecha válida', _parsear_fecha_filtro('2026-10-01') is not None)
        self._check('fecha vacía', _parsear_fecha_filtro('') is None)
        self._check('fecha None', _parsear_fecha_filtro(None) is None)
        self._check('fecha inválida', _parsear_fecha_filtro('no-es-fecha') is None)
        self._check('fecha con spaces', _parsear_fecha_filtro(' 2026-10-01 ') is not None)

    def test_condicion_filtro_fechas(self):
        print("\ntest_condicion_filtro_fechas")
        from datetime import date
        condicion = _condicion_filtro_fechas(date(2026, 10, 1), date(2026, 10, 31))
        ramas = condicion['$or']
        self._check('dos ramas (fecha BSON y texto ISO)', len(ramas) == 2)
        self._check('la rama BSON usa $gte/$lte',
                    '$gte' in ramas[0]['fecha_inicio'] and '$lte' in ramas[0]['fecha_inicio'])
        self._check('la rama texto usa formato ISO',
                    isinstance(ramas[1]['fecha_inicio']['$gte'], str))
        solo_desde = _condicion_filtro_fechas(date(2026, 10, 1), None)
        self._check('solo $gte sin $lte',
                    '$lte' not in solo_desde['$or'][0]['fecha_inicio'])
        solo_hasta = _condicion_filtro_fechas(None, date(2026, 10, 31))
        self._check('solo $lte sin $gte',
                    '$gte' not in solo_hasta['$or'][0]['fecha_inicio'])

    # ------------------------------------------------------------------
    # Comportamiento del listado
    # ------------------------------------------------------------------
    def test_rango_solo_fecha_inicio_dentro(self):
        print("\ntest_rango_solo_fecha_inicio_dentro")
        self._preparar()
        _crear_evento(PREFIJO + 'SEP', 'A septiembre',
                      datetime(2026, 9, 1, 8), datetime(2026, 9, 1, 17))
        _crear_evento(PREFIJO + 'OCT', 'B octubre',
                      datetime(2026, 10, 5, 8), datetime(2026, 10, 5, 17))
        # Empieza en septiembre pero termina en octubre: NO entra (la fecha de
        # inicio es la que se filtra).
        _crear_evento(PREFIJO + 'CRSO', 'C curso 15sep-20oct',
                      datetime(2026, 9, 15, 8), datetime(2026, 10, 20, 17))

        code, html = self._pedir('?fecha_desde=2026-10-01&fecha_hasta=2026-10-31')
        self._check('HTTP 200', code == 200)
        self._check('solo el evento de octubre',
                    _eventos_en_html(html) == [PREFIJO + 'OCT'],
                    f'obtenido: {_eventos_en_html(html)}')

    def test_rango_incluye_legacy_con_fecha_texto(self):
        print("\ntest_rango_incluye_legacy_con_fecha_texto")
        self._preparar()
        _crear_evento(PREFIJO + 'LEGC', 'D legacy fecha texto',
                      '2026-10-08 08:00:00', '2026-10-08 17:00:00')
        _crear_evento(PREFIJO + 'SEP', 'A septiembre',
                      datetime(2026, 9, 1, 8), datetime(2026, 9, 1, 17))
        code, html = self._pedir('?fecha_desde=2026-10-01&fecha_hasta=2026-10-31')
        self._check('HTTP 200', code == 200)
        self._check('el evento legacy con fecha en texto aparece',
                    PREFIJO + 'LEGC' in _eventos_en_html(html),
                    f'obtenido: {_eventos_en_html(html)}')

    def test_rango_invertido_se_corrige(self):
        print("\ntest_rango_invertido_se_corrige")
        self._preparar()
        _crear_evento(PREFIJO + 'OCT', 'B octubre',
                      datetime(2026, 10, 5, 8), datetime(2026, 10, 5, 17))
        code, html = self._pedir('?fecha_desde=2026-10-31&fecha_hasta=2026-10-01')
        self._check('HTTP 200', code == 200)
        self._check('el rango invertido devuelve el mismo resultado',
                    _eventos_en_html(html) == [PREFIJO + 'OCT'],
                    f'obtenido: {_eventos_en_html(html)}')

    def test_fecha_invalida_se_ignora(self):
        print("\ntest_fecha_invalida_se_ignora")
        self._preparar()
        _crear_evento(PREFIJO + 'OCT', 'B octubre',
                      datetime(2026, 10, 5, 8), datetime(2026, 10, 5, 17))
        code, html = self._pedir('?fecha_desde=xx&fecha_hasta=2026-10-31')
        self._check('HTTP 200', code == 200)
        self._check('la fecha inválida no rompe el listado',
                    PREFIJO + 'OCT' in _eventos_en_html(html),
                    f'obtenido: {_eventos_en_html(html)}')

    def test_rango_reemplaza_al_periodo(self):
        print("\ntest_rango_reemplaza_al_periodo")
        self._preparar()
        _crear_evento(PREFIJO + 'OCT', 'B octubre',
                      datetime(2026, 10, 5, 8), datetime(2026, 10, 5, 17))
        code, html = self._pedir('?fecha_desde=2026-10-01&fecha_hasta=2026-10-31&periodo=proximos')
        self._check('HTTP 200', code == 200)
        self._check('el rango ignora el periodo "proximos"',
                    _eventos_en_html(html) == [PREFIJO + 'OCT'],
                    f'obtenido: {_eventos_en_html(html)}')
        self._check('el select de periodo vuelve a "Todos"',
                    '<option value="todos" selected>' in html)

    def test_rango_con_busqueda_texto(self):
        print("\ntest_rango_con_busqueda_texto")
        self._preparar()
        _crear_evento(PREFIJO + 'OCT', 'B octubre',
                      datetime(2026, 10, 5, 8), datetime(2026, 10, 5, 17))
        _crear_evento(PREFIJO + 'OTR', 'E otro evento',
                      datetime(2026, 10, 7, 8), datetime(2026, 10, 7, 17))
        code, html = self._pedir('?fecha_desde=2026-10-01&fecha_hasta=2026-10-31&q=octubre')
        self._check('HTTP 200', code == 200)
        self._check('rango + búsqueda se combinan',
                    _eventos_en_html(html) == [PREFIJO + 'OCT'],
                    f'obtenido: {_eventos_en_html(html)}')

    def test_orden_cronologico_con_rango(self):
        print("\ntest_orden_cronologico_con_rango")
        self._preparar()
        for indice, dia in enumerate([1, 2, 3]):
            _crear_evento(f'{PREFIJO}ORD{indice}', f'Evento {indice}',
                          datetime(2026, 10, dia, 8), datetime(2026, 10, dia, 17))
        code, html = self._pedir('?fecha_desde=2026-10-01&fecha_hasta=2026-10-31')
        self._check('HTTP 200', code == 200)
        self._check('orden ascendente por fecha de inicio',
                    _eventos_en_html(html) == [PREFIJO + 'ORD0', PREFIJO + 'ORD1', PREFIJO + 'ORD2'],
                    f'obtenido: {_eventos_en_html(html)}')

    def test_paginacion_conserva_el_rango(self):
        print("\ntest_paginacion_conserva_el_rango")
        self._preparar()
        base = datetime(2026, 10, 1, 8)
        for indice in range(25):
            _crear_evento(f'{PREFIJO}PAG{indice:02d}', f'Evento {indice:02d}',
                          base + timedelta(days=indice),
                          base + timedelta(days=indice, hours=9))
        code, html = self._pedir('?fecha_desde=2026-10-01&fecha_hasta=2026-10-31')
        self._check('HTTP 200', code == 200)
        self._check('el link de página siguiente conserva el rango',
                    re.search(r'page/2\?[^"]*fecha_desde=2026-10-01', html) is not None)
        code, html2 = self._pedir('/page/2?fecha_desde=2026-10-01&fecha_hasta=2026-10-31')
        self._check('página 2 con el rango', 'Página 2 de 2' in html2)
        self._check('el link de página anterior conserva el rango',
                    re.search(r'page/1\?[^"]*fecha_hasta=2026-10-31', html2) is not None)

    def test_solo_una_fecha(self):
        print("\ntest_solo_una_fecha")
        self._preparar()
        _crear_evento(PREFIJO + 'SEP', 'A septiembre',
                      datetime(2026, 9, 1, 8), datetime(2026, 9, 1, 17))
        _crear_evento(PREFIJO + 'OCT', 'B octubre',
                      datetime(2026, 10, 5, 8), datetime(2026, 10, 5, 17))
        code, html = self._pedir('?fecha_desde=2026-10-01')
        self._check('solo "desde" trae los eventos posteriores',
                    _eventos_en_html(html) == [PREFIJO + 'OCT'],
                    f'obtenido: {_eventos_en_html(html)}')
        code, html = self._pedir('?fecha_hasta=2026-09-30')
        self._check('solo "hasta" trae los eventos anteriores',
                    _eventos_en_html(html) == [PREFIJO + 'SEP'],
                    f'obtenido: {_eventos_en_html(html)}')

    def run(self):
        print("\n=== Filtro por rango de fechas en /tablero/eventos ===")
        for nombre in dir(self):
            if nombre.startswith('test_'):
                getattr(self, nombre)()
        _limpiar()
        print(f"\n{'=' * 60}")
        if self.fallos:
            print(f"FALLARON {len(self.fallos)}/{self.total} pruebas:")
            for fallo in self.fallos:
                print(f"  - {fallo}")
            return 1
        print(f"OK: {self.total} pruebas pasaron")
        return 0


if __name__ == '__main__':
    sys.exit(TestFiltroFechasEventos().run())
