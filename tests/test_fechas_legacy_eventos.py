"""
Tests de las páginas que muestran fechas de evento.

Los eventos legacy guardan fecha_inicio/fecha_fin como texto ISO en vez de
fecha BSON. Las plantillas asumían que eran datetime y fallaban con
TypeError/AttributeError (HTTP 500).

Este test siembra un evento con fecha en texto y verifica que todas las
páginas que lo muestran responden 200 y con la fecha formateada.

Requiere MongoDB corriendo (mongodb://localhost:27017).

Ejecutar:  python tests/test_fechas_legacy_eventos.py
"""

import sys
import os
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

PREFIJO = 'TEST_FECHAS_LEGACY_'
EMAIL = 'test_fechas_legacy@x.com'
CODIGO = 'TEST_FECHAS_LEGACY_1'


def _limpiar():
    main_app.collection_eventos.delete_many({'codigo': {'$regex': '^' + PREFIJO}})
    main_app.collection_usuarios.delete_many({'email': EMAIL})
    main_app.collection_participantes.delete_many({'codigo_evento': {'$regex': '^' + PREFIJO}})


def _sembrar():
    """Evento con las fechas guardadas como texto ISO (formato legacy)."""
    _limpiar()
    main_app.collection_eventos.insert_one({
        'codigo': CODIGO,
        'nombre': 'Evento con fechas legacy',
        'unidad_ejecutora': 'CSS',
        'region': 'panama',
        'modalidad': 'Virtual sincrónica',
        'tipo': 'General',
        'estado_evento': 'publicado',
        'carga_horaria': 4,
        'lugar': 'Panamá',
        'cupos': '20',
        'autor': None,
        # Fechas como texto: es lo que guardan los eventos legacy
        'fecha_inicio': '2026-09-01 08:00:00',
        'fecha_fin': '2026-09-02 17:00:00',
    })
    user_id = ObjectId()
    main_app.collection_usuarios.insert_one({
        '_id': user_id, 'email': EMAIL, 'password': 'x', 'rol': 'administrador',
        'nombres': 'Admin', 'apellidos': 'Fechas', 'cedula': '1-111-1111'
    })
    # Participante con rol ponente (para las vistas de participantes)
    main_app.collection_participantes.insert_one({
        'nombres': 'Ana', 'apellidos': 'Prueba', 'cedula': '2-222-2222',
        'rol': 'ponente', 'codigo_evento': CODIGO,
        'nanoid': 'nanoid_fechas_legacy', 'timestamp': datetime.now(),
        'indice_registro': '20260901',
    })
    return user_id


class TestFechasLegacy:
    """Ninguna página debe dar 500 por fechas en texto."""

    def __init__(self):
        self.fallos = []
        self.total = 0

    def _check(self, nombre, condicion, detalle=''):
        self.total += 1
        if condicion:
            print(f"  OK   {nombre}")
        else:
            print(f"  FALLA {nombre} {detalle}")
            self.fallos.append(nombre)

    def _paginas(self, client):
        """(descripción, url) de las páginas que muestran fechas de evento."""
        return [
            ('home', '/'),
            ('catalogo', '/catalogo/1'),
            ('catalogo region', '/catalogo/region/panama'),
            ('catalogo unidad', '/catalogo/unidad/CSS'),
            ('evento individual', f'/evento/{CODIGO}'),
            ('resumen evento', f'/resumen/{CODIGO}'),
            ('buscar certificados', f'/buscar_certificados?cedula=2-222-2222'),
            ('validar certificado', '/validar_certificado'),
            ('tablero eventos', '/tablero/eventos'),
            ('tablero eventos mios', '/tablero/eventos/mios'),
            ('tablero eventos coorganizados', '/tablero/eventos/coorganizados'),
            ('tablero eventos abiertos', '/tablero/eventos/abiertos'),
            ('tablero metricas', '/tablero/metricas'),
            ('tablero metricas mias', '/tablero/metricas/mias'),
            ('tablero metricas personalizadas', '/tablero/metricas/personalizadas'),
            ('tablero metricas lms', f'/tablero/metricas/lms/{CODIGO}'),
            ('tablero eventos digitales', '/tablero/eventos/digitales'),
            ('tablero sesiones docentes', '/tablero/eventos/sesiones'),
            ('tablero eventos en vivo', '/tablero/live'),
            ('tablero provincias', '/tablero/eventos/provincias'),
            ('preregistro', f'/preregistro/{CODIGO}'),
            ('ver evento', f'/tablero/eventos/{CODIGO}'),
            ('editar evento', f'/tablero/eventos/{CODIGO}/editar'),
            ('editar participante', '/editar_participante/nanoid_fechas_legacy'),
            ('registrar ponente', f'/registrar_ponente/{CODIGO}'),
            ('registrar extemporaneo', f'/registrar_extemporaneo/{CODIGO}'),
            ('cierre evento', f'/cierre/{CODIGO}'),
            ('buscar eventos', '/buscar_eventos'),
        ]

    def test_paginas_no_500(self):
        print("\ntest_paginas_no_500")
        user_id = _sembrar()
        client = main_app.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(user_id)

        for descripcion, url in self._paginas(client):
            try:
                respuesta = client.get(url, follow_redirects=True)
                codigo = respuesta.status_code
            except Exception as exc:  # noqa: BLE001
                self._check(f"{descripcion} ({url})", False, f"excepción: {exc}")
                continue
            self._check(f"{descripcion} ({url})", codigo < 500,
                        f'HTTP {codigo}')

    def test_fecha_formateada_en_listado(self):
        print("\ntest_fecha_formateada_en_listado")
        user_id = _sembrar()
        client = main_app.app.test_client()
        with client.session_transaction() as sess:
            sess['_user_id'] = str(user_id)

        try:
            respuesta = client.get('/tablero/eventos')
        except Exception as exc:  # noqa: BLE001
            self._check('el listado se renderiza sin error', False, f'excepción: {exc}')
            return
        html = respuesta.get_data(as_text=True)
        self._check('el listado se renderiza sin error', respuesta.status_code < 500,
                    f'HTTP {respuesta.status_code}')
        self._check('el listado muestra la fecha del evento legacy',
                    '01 sept, 2026' in html or '01 sep, 2026' in html
                    or '01 - 02 sept, 2026' in html or '01 - 02 sep, 2026' in html,
                    'no se encontro la fecha formateada')
        self._check('no aparece el error de fecha en crudo',
                    '2026-09-01 08:00:00' not in html)

    def test_filtros_formatean_igual_para_legacy_y_normal(self):
        print("\ntest_filtros_formatean_igual_para_legacy_y_normal")
        from app import collection_eventos

        # Mismo evento con fecha BSON y con fecha en texto
        collection_eventos.delete_many({'codigo': {'$regex': '^' + PREFIJO}})
        collection_eventos.insert_one({
            'codigo': PREFIJO + 'TEXTO', 'nombre': 'Legacy', 'unidad_ejecutora': 'CSS',
            'region': 'panama', 'modalidad': 'Presencial', 'tipo': 'General',
            'estado_evento': 'publicado', 'carga_horaria': 4,
            'fecha_inicio': '2026-09-01 08:00:00', 'fecha_fin': '2026-09-01 17:00:00',
        })
        collection_eventos.insert_one({
            'codigo': PREFIJO + 'BSON', 'nombre': 'Normal', 'unidad_ejecutora': 'CSS',
            'region': 'panama', 'modalidad': 'Presencial', 'tipo': 'General',
            'estado_evento': 'publicado', 'carga_horaria': 4,
            'fecha_inicio': datetime(2026, 9, 1, 8), 'fecha_fin': datetime(2026, 9, 1, 17),
        })

        filtros = main_app.app.jinja_env.filters['rango_fechas']
        texto_texto = filtros(collection_eventos.find_one({'codigo': PREFIJO + 'TEXTO'}))
        texto_bson = filtros(collection_eventos.find_one({'codigo': PREFIJO + 'BSON'}))
        self._check('mismo formato para fecha en texto y fecha BSON',
                    texto_texto == texto_bson, f"'{texto_texto}' vs '{texto_bson}'")
        self._check('la fecha en texto se interpreta bien',
                    '2026' in texto_texto, texto_texto)

    def run(self):
        print("\n=== Páginas con fechas de evento legacy ===")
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
    sys.exit(TestFechasLegacy().run())
