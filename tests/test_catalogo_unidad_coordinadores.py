"""
Equipo de coordinación docente en /catalogo/unidades/<slug>.

Cubre:
- Separación de coordinadores activos de la unidad: principales (local, o
  subdirector de docencia si no hay local) y departamentales (servicio).
- Filtro por unidad canónica/aliases y región para evitar homónimos.
- Plantilla: una sola fila 1/3 principales + 2/3 departamentales en desktop,
  sin dejar columnas vacías cuando falta una de las secciones, y apilada en
  móvil.
- La ruta del catálogo pasa las listas a la plantilla; la de unidades
  administrativas calcula un equipo plano (sin jerarquía) para la vista compartida.

Sin MongoDB real: colecciones falsas en memoria.
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from jinja2 import Environment, FileSystemLoader

import app.unidades as unidades

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
TEMPLATES = os.path.join(ROOT, 'templates')


class FakeCursor(list):
    def sort(self, *args, **kwargs):
        return self

    def skip(self, n):
        return FakeCursor(self[n:])

    def limit(self, n):
        return FakeCursor(self[:n])


class FakeCollection:
    def __init__(self, docs):
        self.docs = list(docs)

    def _match(self, doc, filtro):
        for campo, valor in (filtro or {}).items():
            if campo == '$or':
                if not any(self._match(doc, sub) for sub in valor):
                    return False
                continue
            actual = doc.get(campo)
            if isinstance(valor, dict) and '$in' in valor:
                if isinstance(actual, list):
                    if not any(a in valor['$in'] for a in actual):
                        return False
                elif actual not in valor['$in']:
                    return False
            elif isinstance(valor, dict) and '$ne' in valor:
                if actual == valor['$ne']:
                    return False
            elif actual != valor:
                return False
        return True

    def find(self, filtro=None, *args, **kwargs):
        return FakeCursor(d for d in self.docs if self._match(d, filtro))

    def find_one(self, filtro=None, *args, **kwargs):
        for d in self.docs:
            if self._match(d, filtro):
                return d
        return None

    def count_documents(self, filtro=None):
        return len(self.find(filtro))


def _usuario(**datos):
    base = {
        'nombres': 'Nombre',
        'apellidos': 'Apellido',
        'rol': 'coordinador-local',
        'region': 'css081',
        'unidad_ejecutora': 'Hospital de Prueba',
        'activo': True,
    }
    base.update(datos)
    return base


def _unidad(**datos):
    base = {
        '_id': 'u1',
        'nombre': 'Hospital de Prueba',
        'region': 'panama',
        'activo': True,
    }
    base.update(datos)
    return base


def _render_equipo(principales, departamentales, planos=None):
    env = Environment(loader=FileSystemLoader(TEMPLATES))
    plantilla = env.get_template('_equipo_coordinacion_unidad.html')
    return plantilla.render(
        coordinadores_principales=principales,
        coordinadores_departamentales=departamentales,
        coordinadores_planos=planos,
    )


class TestCoordinadoresDeUnidad(unittest.TestCase):

    def setUp(self):
        self._originales = (unidades.collection_usuarios, unidades.collection_unidades)

    def tearDown(self):
        unidades.collection_usuarios, unidades.collection_unidades = self._originales

    def _con_usuarios(self, docs, unidades_docs=None):
        unidades.collection_usuarios = FakeCollection(docs)
        unidades.collection_unidades = FakeCollection(unidades_docs or [_unidad()])

    def test_principales_locales_y_departamentales_con_homonimos(self):
        self._con_usuarios([
            _usuario(nombres='Ana', apellidos='Zapata', rol='coordinador-local',
                     foto='ana.jpg'),
            _usuario(nombres='Luis', apellidos='Bravo', rol='coordinador-local'),
            _usuario(nombres='Sara', apellidos='Abad', rol='subdirector-docencia'),
            _usuario(nombres='Carla', apellidos='Pérez', rol='coordinador-departamental',
                     departamento='Pediatría'),
            _usuario(nombres='Diego', apellidos='Gómez', rol='coordinador-departamental',
                     departamento='Cirugía', foto='diego.jpg'),
            # Inactivo: no aparece.
            _usuario(nombres='Inactivo', apellidos='Local', rol='coordinador-local',
                     activo=False),
            # Misma unidad pero otra región: no aparece porque hay homónima.
            _usuario(nombres='Otro', apellidos='Local', rol='coordinador-local',
                     region='css01'),
        ], unidades_docs=[
            _unidad(_id='u1'),
            _unidad(_id='u2', nombre='Hospital de Prueba', region='cocle'),
        ])

        principales, departamentales = unidades._coordinadores_de_unidad(_unidad(_id='u1'))

        self.assertEqual([p['nombre_completo'] for p in principales],
                         ['Luis Bravo', 'Ana Zapata'])
        # El subdirector no se duplica cuando hay coordinadores locales.
        self.assertNotIn('Sara Abad', [p['nombre_completo'] for p in principales])
        self.assertEqual(principales[1]['foto_url'], '/static/usuarios/ana.jpg')
        self.assertEqual(principales[0]['foto_url'], '/static/assets/user-avatar.png')
        self.assertEqual(principales[0]['rol_legible'],
                         'Coordinador Local de Docencia e Investigación')

        self.assertEqual([d['nombre_completo'] for d in departamentales],
                         ['Diego Gómez', 'Carla Pérez'])
        self.assertEqual([d['departamento'] for d in departamentales],
                         ['Cirugía', 'Pediatría'])
        self.assertEqual(departamentales[0]['foto_url'], '/static/usuarios/diego.jpg')
        self.assertEqual(departamentales[0]['rol_legible'],
                         'Coordinador de Docencia de Servicio')

    def test_subdirector_como_principal_si_no_hay_local(self):
        self._con_usuarios([
            _usuario(nombres='Sara', apellidos='Abad', rol='subdirector-docencia'),
            _usuario(nombres='Carla', apellidos='Pérez',
                     rol='coordinador-departamental', departamento='Pediatría'),
        ])

        principales, departamentales = unidades._coordinadores_de_unidad(_unidad())

        self.assertEqual([p['nombre_completo'] for p in principales], ['Sara Abad'])
        self.assertEqual(principales[0]['rol_legible'],
                         'Subdirector de Docencia e Investigación')
        self.assertEqual(len(departamentales), 1)

    def test_sin_coordinadores_devuelve_listas_vacias(self):
        self._con_usuarios([])
        self.assertEqual(unidades._coordinadores_de_unidad(_unidad()), ([], []))

    def test_unidad_sin_homonimos_incluye_cuentas_de_otra_region(self):
        """Caso real: unidad de San Miguelito con cuentas creadas en css081.

        Si el nombre de la unidad es único, la asignación por
        `unidad_ejecutora` manda; no se excluyen cuentas con otra región.
        """
        unidad = _unidad(
            _id='u1',
            nombre='Policlínica Lic. Manuel María Valdés',
            region=None,
            provincia='Panamá',
        )
        self._con_usuarios([
            _usuario(nombres='Moisés', apellidos='Serrano Samudio',
                     rol='coordinador-local', region='css081',
                     unidad_ejecutora='Policlínica Lic. Manuel María Valdés'),
            _usuario(nombres='Mirla', apellidos='Patiño',
                     rol='coordinador-departamental', region='css081',
                     unidad_ejecutora='Policlínica Lic. Manuel María Valdés',
                     departamento='Odontología'),
            _usuario(nombres='Diana', apellidos='White',
                     rol='coordinador-departamental', region='css088',
                     unidad_ejecutora='Policlínica Lic. Manuel María Valdés',
                     departamento='Dirección Médica'),
        ], unidades_docs=[unidad])

        principales, departamentales = unidades._coordinadores_de_unidad(unidad)

        self.assertEqual([p['nombre_completo'] for p in principales],
                         ['Moisés Serrano Samudio'])
        self.assertEqual([d['nombre_completo'] for d in departamentales],
                         ['Diana White', 'Mirla Patiño'])

    def test_usa_alias_de_unidad_en_la_busqueda(self):
        self._con_usuarios([
            _usuario(nombres='Ana', apellidos='Zapata', rol='coordinador-local',
                     unidad_ejecutora='Nombre Anterior'),
        ])
        unidad = _unidad(nombres_anteriores=['Nombre Anterior'])
        principales, _ = unidades._coordinadores_de_unidad(unidad)
        self.assertEqual([p['nombre_completo'] for p in principales], ['Ana Zapata'])

    def test_equipo_plano_de_unidad_administrativa(self):
        """Administrativas: mismo nivel para todos, sin filtro por región."""
        unidad_admin = _unidad(
            _id='ua1',
            nombre='Coordinación Nacional de Gestión de Calidad',
            categoria='administrativa',
            region='administrativas',
        )
        self._con_usuarios([
            _usuario(nombres='Carla', apellidos='Pérez',
                     rol='coordinador-administrativo', region='css00',
                     unidad_ejecutora=unidad_admin['nombre']),
            _usuario(nombres='Ana', apellidos='Zapata',
                     rol='coordinador-administrativo', region='css081',
                     unidad_ejecutora=unidad_admin['nombre']),
            _usuario(nombres='Luis', apellidos='Bravo',
                     rol='denadoi', region='css00',
                     unidad_ejecutora=unidad_admin['nombre']),
            _usuario(nombres='Sara', apellidos='Abad',
                     rol='simulacion', region='css00',
                     unidad_ejecutora=unidad_admin['nombre']),
            _usuario(nombres='Secre', apellidos='Docencia',
                     rol='secretario-docencia', region='css00',
                     unidad_ejecutora=unidad_admin['nombre']),
            _usuario(nombres='Inactivo', apellidos='Local',
                     rol='coordinador-administrativo', activo=False,
                     unidad_ejecutora=unidad_admin['nombre']),
            _usuario(nombres='Otro', apellidos='Unit',
                     rol='coordinador-administrativo',
                     unidad_ejecutora='Otra Unidad Administrativa'),
        ], unidades_docs=[unidad_admin])

        equipo = unidades._coordinadores_administrativos_de_unidad(unidad_admin)

        self.assertEqual([c['nombre_completo'] for c in equipo], [
            'Sara Abad', 'Luis Bravo', 'Carla Pérez', 'Ana Zapata',
        ])
        self.assertEqual(equipo[0]['rol_legible'], 'Centro de Simulación Avanzada')
        self.assertEqual(equipo[1]['rol_legible'], 'DENADOI')
        self.assertEqual(equipo[2]['rol_legible'],
                         'Coordinador de Docencia de Unidad Administrativa')
        self.assertEqual(equipo[3]['rol_legible'],
                         'Coordinador de Docencia de Unidad Administrativa')


class TestPlantillaEquipo(unittest.TestCase):

    def _principal(self, nombre, rol='Coordinador Local de Docencia e Investigación',
                   foto='/static/assets/user-avatar.png'):
        return {
            'nombre_completo': nombre,
            'rol_legible': rol,
            'departamento': '',
            'foto_url': foto,
        }

    def _departamental(self, nombre, departamento='', foto='/static/assets/user-avatar.png'):
        return {
            'nombre_completo': nombre,
            'rol_legible': 'Coordinador de Docencia de Servicio',
            'departamento': departamento,
            'foto_url': foto,
        }

    def test_fila_1_3_principales_y_2_3_departamentales(self):
        html = _render_equipo(
            [self._principal('Ana Zapata')],
            [self._departamental('Diego Gómez', 'Cirugía')],
        )
        self.assertIn('lg:grid-cols-3', html)
        self.assertIn('lg:col-span-1', html)
        self.assertIn('lg:col-span-2', html)
        self.assertIn('size-32', html)
        self.assertIn('size-12', html)
        self.assertIn('Ana Zapata', html)
        self.assertIn('Diego Gómez', html)
        self.assertIn('Cirugía', html)
        self.assertIn('loading="lazy"', html)
        self.assertIn('alt="Ana Zapata"', html)
        self.assertIn('alt="Diego Gómez"', html)

    def test_banda_y_encabezado_propio_con_jerarquia(self):
        html = _render_equipo(
            [self._principal('Ana Zapata')],
            [self._departamental('Diego Gómez', 'Cirugía')],
        )
        # Banda de contexto para separar del blanco de los eventos.
        self.assertIn('<section', html)
        self.assertIn('bg-gray-50 border-y border-gray-200', html)
        # Eyebrow + rayita + H2 de sección; los rótulos internos son H3.
        self.assertIn('uppercase tracking-wide eyebrow-institucional">Equipo docente</p>', html)
        self.assertIn('<span class="rayita-institucional"', html)
        self.assertIn('<h2 id="equipo-docente-titulo"', html)
        self.assertIn('Coordinación de la unidad</h2>', html)
        self.assertIn('Coordinación principal</h3>', html)
        self.assertIn('Coordinadores de servicio</h3>', html)
        self.assertLess(html.index('<h2'), html.index('<h3'))
        self.assertLess(html.index('Equipo docente'), html.index('Coordinación de la unidad'))

    def test_dos_principales_comparten_jerarquia(self):
        html = _render_equipo(
            [self._principal('Ana Zapata'), self._principal('Luis Bravo')],
            [self._departamental('Diego Gómez', 'Cirugía')],
        )
        self.assertIn('Ana Zapata', html)
        self.assertIn('Luis Bravo', html)
        self.assertIn('size-16', html)
        self.assertNotIn('size-32', html)

    def test_solo_principales_ocupa_todo_el_ancho(self):
        html = _render_equipo([self._principal('Ana Zapata')], [])
        self.assertNotIn('lg:grid-cols-3', html)
        self.assertNotIn('lg:col-span-1', html)
        self.assertNotIn('lg:col-span-2', html)
        self.assertIn('Ana Zapata', html)
        self.assertNotIn('Coordinadores de servicio', html)

    def test_solo_departamentales_ocupa_todo_el_ancho(self):
        html = _render_equipo([], [self._departamental('Diego Gómez', 'Cirugía')])
        self.assertNotIn('lg:grid-cols-3', html)
        self.assertNotIn('lg:col-span-1', html)
        self.assertNotIn('lg:col-span-2', html)
        self.assertIn('lg:grid-cols-6', html)
        self.assertIn('Diego Gómez', html)
        self.assertNotIn('Coordinación docente', html)

    def test_sin_coordinadores_no_renderiza_seccion(self):
        html = _render_equipo([], [])
        self.assertEqual(html.strip(), '')

    def test_equipo_plano_sin_jerarquia_ni_division_de_columnas(self):
        planos = [
            self._principal('Ana Zapata', 'Coordinador de Docencia de Unidad Administrativa'),
            self._principal('Luis Bravo', 'Coordinador de Docencia de Unidad Administrativa'),
            self._principal('Carla Pérez', 'DENADOI'),
        ]
        html = _render_equipo([], [], planos)

        self.assertIn('<section', html)
        self.assertIn('bg-gray-50 border-y border-gray-200', html)
        self.assertIn('uppercase tracking-wide eyebrow-institucional">Equipo docente</p>', html)
        self.assertIn('<span class="rayita-institucional"', html)
        self.assertIn('<h2 id="equipo-docente-titulo"', html)
        self.assertIn('Equipo docente de la unidad</h2>', html)
        for nombre in ('Ana Zapata', 'Luis Bravo', 'Carla Pérez'):
            self.assertIn(nombre, html)
            self.assertIn(f'alt="{nombre}"', html)
        # Todos comparten tamaño y disposición: no hay 1/3 vs 2/3 ni subencabezados.
        self.assertNotIn('lg:grid-cols-3', html)
        self.assertNotIn('lg:col-span-1', html)
        self.assertNotIn('lg:col-span-2', html)
        self.assertNotIn('Coordinación principal', html)
        self.assertNotIn('Coordinadores de servicio', html)
        self.assertNotIn('size-32', html)
        self.assertNotIn('size-20', html)
        self.assertNotIn('size-12', html)
        self.assertEqual(html.count('size-16'), len(planos))

    def test_equipo_plano_con_rol_uniformo_no_repite_la_etiqueta(self):
        rol = 'Coordinador de Docencia de Unidad Administrativa'
        planos = [
            self._principal('Ana Zapata', rol),
            self._principal('Luis Bravo', rol),
            self._principal('Carla Pérez', rol),
        ]
        html = _render_equipo([], [], planos)

        self.assertIn(f'<p class="mt-1 text-sm text-gray-600 dark:text-neutral-400">{rol}</p>', html)
        self.assertEqual(html.count(rol), 1)
        self.assertNotIn('text-xs text-gray-600 dark:text-neutral-400', html)
        for nombre in ('Ana Zapata', 'Luis Bravo', 'Carla Pérez'):
            self.assertIn(nombre, html)

    def test_equipo_plano_con_roles_mixtos_muestra_etiqueta_por_persona(self):
        rol = 'Coordinador de Docencia de Unidad Administrativa'
        planos = [
            self._principal('Ana Zapata', rol),
            self._principal('Carla Pérez', 'DENADOI'),
        ]
        html = _render_equipo([], [], planos)

        self.assertNotIn('mt-1 text-sm text-gray-600 dark:text-neutral-400', html)
        self.assertEqual(html.count('text-xs text-gray-600 dark:text-neutral-400'), 2)
        self.assertIn(rol, html)
        self.assertIn('DENADOI', html)

    def test_tamanos_de_avatar_compilados_en_tailwind(self):
        """Ningún `size-*` de la plantilla puede quedar sin compilar en el CSS."""
        import re
        with open(os.path.join(TEMPLATES, '_equipo_coordinacion_unidad.html'), encoding='utf-8') as f:
            html = f.read()
        with open(os.path.join(ROOT, 'static', 'css', 'tailwind.css'), encoding='utf-8') as f:
            css = f.read()
        clases = sorted(set(re.findall(r'\bsize-[a-z0-9]+\b', html)) - {'size-full'})
        self.assertTrue(clases)
        for clase in clases:
            self.assertIn(f'.{clase} {{', css)


class TestRutasCatalogoUnidad(unittest.TestCase):

    def setUp(self):
        self._originales = (
            unidades.collection_unidades,
            unidades.collection_eventos,
            unidades.collection_usuarios,
        )

    def tearDown(self):
        (unidades.collection_unidades,
         unidades.collection_eventos,
         unidades.collection_usuarios) = self._originales

    def _capturar_render(self, vista, slug):
        capturado = {}

        def fake_render(nombre, **contexto):
            capturado['template'] = nombre
            capturado.update(contexto)
            return 'ok'

        with unidades.app.test_request_context(f'/catalogo/unidades/{slug}'):
            with patch.object(unidades, 'render_template', fake_render):
                respuesta = vista(slug)
        return respuesta, capturado

    def test_ruta_catalogo_pasa_coordinadores_a_la_plantilla(self):
        unidad = _unidad(slug='hospital-prueba')
        unidades.collection_unidades = FakeCollection([unidad])
        unidades.collection_eventos = FakeCollection([])
        unidades.collection_usuarios = FakeCollection([
            _usuario(nombres='Ana', apellidos='Zapata', rol='coordinador-local'),
            _usuario(nombres='Sara', apellidos='Abad', rol='subdirector-docencia'),
            _usuario(nombres='Diego', apellidos='Gómez',
                     rol='coordinador-departamental', departamento='Cirugía'),
        ])

        respuesta, capturado = self._capturar_render(
            unidades.docencia_unidad, 'hospital-prueba')

        self.assertEqual(respuesta, 'ok')
        self.assertEqual(capturado['template'], 'catalogo_unidad.html')
        self.assertEqual([p['nombre_completo'] for p in capturado['coordinadores_principales']],
                         ['Ana Zapata'])
        self.assertEqual([d['nombre_completo'] for d in capturado['coordinadores_departamentales']],
                         ['Diego Gómez'])
        # El resto del contexto previo de la vista se conserva.
        self.assertEqual(capturado['eventos'], [])
        self.assertEqual(capturado['total_eventos'], 0)
        self.assertEqual(capturado['ruta_catalogo'], 'unidades.catalogo_unidades')

    def test_ruta_administrativa_pasa_equipo_plano(self):
        unidad = _unidad(slug='admin-prueba', categoria='administrativa',
                         nombre='Coordinación Nacional de Prueba',
                         region='administrativas')
        unidades.collection_unidades = FakeCollection([unidad])
        unidades.collection_eventos = FakeCollection([])
        unidades.collection_usuarios = FakeCollection([
            _usuario(nombres='Ana', apellidos='Zapata',
                     rol='coordinador-administrativo',
                     unidad_ejecutora=unidad['nombre']),
            _usuario(nombres='Luis', apellidos='Bravo',
                     rol='coordinador-administrativo',
                     unidad_ejecutora=unidad['nombre']),
            _usuario(nombres='Otro', apellidos='Local', rol='coordinador-local',
                     unidad_ejecutora=unidad['nombre']),
        ])

        respuesta, capturado = self._capturar_render(
            unidades.docencia_unidad_administrativa, 'admin-prueba')

        self.assertEqual(respuesta, 'ok')
        self.assertEqual(capturado['coordinadores_principales'], [])
        self.assertEqual(capturado['coordinadores_departamentales'], [])
        self.assertEqual([c['nombre_completo'] for c in capturado['coordinadores_planos']],
                         ['Luis Bravo', 'Ana Zapata'])


class TestIntegracionRutaYPlantilla(unittest.TestCase):

    def test_plantilla_del_catalogo_incluye_el_equipo(self):
        with open(os.path.join(TEMPLATES, 'catalogo_unidad.html'), encoding='utf-8') as f:
            html = f.read()
        self.assertIn("{% include '_equipo_coordinacion_unidad.html' %}", html)
        # Va después del encabezado de la unidad y antes de las tarjetas.
        self.assertLess(html.index('Catálogo docente de la unidad'),
                        html.index("{% include '_equipo_coordinacion_unidad.html' %}"))
        self.assertLess(html.index("{% include '_equipo_coordinacion_unidad.html' %}"),
                        html.index('{% if eventos and total_eventos > 0 %}'))

    def test_encabezado_de_la_seccion_de_eventos(self):
        with open(os.path.join(TEMPLATES, 'catalogo_unidad.html'), encoding='utf-8') as f:
            html = f.read()
        self.assertIn('uppercase tracking-wide eyebrow-institucional">Actividades</p>', html)
        self.assertIn('Eventos de la unidad</h2>', html)
        self.assertIn('{{ total_eventos }} evento', html)
        # El encabezado de eventos va después de la banda del equipo.
        self.assertLess(html.index("{% include '_equipo_coordinacion_unidad.html' %}"),
                        html.index('Eventos de la unidad'))
        self.assertLess(html.index('Eventos de la unidad'),
                        html.index('{% if eventos and total_eventos > 0 %}'))

    def test_rutas_pasan_listas_a_la_plantilla(self):
        with open(os.path.join(ROOT, 'app', 'unidades.py'), encoding='utf-8') as f:
            src = f.read()
        # La ruta del catálogo calcula principales y departamentales.
        self.assertIn('coordinadores_principales, coordinadores_departamentales = _coordinadores_de_unidad(unidad)', src)
        self.assertIn('coordinadores_principales=coordinadores_principales', src)
        self.assertIn('coordinadores_departamentales=coordinadores_departamentales', src)
        # La ruta de administrativas comparte plantilla: equipo plano y listas vacías.
        admin = src.split('def docencia_unidad_administrativa(', 1)[1]
        self.assertIn('coordinadores_principales=[]', admin)
        self.assertIn('coordinadores_departamentales=[]', admin)
        self.assertIn('coordinadores_planos=_coordinadores_administrativos_de_unidad(unidad)', admin)


if __name__ == '__main__':
    unittest.main()
