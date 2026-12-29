"""
Hospitales formadores de internos y de residentes: dos listados con las
tarjetas del catálogo de unidades (coordinador/subdirector según el caso,
CTA a /catalogo/unidades/<slug>), sin los filtros del catálogo, enlazados
desde el submenú de Nosotros.
"""
import os
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


def read(path):
    with open(path, encoding='utf-8') as f:
        return f.read()


class TestHospitalesFormadores(unittest.TestCase):

    def test_rutas_filtran_por_formador(self):
        src = read(os.path.join(ROOT, 'app', 'unidades.py'))
        self.assertIn("@unidades_bp.route('/nosotros/hospitales-formadores-de-internos')", src)
        self.assertIn("@unidades_bp.route('/nosotros/hospitales-formadores-de-residentes')", src)
        self.assertIn('"formador_internos": True', src)
        self.assertIn('"formador_residente": True', src)
        self.assertIn("titulo='Hospitales formadores de internos'", src)
        self.assertIn("titulo='Hospitales formadores de residentes'", src)
        self.assertIn("render_template('hospitales_formadores.html'", src)

    def test_helper_compartido_con_el_catalogo(self):
        """La resolución foto+coordinador se comparte con el catálogo actual,
        cuyo comportamiento (filtros provincia/tipo) se mantiene."""
        src = read(os.path.join(ROOT, 'app', 'unidades.py'))
        self.assertIn('def _enriquecer_unidades(unidades):', src)
        i_catalogo = src.index('def catalogo_unidades():')
        i_helper = src.index('_enriquecer_unidades(unidades)', i_catalogo)
        i_docencia = src.index('def docencia_unidad(')
        self.assertLess(i_catalogo, i_helper)
        self.assertLess(i_helper, i_docencia)
        self.assertIn('provincias=provincias, tipos=tipos', src)
        catalogo = read(os.path.join(ROOT, 'templates', 'catalogo_unidades.html'))
        self.assertIn('id="filtro-provincia"', catalogo)
        # La línea «formadora de…» sigue en el catálogo; solo sale de estas secciones.
        self.assertIn('Esta unidad ejecutora es formadora de', catalogo)

    def test_plantilla_tarjetas_iguales_sin_filtros(self):
        html = read(os.path.join(ROOT, 'templates', 'hospitales_formadores.html'))
        # Chrome y encabezado editorial compartidos.
        self.assertIn("{% include '_navbar_publico.html' %}", html)
        self.assertIn("{% include '_hero_fondo.html' %}", html)
        self.assertIn("{% include '_footer_oscuro.html' %}", html)
        self.assertIn('eyebrow-institucional', html)
        self.assertIn('class="rayita-institucional"', html)
        self.assertIn('{{ titulo }}', html)
        self.assertIn('mt-2 text-lg text-gray-500 dark:text-neutral-400', html)
        # Tarjeta idéntica a la del catálogo: foto, nombre y coordinador/subdirector.
        self.assertIn('unidad.foto_url', html)
        self.assertIn('unidad.nombre', html)
        self.assertIn('unidad.coordinador_rol', html)
        self.assertIn('unidad.coordinador_nombre', html)
        self.assertIn('href="/catalogo/unidades/{{ unidad.slug }}"', html)
        # Sin el texto «formadora de…»: la sección misma ya lo dice.
        self.assertNotIn('Esta unidad ejecutora es formadora de', html)
        # Sin filtros (ni su JS) ni botón de administración.
        self.assertNotIn('filtro-provincia', html)
        self.assertNotIn('limpiar-filtros', html)
        self.assertNotIn('Administrar unidades', html)

    def test_submenu_nosotros(self):
        navbar = read(os.path.join(ROOT, 'templates', '_navbar_publico.html'))
        self.assertIn("url_for('unidades.hospitales_formadores_internos')", navbar)
        self.assertIn("url_for('unidades.hospitales_formadores_residentes')", navbar)
        self.assertIn('Hospitales formadores de internos', navbar)
        self.assertIn('Hospitales formadores de residentes', navbar)
        # Orden del submenú: Coordinadores Docentes | La imagen del médico |
        # Visión y misión del odontólogo | internos | residentes.
        orden = ["url_for('docentes')",
                 "url_for('imagen_del_medico')",
                 "url_for('vision_mision_odontologo')",
                 "url_for('unidades.hospitales_formadores_internos')",
                 "url_for('unidades.hospitales_formadores_residentes')"]
        posiciones = [navbar.index(o) for o in orden]
        self.assertEqual(posiciones, sorted(posiciones))


if __name__ == '__main__':
    unittest.main()
