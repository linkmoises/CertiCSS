"""Invariantes de las plantillas del tablero que incluyen el footer:

1. El include de `tablero-footer.html` queda DENTRO del contenedor de
   contenido (`lg:ps-64` y su contenedor interno), como en eventos.html;
   fuera, el © y la versión se desalanean de la tarjeta.
2. La plantilla carga Preline (`preline/dist/preline.js`) antes de
   </body>: ningún parcial lo trae y el sidebar depende de ese JS
   (`hs-accordion`) para mover el menú.
3. La plantilla cierra </body> y </html>.
"""
import re
import unittest
from pathlib import Path

TEMPLATES = Path(__file__).resolve().parent.parent / 'templates'

TOKEN = re.compile(r'<div\b|</div>|tablero-footer')
APERTURA_CONTENEDOR = re.compile(r'class="[^"]*lg:ps-64[^"]*"')


def plantillas_con_footer():
    for ruta in sorted(TEMPLATES.rglob('*.html')):
        texto = ruta.read_text(encoding='utf-8', errors='ignore')
        if 'tablero-footer' in texto:
            yield ruta, texto


def profundidad_en_footer(texto):
    """Profundidad de divs al llegar al include del footer, contando
    desde la apertura del contenedor `lg:ps-64` (su <div> no cuenta,
    por eso dentro del contenedor interno la profundidad mínima es 1).
    None si no hay contenedor o no se encuentra el include."""
    m = APERTURA_CONTENEDOR.search(texto)
    if not m:
        return None
    profundidad = 0
    for tok in TOKEN.finditer(texto, m.start()):
        if tok.group(0) == '<div':
            profundidad += 1
        elif tok.group(0) == '</div>':
            profundidad -= 1
        else:
            return profundidad
    return None


class TestFooterTablero(unittest.TestCase):
    def test_footer_dentro_preline_y_cierre_en_todas(self):
        fallos = []
        for ruta, texto in plantillas_con_footer():
            nombre = ruta.relative_to(TEMPLATES)
            prof = profundidad_en_footer(texto)
            if prof is None or prof < 1:
                fallos.append(f'{nombre}: footer fuera del contenedor (profundidad {prof})')
            pos_preline = texto.find('preline/dist/preline.js')
            pos_body = texto.rfind('</body>')
            if pos_preline == -1 or pos_body == -1 or pos_preline > pos_body:
                fallos.append(f'{nombre}: sin preline.js antes de </body>')
            if '</html>' not in texto:
                fallos.append(f'{nombre}: sin cierre </html>')
        self.assertEqual([], fallos)


if __name__ == '__main__':
    unittest.main()
